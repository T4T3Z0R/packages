#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=scripts/package-pipeline/isolated-gnupg.sh
source "$script_dir/isolated-gnupg.sh"

: "${ARCH_REPO_SIGNING_KEY:?Signing key required}"
: "${ARCH_REPO_SIGNING_PASSPHRASE:?Signing passphrase required}"
: "${PACKAGE_FILE:?Package filename required}"

python3 -I -B "$script_dir/live_publication.py" signing-inputs

initialize_gnupg
import_repository_public_key

printf '%s\n' "$ARCH_REPO_SIGNING_KEY" |
    gpg --batch --import

# Do not expose the exported secret-key text to subsequent
# assembly subprocesses.
unset ARCH_REPO_SIGNING_KEY

secret_records="$(gpg --batch --with-colons \
    --list-secret-keys)"

printf '%s\n' "$secret_records" |
    awk -F: -v expected="$SIGNING_SUBKEY" '
        $1 == "sec" || $1 == "ssb" {
            kind = $1
            availability = $15
            signing = ($12 ~ /s/)
            pending = 1
            next
        }
        $1 == "fpr" && pending {
            if (availability == "+") {
                usable++
                if (kind == "ssb" &&
                    toupper($10) == expected &&
                    signing)
                    found++
            } else if (availability != "#") {
                unexpected++
            }
            pending = 0
        }
        END {
            exit !(found == 1 &&
                   usable == 1 &&
                   unexpected == 0 &&
                   pending == 0)
        }
    '

files=("$PACKAGE_FILE")

if [[ -n "${ADDITIONAL_PACKAGE_FILES:-}" ]]; then
    if [[ ! "$ADDITIONAL_PACKAGE_FILES" =~ ^[A-Za-z0-9._+-]+[.]pkg[.]tar[.]zst([ ]+[A-Za-z0-9._+-]+[.]pkg[.]tar[.]zst)*$ ]]; then
        echo "Invalid additional package filenames" >&2
        exit 1
    fi

    read -r -a extras <<< "$ADDITIONAL_PACKAGE_FILES"
    files+=("${extras[@]}")
fi

# Validate all inputs before signing any of them.
declare -A seen=()

for name in "${files[@]}"; do
    if [[ ! "$name" =~ ^[A-Za-z0-9._+-]+[.]pkg[.]tar[.]zst$ ||
          -n "${seen[$name]+present}" ]]; then
        echo "Invalid or duplicate package filename" >&2
        exit 1
    fi

    seen["$name"]=1

    package="package-output/$name"

    [[ -f "$package" && ! -L "$package" ]]
    [[ ! -e "${package}.sig" && ! -L "${package}.sig" ]]
done

for name in "${files[@]}"; do
    package="package-output/$name"

    printf '%s' "$ARCH_REPO_SIGNING_PASSPHRASE" |
        gpg --batch --yes --pinentry-mode loopback \
            --passphrase-fd 0 \
            --local-user "${SIGNING_SUBKEY}!" \
            --output "${package}.sig" \
            --detach-sign "$package"

    verify_exact_signature "${package}.sig" "$package"
done

# Existing assembly logic verifies historical packages and
# signs the resulting repository databases.
bash "$script_dir/assemble-repository.sh"

unset ARCH_REPO_SIGNING_PASSPHRASE

echo "Package and repository signing completed"

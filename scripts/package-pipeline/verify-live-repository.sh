#!/usr/bin/env bash
set -euo pipefail
umask 077

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/package-pipeline/isolated-gnupg.sh
source "$script_dir/isolated-gnupg.sh"
# shellcheck source=scripts/package-pipeline/restricted-candidate-inspection.sh
source "$script_dir/restricted-candidate-inspection.sh"

test "$#" -eq 1
test "$(id -u)" -eq 0
test "$REPO_NAME" = t4t3z0r
[[ ! -v ARCH_REPO_SIGNING_KEY && ! -v ARCH_REPO_SIGNING_PASSPHRASE ]]
assets="$1"
test ! -L "$assets"
test "$(stat -c '%u:%a' "$assets")" = 0:700

initialize_gnupg >&2
import_repository_public_key >&2
records="$(gpg --batch --with-colons --list-secret-keys)"
if grep -Eq '^(sec|ssb):' <<< "$records"; then
  echo "Unexpected secret key in live repository verifier" >&2
  exit 1
fi

(
  scratch="$(mktemp -d /var/lib/w02-live.XXXXXXXX)"
  trap 'rm -rf -- "$scratch"' EXIT
  chmod 0711 "$scratch"
  setfacl -b -k "$scratch"
  mkdir -m 0755 "$scratch/input"

  shopt -s nullglob
  for payload in "$assets"/*.pkg.tar.zst "$assets/$REPO_NAME.db" "$assets/$REPO_NAME.files"; do
    for file in "$payload" "$payload.sig"; do
      [[ -f "$file" && ! -L "$file" ]] || {
        echo "Missing or unsafe live file: ${file##*/}" >&2
        exit 1
      }
      install -m 0444 -- "$file" "$scratch/input/"
      cmp -- "$file" "$scratch/input/${file##*/}"
    done
    if ! verify_exact_signature "$scratch/input/${payload##*/}.sig" "$scratch/input/${payload##*/}"; then
      echo "Invalid or unauthorized live signature: ${payload##*/}" >&2
      exit 1
    fi
  done

  verify_restricted_repository_databases \
    "$scratch" "$assets" "$script_dir/validate-repository-databases.py" "$REPO_NAME" --inventory
)

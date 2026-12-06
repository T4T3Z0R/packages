#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=scripts/package-pipeline/isolated-gnupg.sh
source "$script_dir/isolated-gnupg.sh"

if [[ -v ARCH_REPO_SIGNING_KEY ||
      -v ARCH_REPO_SIGNING_PASSPHRASE ]]; then
    echo "Signing credentials must not reach publication" >&2
    exit 1
fi

initialize_gnupg
import_repository_public_key

secret_records="$(gpg --batch --with-colons --list-secret-keys)"

if grep -Eq '^(sec|ssb):' <<< "$secret_records"; then
    echo "Unexpected secret key in publication keyring" >&2
    exit 1
fi

bash "$script_dir/publish-repository.sh"

#!/usr/bin/env bash
set -eo pipefail

cd "$1" || exit 1
gpg --batch --import keys/pgp/*.asc
makepkg --noconfirm --cleanbuild

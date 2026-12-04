#!/usr/bin/env bash
set -eo pipefail

test "$(id -u)" -ne 0
test -w "$1"
test -w "$1/PKGBUILD"
test ! -w "$2"
test ! -w "$2/build"
test ! -w "$2/source/noctalia"
test ! -w "$2/evidence"
test ! -w "$2/candidate"
cd "$1" || exit 1
makepkg --noconfirm --clean --cleanbuild

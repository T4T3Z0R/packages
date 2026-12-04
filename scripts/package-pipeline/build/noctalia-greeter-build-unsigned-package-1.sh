#!/usr/bin/env bash
set -eo pipefail

test "$(id -u)" -ne 0

for protected in \
  "$2" "$2/.git" "$2/.github" \
  "$2/arch" "$2/scripts" "$2/source" \
  "$2/source/noctalia-greeter" "$2/build" \
  "$2/evidence" "$2/candidate"
do
  test -d "$protected"
  test ! -w "$protected"
done

test -f "$2/arch/noctalia-greeter-t4t3z0r/PKGBUILD.in"
test ! -w "$2/arch/noctalia-greeter-t4t3z0r/PKGBUILD.in"
test -w "$1"
test -w "$1/PKGBUILD"

cd "$1" || exit 1
makepkg --noconfirm --cleanbuild

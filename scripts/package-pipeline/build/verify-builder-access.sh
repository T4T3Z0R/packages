#!/usr/bin/env bash
set -eo pipefail

test "$(id -u)" -ne 0
for protected in "$1" "$1/arch" "$1/.git" \
  "$1/.github" "$1/scripts" "$1/build" "$2"
do
  test -e "$protected"
  test ! -w "$protected"
done
test -w "$3"
test -w "$3/PKGBUILD"

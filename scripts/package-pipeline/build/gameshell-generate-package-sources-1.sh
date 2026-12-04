#!/usr/bin/env bash
set -eo pipefail

test "$(id -u)" -ne 0

for protected in \
  "$1" "$1/.git" "$1/.github" \
  "$1/arch" "$1/scripts" "$1/source" \
  "$1/source/GameShell" "$1/build" \
  "$1/build/gameshell" "$1/candidate" "$1/evidence"
do
  test -d "$protected"
  test ! -w "$protected"
done

test ! -w "$1/arch/gameshell/PKGBUILD.in"
test ! -w "$1/scripts/package-pipeline/gameshell_archive_intake.py"

test -w "$2"
test -w "$2/GameShell"

cd "$2/GameShell" || exit 1
git checkout --detach "$3"
test "$(git rev-parse HEAD)" = "$3"
test -z "$(git status --porcelain)"

# Preserve normal upstream version calculation.
test "$(git describe --always --dirty)" = "$4"

printf "GameShell archive generation UID: %s\n" "$(id -u)"
./utils/gameshell_archive.sh -z \
  -N "$2/gameshell"

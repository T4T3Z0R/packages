#!/usr/bin/env bash
set -eo pipefail

test "$(id -u)" -ne 0

for protected in \
  "$1" "$1/.git" "$1/.github" \
  "$1/arch" "$1/scripts" "$1/source" \
  "$1/source/noctalia" "$1/build" \
  "$1/build/noctalia-custom" \
  "$1/candidate" "$1/evidence"
do
  test -d "$protected"
  test ! -w "$protected"
done

test ! -w "$1/arch/noctalia-custom/PKGBUILD.in"
test ! -w "$1/scripts/package-pipeline/generated_recipe_metadata.py"
test -w "$2"

cd "$2" || exit 1
git checkout --detach "$3"
test "$(git rev-parse HEAD)" = "$3"
test -z "$(git status --porcelain)"

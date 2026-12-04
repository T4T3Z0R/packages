#!/usr/bin/env bash
set -euo pipefail

test "$#" -eq 2
test "$(id -u)" -eq 0

workspace="$1"
family="$2"

case "$family" in
    ""|*[!a-z0-9-]*|-*)
        echo "Invalid package family" >&2
        exit 1
        ;;
esac

test -n "$workspace"
test "${workspace:0:1}" = /
test -d "$workspace"
test ! -L "$workspace"
test -d "$workspace/arch/$family"
test ! -L "$workspace/arch/$family"

cd "$workspace" || exit 1
test "$PWD" = "$workspace"

export GITHUB_WORKSPACE="$workspace"

# Keep pipeline infrastructure outside the writable build tree.
test "$(id -u builder)" -ne 0
test -d "$GITHUB_WORKSPACE"
test ! -L "$GITHUB_WORKSPACE"
test ! -L build
mkdir -p build
test "$(stat -c '%u' build)" = "$(id -u)"
test ! -e "build/${family}"
test ! -L "build/${family}"
cp -a -- "arch/${family}" "build/${family}"
chown -R builder:builder "build/${family}"

python3 -I scripts/package-pipeline/build_workspace_boundary.py \
  --user builder \
  --workspace "$GITHUB_WORKSPACE" \
  --writable "build/${family}"

# Verify actual access under the build account.
runuser -u builder -- \
  bash -e "$GITHUB_WORKSPACE/scripts/package-pipeline/build/verify-builder-access.sh" "$GITHUB_WORKSPACE" \
    "$GITHUB_WORKSPACE/arch/${family}" \
    "$GITHUB_WORKSPACE/build/${family}"

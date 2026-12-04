#!/usr/bin/env bash
set -eo pipefail

test "$(id -u)" -ne 0
shopt -s inherit_errexit
cd "$1" || exit 1
# shellcheck source=arch/wezterm/PKGBUILD
source "$1/PKGBUILD"
pkgver

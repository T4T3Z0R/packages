#!/usr/bin/env bash
set -eo pipefail

test "$(id -u)" -ne 0
cd "$1" || exit 1
makepkg --printsrcinfo

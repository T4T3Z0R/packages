#!/usr/bin/env bash
set -eo pipefail

test "$(id -u)" -ne 0
cd "$1" || exit 1
test "$(git rev-parse HEAD)" = "$2"
test -z "$(git status --porcelain)"
just build
just test debug --print-errorlogs
just lint

#!/usr/bin/env bash
set -eo pipefail

cd "$1" && makepkg --noconfirm --cleanbuild --nocheck

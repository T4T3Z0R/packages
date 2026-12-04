#!/usr/bin/env bash

set -e
export HOME=/home/builduser
export XDG_DATA_HOME=/home/builduser/.local/share
gameshell -V
gameshell -h >/dev/null
test -x "$XDG_DATA_HOME/gameshell/gameshell.sh"
cmp -s /usr/share/gameshell/gameshell.sh \
  "$XDG_DATA_HOME/gameshell/gameshell.sh"

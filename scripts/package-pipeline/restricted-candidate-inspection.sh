#!/usr/bin/env bash
# Source from trusted publisher code.
# Candidate readers run with restricted authority.

_restricted_process() {
  /usr/bin/env -i \
    PATH=/usr/bin:/bin \
    HOME=/nonexistent \
    LANG=C.UTF-8 \
    /usr/bin/python3 -I -B -c 'import os
import selectors
import signal
import subprocess
import sys
import time

uid = int(sys.argv[1])
gid = int(sys.argv[2])
seconds = int(sys.argv[3])
stdout_limit = int(sys.argv[4])
tmpdir = sys.argv[5]
input_mode = sys.argv[6]
command = sys.argv[7:]

if (
    os.geteuid() != 0
    or uid <= 0
    or gid <= 0
    or seconds <= 0
    or stdout_limit <= 0
    or input_mode not in {"stdin", "closed"}
    or not command
):
    raise SystemExit("Invalid restricted process configuration")

environment = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/nonexistent",
    "LANG": "C.UTF-8",
}

if tmpdir != "-":
    environment["TMPDIR"] = tmpdir

arguments = [
    "/usr/bin/timeout",
    "--kill-after=10s",
    str(seconds) + "s",
    "/usr/bin/setpriv",
    "--reuid=" + str(uid),
    "--regid=" + str(gid),
    "--clear-groups",
    "--bounding-set=-all",
    "--inh-caps=-all",
    "--ambient-caps=-all",
    "--no-new-privs",
    "--",
    *command,
]

process = subprocess.Popen(
    arguments,
    env=environment,
    stdin=(
        None if input_mode == "stdin"
        else subprocess.DEVNULL
    ),
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    close_fds=True,
    start_new_session=True,
)

completed = False
deadline = time.monotonic() + seconds + 15

try:
    with selectors.DefaultSelector() as selector:
        streams = (
            (
                process.stdout,
                sys.stdout.buffer,
                stdout_limit,
                "stdout",
            ),
            (
                process.stderr,
                sys.stderr.buffer,
                1024 * 1024,
                "stderr",
            ),
        )

        counts = {"stdout": 0, "stderr": 0}

        for source, sink, maximum, name in streams:
            selector.register(
                source,
                selectors.EVENT_READ,
                (sink, maximum, name),
            )

        while selector.get_map():
            remaining = deadline - time.monotonic()

            if remaining <= 0:
                raise RuntimeError(
                    "Restricted process deadline exceeded"
                )

            for key, _ in selector.select(
                timeout=min(remaining, 1)
            ):
                sink, maximum, name = key.data

                data = os.read(key.fd, 65536)

                if not data:
                    selector.unregister(key.fileobj)
                    continue

                counts[name] += len(data)

                if counts[name] > maximum:
                    raise RuntimeError(
                        "Restricted process "
                        + name
                        + " limit exceeded"
                    )

                sink.write(data)
                sink.flush()

    status = process.wait(
        timeout=max(0.1, deadline - time.monotonic())
    )

    completed = True

except (
    OSError,
    RuntimeError,
    subprocess.TimeoutExpired,
) as error:
    print(
        "Restricted execution failed: " + str(error),
        file=sys.stderr,
    )

    status = 125

finally:
    if not completed:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

        process.wait(timeout=10)

    process.stdout.close()
    process.stderr.close()

raise SystemExit(
    status if status >= 0 else 128 - status
)' "$@"
}

inspect_candidate() {
  local uid gid limit input_mode last

  test "$#" -gt 0 || return 1

  uid="$(id -u nobody)" || return 1
  gid="$(id -g nobody)" || return 1

  limit=33554432
  input_mode=closed

  last="${!#}"

  if [[ "$1" == bsdtar && "${2:-}" == -xOf ]]; then
    limit=2147483648

    if [[ "$last" == .PKGINFO ]]; then
      limit=1048576
    fi

    if [[ "${3:-}" == - ]]; then
      input_mode=stdin
    fi
  fi

  _restricted_process \
    "$uid" "$gid" 300 "$limit" - "$input_mode" "$@"
}

# The trusted caller opens the opaque package read-only.
# The restricted parser never needs access to its private parent.
inspect_package_metadata() (
  set -euo pipefail
  umask 077

  test "$#" -eq 1 || exit 1
  test "$(id -u)" -eq 0 || exit 1
  test "$(id -u nobody)" -ne 0 || exit 1
  test "$(id -g nobody)" -ne 0 || exit 1

  local_package="$1"

  test -f "$local_package" || exit 1
  test ! -L "$local_package" || exit 1

  metadata_file="$(mktemp /tmp/w01-metadata.XXXXXXXX)" || exit 1
  trap 'rm -f -- "$metadata_file"' EXIT

  if ! (
      cd / || exit 1
      inspect_candidate bsdtar -xOf - .PKGINFO
    ) < "$local_package" 2>/dev/null |
      head -c 1048577 > "$metadata_file"
  then
    echo "Restricted metadata extraction failed" >&2
    exit 1
  fi

  python3 -I -B - "$metadata_file" <<'CHECK'
import sys
from pathlib import Path

with Path(sys.argv[1]).open("rb") as source:
    data = source.read(1048577)

if not data or len(data) > 1048576 or b"\x00" in data:
    raise SystemExit("Invalid package metadata byte stream")

try:
    data.decode("utf-8", errors="strict")
except UnicodeDecodeError:
    raise SystemExit("Invalid package metadata encoding")

sys.stdout.buffer.write(data)
CHECK
)


# Called by trusted assembly code from the private repository
# output directory. The restricted generator receives copies
# of the signed packages, not access to that directory.
generate_restricted_repository_databases() (
  set -euo pipefail
  umask 077

  test "$(id -u)" -eq 0 || exit 1
  test "$#" -ge 3 || exit 1

  local_repository="$1"
  local_receiver="$2"
  shift 2

  [[ "$local_repository" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || exit 1

  inspector_uid="$(id -u nobody)"
  inspector_gid="$(id -g nobody)"

  test "$inspector_uid" -gt 0 || exit 1
  test "$inspector_gid" -gt 0 || exit 1

  test "$(stat -c '%u:%a' .)" = 0:700 || exit 1

  destination="$PWD"

  scratch="$(mktemp -d /var/lib/w01-repository.XXXXXXXX)" || exit 1

  trap 'rm -rf -- "$scratch"' EXIT

  chmod 0711 "$scratch"
  setfacl -b -k "$scratch"

  mkdir -m 0755 "$scratch/input"
  mkdir -m 0700 "$scratch/output"

  chown "$inspector_uid:$inspector_gid" "$scratch/output"

  inputs=()

  for package in "$@"; do
    [[ "$package" =~ ^[A-Za-z0-9._+-]+[.]pkg[.]tar[.]zst$ ]] || exit 1

    for file in "$package" "$package.sig"; do
      test -f "$file" || exit 1
      test ! -L "$file" || exit 1

      install -m 0444 -- "$file" "$scratch/input/$file"

      cmp -- "$file" "$scratch/input/$file"

      inspect_candidate test -r "$scratch/input/$file"
      inspect_candidate test ! -w "$scratch/input/$file"
    done

    inputs+=("$scratch/input/$package")
  done

  inspect_candidate test ! -w "$scratch/input"
  inspect_candidate test ! -w "$scratch"

  # The original repository directory and private keyring
  # must not be accessible to the database generator.
  inspect_candidate test ! -x "$destination"

  test -n "${GNUPGHOME:-}"
  inspect_candidate test ! -x "$GNUPGHOME"

  (
    cd "$scratch/output"

    inspect_candidate repo-add \
      --include-sigs \
      "${local_repository}.db.tar.zst" \
      "${inputs[@]}" \
      </dev/null >/dev/null 2>&1
  )

  python3 -I -B "$local_receiver" \
    "$scratch/output" "$destination" \
    "$local_repository" "$inspector_uid"

  # Stage only protected copies of the received databases.
  for suffix in db files; do
    install -m 0444 -- \
      "$destination/$local_repository.$suffix" \
      "$scratch/input/$local_repository.$suffix"

    cmp -- \
      "$destination/$local_repository.$suffix" \
      "$scratch/input/$local_repository.$suffix"
  done

  validator_path="${local_receiver%/*}/validate-repository-databases.py"

  verify_restricted_repository_databases \
    "$scratch" "$destination" "$validator_path" "$local_repository"

  for suffix in db files; do
    cmp -- \
      "$destination/$local_repository.$suffix" \
      "$scratch/input/$local_repository.$suffix"
  done

  for package in "$@"; do
    cmp -- "$package" "$scratch/input/$package"
    cmp -- "$package.sig" "$scratch/input/$package.sig"
  done
)

# Both repository readers expose only root-owned copies to the bounded,
# credential-free database validator. Its identity differs from the generator.
verify_restricted_repository_databases() (
  set -euo pipefail
  local scratch="$1" private_input="$2" validator_path="$3" repository="$4"
  shift 4
  local validator_uid=65533 validator_gid=65533

  test "$(id -u)" -eq 0
  test "$validator_uid" -ne "$(id -u nobody)"
  test "$validator_gid" -ne "$(id -g nobody)"
  if getent passwd "$validator_uid" >/dev/null ||
     getent group "$validator_gid" >/dev/null; then
    echo "Reserved database validator identity already assigned" >&2
    exit 1
  fi

  install -m 0444 -- "$validator_path" "$scratch/validate-repository-databases.py"
  mkdir -m 0700 "$scratch/verification"
  chown "$validator_uid:$validator_gid" "$scratch/verification"
  cd "$scratch/verification"

  validator_run() {
    _restricted_process \
      "$validator_uid" "$validator_gid" \
      900 1048576 "$scratch/verification" closed "$@"
  }

  validator_run test ! -x "$scratch/output"
  validator_run test ! -x "$private_input"
  validator_run test ! -x "$GNUPGHOME"
  validator_run test ! -w "$scratch/input"
  validator_run python3 -I -B "$scratch/validate-repository-databases.py" \
    "$scratch/input" "$repository" "$@" </dev/null
)

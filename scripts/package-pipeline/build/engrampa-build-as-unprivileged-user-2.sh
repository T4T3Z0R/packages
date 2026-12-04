#!/usr/bin/env bash
set -eo pipefail

cd "$1" || exit 1
makepkg --noconfirm --cleanbuild --nobuild
echo "PASS: Native source preparation completed."

parent="src/engrampa"
submodule="$parent/mate-submodules"

expected_parent="$(git -C "$parent" rev-parse "refs/tags/v$2^{commit}")"
actual_parent="$(git -C "$parent" rev-parse HEAD)"

echo "Expected parent commit: $expected_parent"
echo "Actual parent commit:   $actual_parent"
test "$expected_parent" = "$actual_parent" || {
  echo "ERROR: Parent revision mismatch." >&2
  exit 1
}

expected_submodule="$(git -C "$parent" rev-parse HEAD:mate-submodules)"
actual_submodule="$(git -C "$submodule" rev-parse HEAD)"

echo "Expected submodule commit: $expected_submodule"
echo "Actual submodule commit:   $actual_submodule"

[[ "$expected_submodule" =~ ^[0-9a-f]{40}$ ]] || {
  echo "ERROR: Invalid expected submodule revision." >&2
  exit 1
}
test "$actual_submodule" = "$expected_submodule" || {
  echo "ERROR: Submodule revision mismatch." >&2
  exit 1
}

entry="$(git -C "$parent" ls-tree HEAD -- mate-submodules)"
printf "Actual Git tree entry: %q\\n" "$entry"
[[ "$entry" == "160000 commit $expected_submodule""$(printf "\\t")""mate-submodules" ]] || {
  echo "ERROR: Invalid parent Git submodule entry." >&2
  exit 1
}

echo "=== SUBMODULE CHECKOUT DIAGNOSTICS ==="
git -C "$submodule" rev-parse --show-toplevel
git -C "$submodule" status --short
git -C "$submodule" diff --stat
git -C "$submodule" diff --cached --stat

# Official autoreconf generates these two files.
# Reject tracked changes and all other untracked files.
submodule_status="$(git -C "$submodule" status --porcelain=v1 --untracked-files=all --ignore-submodules=none)"

while IFS= read -r status; do
  [[ -n "$status" ]] || continue

  case "$status" in
    "?? Makefile.in"|"?? libegg/Makefile.in")
      generated="$submodule/${status:3}"

      if [[ ! -f "$generated" || -L "$generated" ]]; then
        echo "ERROR: Invalid generated file: $generated" >&2
        exit 1
      fi

      echo "Allowed generated file: $generated"
      ;;
    *)
      echo "ERROR: Unexpected submodule change: $status" >&2
      exit 1
      ;;
  esac
done <<< "$submodule_status"

echo "PASS: Submodule contains no unauthorized changes."

printf "Parent source commit: %s\\n" "$actual_parent"
printf "Verified submodule commit: %s\\n" "$actual_submodule"

makepkg --noconfirm --noextract

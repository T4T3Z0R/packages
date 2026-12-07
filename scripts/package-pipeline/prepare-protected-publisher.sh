#!/usr/bin/env bash
set -euo pipefail

# Trusted arguments supplied by the publisher workflow.
test "$#" -eq 4

family="$1"
version="$2"
builder="$3"
source_dir="$4"

test -n "$family"
test -n "$version"
test -n "$builder"
test -n "$source_dir"
test -n "${GITHUB_WORKSPACE:-}"
test "$PWD" = "$GITHUB_WORKSPACE"

set -euo pipefail
umask 022
test "$(id -u)" -eq 0
test "$(id -u "$builder")" != "$(id -u nobody)"

scratch="$(mktemp -d /var/lib/w01-family.XXXXXXXX)"
trap 'rm -rf -- "$scratch"' EXIT
chmod 0755 "$scratch"
setfacl -b -k "$scratch"

mkdir -m 0755 "$scratch/helpers" \
  "$scratch/candidate" \
  "$scratch/workspace"

for helper in \
  candidate_intake.py \
  candidate_archive.py \
  candidate_linkage.py \
  candidate_member_receiver.py \
  candidate_privileges.py \
  package_release_contract.py \
  stage-protected-candidate.py \
  validate-protected-candidate.py \
  prepare-protected-family.py
do
  install -m 0644 -- \
    "$GITHUB_WORKSPACE/scripts/package-pipeline/$helper" \
    "$scratch/helpers/$helper"
done

python3 -I -B "$scratch/helpers/prepare-protected-family.py" \
  --family "$family" \
  --version "$version" \
  --builder "$builder" \
  --source-dir "$source_dir" \
  --candidate-dir "$scratch/candidate" \
  --checksums "$scratch/package-SHA256SUMS" \
  --workspace "$scratch/workspace" \
  > "$scratch/validation-receipt.json"

test -s "$scratch/validation-receipt.json"

test -d candidate
test ! -L candidate
test "$(stat -c %u candidate)" -eq 0
candidate_inventory="$(find candidate -mindepth 1 -print -quit)"
test -z "$candidate_inventory"
test -d evidence
test ! -L evidence
test "$(stat -c %u evidence)" -eq 0

runuser -u "$builder" -- test ! -w candidate
runuser -u "$builder" -- test ! -w evidence
runuser -u nobody -- test ! -w candidate
runuser -u nobody -- test ! -w evidence

test ! -e evidence/protected-family-SHA256SUMS
test ! -L evidence/protected-family-SHA256SUMS
test ! -e evidence/protected-family-receipt.json
test ! -L evidence/protected-family-receipt.json

for package in "$scratch"/candidate/*.pkg.tar.zst; do
  install -m 0644 -- "$package" candidate/
done

install -m 0644 -- "$scratch/package-SHA256SUMS" \
  evidence/protected-family-SHA256SUMS
install -m 0644 -- "$scratch/validation-receipt.json" \
  evidence/protected-family-receipt.json

(cd candidate && sha256sum --strict -c \
  ../evidence/protected-family-SHA256SUMS)

echo "PASS: Protected candidate family prepared."

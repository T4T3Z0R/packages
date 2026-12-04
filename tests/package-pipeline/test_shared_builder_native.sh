#!/usr/bin/env bash
set -euo pipefail

# This suite creates system accounts and changes fixture ownership.
# Execute only inside a disposable qualification container.
test "${PACKAGE_PIPELINE_NATIVE_TESTS:-}" = 1
test "$#" -eq 1

root="$1"
test "${root:0:1}" = /
test -d "$root"
cd "$root" || exit 1
test "$PWD" = "$root"

test "$(id -u)" -eq 0

echo '=== PREFLIGHT REQUIRED EXECUTABLES ==='

for tool in \
    bash python3 git id getent useradd userdel runuser \
    mkdir mktemp chmod chown cp cmp stat \
    mv ln rm touch ls setfacl
do
    command -v "$tool" >/dev/null || {
        echo "FAIL: Missing executable: $tool" >&2
        exit 1
    }
done

echo 'PASS: All required executables available.'

echo
echo '=== CREATE DISPOSABLE BUILD IDENTITY ==='

for account in builder builduser; do
    if getent passwd "$account" >/dev/null; then
        echo "FAIL: Refusing existing build account: $account" >&2
        exit 1
    fi
done

if getent group builder >/dev/null; then
    echo 'FAIL: Refusing existing builder group.' >&2
    exit 1
fi

if [[ -e /home/builder || -L /home/builder ]]; then
    echo 'FAIL: Refusing existing builder home.' >&2
    exit 1
fi

fixture_parent=""
account_created=0

cleanup() {
    local status=$?
    trap - EXIT

    if [[ -n "$fixture_parent" ]]; then
        if ! rm -rf -- "$fixture_parent"; then
            echo 'FAIL: Fixture cleanup failed.' >&2
            status=1
        fi
    fi

    if [[ "$account_created" -eq 1 ]]; then
        if ! userdel -r builder; then
            echo 'FAIL: Builder account cleanup failed.' >&2
            status=1
        fi

        if getent passwd builder >/dev/null ||
           getent group builder >/dev/null ||
           [[ -e /home/builder || -L /home/builder ]]; then
            echo 'FAIL: Builder identity or home remains.' >&2
            status=1
        else
            echo 'PASS: Disposable builder identity removed.'
        fi
    fi

    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

useradd --create-home --user-group builder
account_created=1

test "$(id -u builder)" -ne 0
test "$(id -g builder)" -ne 0

id builder

fixture_parent="$(mktemp -d /tmp/w01-build.XXXXXXXX)"
chmod 755 "$fixture_parent"

families=(
    broot
    engrampa
    ghostty
    keepassxc
    moonlight-qt
    mousepad
    syncthing
    thunar
    wezterm
    yazi
)

positive=0
negative=0

create_fixture() {
    local workspace="$1"
    local family="$2"

    mkdir -m755 "$workspace"

    mkdir -m755 \
        "$workspace/arch" \
        "$workspace/.github" \
        "$workspace/.git" \
        "$workspace/scripts"

    cp -a \
        "$root/arch/$family" \
        "$workspace/arch/$family"

    cp -a \
        "$root/scripts/package-pipeline" \
        "$workspace/scripts/package-pipeline"

    chown -R root:root "$workspace"
    chmod -R a+rX,go-w "$workspace"
}

prepare() {
    local workspace="$1"
    local family="$2"

    bash \
        "$workspace/scripts/package-pipeline/build/prepare-builder-workspace.sh" \
        "$workspace" \
        "$family"
}

expect_failure() {
    local label="$1"
    shift

    if "$@"; then
        echo "FAIL: Unexpected success: $label" >&2
        exit 1
    else
        local status=$?

        if [[ "$status" -eq 126 || "$status" -eq 127 || "$status" -ge 128 ]]; then
            echo "FAIL: Harness or execution failure: $label ($status)" >&2
            exit 1
        fi
    fi

    negative=$((negative + 1))

    echo "PASS: Rejected $label"
}

echo
echo '=== TEN NATIVE POSITIVE PREPARATION CASES ==='

for family in "${families[@]}"; do
    echo
    echo "--- $family ---"

    workspace="$fixture_parent/$family"

    create_fixture "$workspace" "$family"
    prepare "$workspace" "$family"

    test "$(stat -c '%u' \
        "$workspace/build/$family")" = "$(id -u builder)"

    test "$(stat -c '%u' \
        "$workspace/arch/$family")" -eq 0

    cmp \
        "$workspace/arch/$family/PKGBUILD" \
        "$workspace/build/$family/PKGBUILD"

    for protected in \
        "$workspace" \
        "$workspace/arch" \
        "$workspace/.git" \
        "$workspace/.github" \
        "$workspace/scripts" \
        "$workspace/scripts/package-pipeline/build" \
        "$workspace/scripts/package-pipeline/build/prepare-builder-workspace.sh" \
        "$workspace/scripts/package-pipeline/build/verify-builder-access.sh" \
        "$workspace/arch/$family/PKGBUILD" \
        "$workspace/build"
    do
        runuser -u builder -- test ! -w "$protected"
    done

    runuser -u builder -- \
        test -w "$workspace/build/$family/PKGBUILD"

    runuser -u builder -- \
        touch "$workspace/build/$family/.builder-write-probe"

    test -f "$workspace/build/$family/.builder-write-probe"

    expect_failure \
        "$family duplicate preparation" \
        prepare "$workspace" "$family"

    positive=$((positive + 1))

    echo "PASS: $family actual builder boundary."
done

echo
echo '=== NEGATIVE BUILD BOUNDARY CASES ==='

workspace="$fixture_parent/negative-family"
create_fixture "$workspace" thunar

expect_failure \
    'path traversal family' \
    prepare "$workspace" '../thunar'

test ! -e "$workspace/build"

expect_failure \
    'option-like family' \
    prepare "$workspace" '-thunar'

test ! -e "$workspace/build"

expect_failure \
    'unknown package family' \
    prepare "$workspace" 'nonexistent-package'

test ! -e "$workspace/build"

workspace="$fixture_parent/negative-build-link"
create_fixture "$workspace" thunar

mkdir "$workspace/redirected"
ln -s redirected "$workspace/build"

expect_failure \
    'symlinked build parent' \
    prepare "$workspace" thunar

test -z "$(ls -A "$workspace/redirected")"

workspace="$fixture_parent/negative-recipe-link"
create_fixture "$workspace" thunar

mv "$workspace/arch/thunar" "$workspace/arch/redirected"
ln -s redirected "$workspace/arch/thunar"

expect_failure \
    'symlinked recipe directory' \
    prepare "$workspace" thunar

test ! -e "$workspace/build"

workspace="$fixture_parent/negative-writable-script"
create_fixture "$workspace" thunar

chmod 666 \
    "$workspace/scripts/package-pipeline/build/verify-builder-access.sh"

expect_failure \
    'builder-writable trusted helper' \
    prepare "$workspace" thunar

workspace="$fixture_parent/negative-owned-script"
create_fixture "$workspace" thunar

chown builder:builder \
    "$workspace/scripts/package-pipeline/build/verify-builder-access.sh"

expect_failure \
    'builder-owned trusted helper' \
    prepare "$workspace" thunar

workspace="$fixture_parent/negative-acl"
create_fixture "$workspace" thunar

setfacl -m u:builder:rw \
    "$workspace/scripts/package-pipeline/build/verify-builder-access.sh"

expect_failure \
    'builder-writable helper through ACL' \
    prepare "$workspace" thunar

workspace="$fixture_parent/negative-unprivileged"
create_fixture "$workspace" thunar

expect_failure \
    'unprivileged preparation invocation' \
    runuser -u builder -- \
    bash \
        "$workspace/scripts/package-pipeline/build/prepare-builder-workspace.sh" \
        "$workspace" \
        thunar

test ! -e "$workspace/build"

echo
echo '=== QUALIFICATION SUMMARY ==='

echo "Positive boundary cases: $positive"
echo "Negative boundary cases: $negative"

test "$positive" -eq 10
test "$negative" -eq 19

echo 'PASS: All 29 native boundary cases.'

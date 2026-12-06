#!/usr/bin/env bash
# Shared lifecycle for temporary signing and verification keyrings.

cleanup_gnupg() {
    local status=$?
    local cleanup_failed=0
    local agent_socket=""
    local attempt

    trap - EXIT
    trap '' HUP INT TERM

    if [[ -n "${isolated_gnupg_home:-}" ]]; then
        agent_socket="$(
            gpgconf --homedir "$isolated_gnupg_home" \
                --list-dirs agent-socket
        )" || cleanup_failed=1

        if ! gpgconf --homedir "$isolated_gnupg_home" --kill all; then
            echo "Unable to stop isolated GnuPG services" >&2
            cleanup_failed=1
        fi

        # GnuPG shutdown may complete asynchronously.
        if [[ -n "$agent_socket" ]]; then
            for (( attempt=0; attempt<50; attempt++ )); do
                [[ -S "$agent_socket" ]] || break
                sleep 0.1
            done

            if [[ -S "$agent_socket" ]]; then
                echo "Isolated GnuPG agent socket remains" >&2
                cleanup_failed=1
            fi
        fi

        if ! rm -rf -- "$isolated_gnupg_home"; then
            echo "Unable to remove isolated GnuPG home" >&2
            cleanup_failed=1
        fi

        if [[ -e "$isolated_gnupg_home" ||
              -L "$isolated_gnupg_home" ]]; then
            echo "Isolated GnuPG home remains present" >&2
            cleanup_failed=1
        fi
    fi

    if (( status == 0 && cleanup_failed != 0 )); then
        status=1
    fi

    exit "$status"
}

initialize_gnupg() {
    umask 077

    isolated_gnupg_home=""

    trap cleanup_gnupg EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM

    isolated_gnupg_home="$(mktemp -d /tmp/package-gpg.XXXXXXXX)"

    chmod 0700 "$isolated_gnupg_home"

    [[ "$(stat -c '%a' "$isolated_gnupg_home")" == 700 ]]
    [[ "$(stat -c '%u' "$isolated_gnupg_home")" == "$(id -u)" ]]

    export GNUPGHOME="$isolated_gnupg_home"

    unset GPG_AGENT_INFO

    echo "Initialized isolated GnuPG home: $GNUPGHOME"
}

import_repository_public_key() {
    : "${GITHUB_WORKSPACE:?Workspace required}"
    : "${SIGNING_SUBKEY:?Signing fingerprint required}"

    if [[ ! "$SIGNING_SUBKEY" =~ ^[A-Fa-f0-9]{40}$ ]]; then
        echo "Full signing fingerprint required" >&2
        return 1
    fi

    SIGNING_SUBKEY="${SIGNING_SUBKEY^^}"
    export SIGNING_SUBKEY

    local public_key
    local records

    public_key="$GITHUB_WORKSPACE/arch/keys/t4t3z0r-package-signing.asc"

    [[ -f "$public_key" && ! -L "$public_key" ]]

    records="$(gpg --batch --with-colons --show-keys "$public_key")"

    printf '%s\n' "$records" |
        awk -F: '$1 == "fpr" {print $10}' |
        grep -Fxi -- "$SIGNING_SUBKEY" >/dev/null

    gpg --batch --import "$public_key"
}

verify_exact_signature() {
    local signature="$1"
    local payload="$2"
    local status
    local signers

    status="$(gpg --batch --status-fd 1 \
        --verify "$signature" "$payload" 2>/dev/null)" ||
        return 1

    signers="$(printf '%s\n' "$status" |
        awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" {
            print toupper($3)
        }')"

    [[ "$signers" == "$SIGNING_SUBKEY" ]]
}

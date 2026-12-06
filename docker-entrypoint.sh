#!/bin/bash
#
# Creates a token when TOKEN_LABEL is set and no token has that label yet,
# then runs the command. With TOKEN_LABEL unset it only runs the command.
#
#   TOKEN_LABEL           label of the token to create
#   TOKEN_USER_PIN        user PIN, or TOKEN_USER_PIN_FILE: a file with it
#   TOKEN_SO_PIN          security officer PIN, or TOKEN_SO_PIN_FILE
#
# softhsm2-util takes a PIN as an argument only, so the PINs show in the
# process list of the container while the token is created.
set -euo pipefail

# Prints the PIN from the variable $1, or from the file the variable $1_FILE names.
pin() {
    local file_var=$1_FILE
    if [[ -n "${!1:-}" ]]; then
        printf '%s' "${!1}"
    elif [[ -n "${!file_var:-}" ]]; then
        head -n 1 -- "${!file_var}" | tr -d '\r\n'
    fi
}

# Prints the token directory of the configuration SoftHSM reads: the file that
# SOFTHSM2_CONF names, else the user's own, else the default one.
token_dir() {
    local conf=${SOFTHSM2_CONF:-}
    if [[ -z "$conf" ]]; then
        conf=${HOME:-}/.config/softhsm2/softhsm2.conf
        [[ -r "$conf" ]] || conf=/usr/local/etc/softhsm2.conf
    fi
    [[ -r "$conf" ]] || return 0
    sed -n 's/[#\r].*//; s/^[[:space:]]*directories\.tokendir[[:space:]]*=[[:space:]]*\(.*[^[:space:]]\)[[:space:]]*$/\1/p' "$conf" |
        tail -n 1
}

# A token keeps its label padded with spaces to 32 characters, so the spaces
# at the end of a label say nothing: "ci " and "ci" are one label.
label=${TOKEN_LABEL:-}
label=${label%"${label##*[! ]}"}

if [[ -n "$label" ]]; then
    # Containers that start together on one token directory must not each
    # find no token and each create one: SoftHSM accepts two tokens with one
    # label. The lock is on the directory, the thing those containers share.
    dir=$(token_dir)
    lock=
    if [[ -d "$dir" ]]; then
        exec {lock}<"$dir"
        flock "$lock" || echo "docker-entrypoint: no lock on $dir, a container that starts now can create the token too" >&2
    fi

    # The labels of the tokens, one a line, without the padding. The text
    # before a label has a fixed width, so the spaces a label starts with stay.
    labels=$(softhsm2-util --show-slots | sed -n 's/^        Label:            \(.*[^ ]\) *$/\1/p')
    if ! grep -Fxq -- "$label" <<<"$labels"; then
        user_pin=$(pin TOKEN_USER_PIN)
        so_pin=$(pin TOKEN_SO_PIN)
        if [[ -z "$user_pin" || -z "$so_pin" ]]; then
            echo "docker-entrypoint: TOKEN_LABEL needs TOKEN_USER_PIN and TOKEN_SO_PIN, or their _FILE forms" >&2
            exit 1
        fi
        softhsm2-util --init-token --free --label "$label" --pin "$user_pin" --so-pin "$so_pin"
    fi

    # Closed here, or the command would hold the lock for as long as it runs.
    if [[ -n "$lock" ]]; then
        exec {lock}<&-
    fi
fi

exec "$@"

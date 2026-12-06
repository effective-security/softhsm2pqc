#!/bin/bash
#
# Tests the image: the self-test, and what docker-entrypoint.sh does.
#
#   test/image.sh IMAGE
set -euo pipefail

image=${1:?usage: test/image.sh IMAGE}
volume=softhsm2pqc-test-$$
tokens=/usr/local/var/lib/softhsm/tokens
failed=0

trap 'docker volume rm -f "$volume" >/dev/null' EXIT

# check NAME EXPECTED_STATUS EXPECTED_OUTPUT_REGEX docker-run-arguments...
check() {
    local name=$1 want_status=$2 want_output=$3 output status=0
    shift 3
    output=$(docker run --rm "$@" 2>&1) || status=$?
    if [[ $status -eq $want_status ]] && grep -Eq -- "$want_output" <<<"$output"; then
        echo "ok   $name"
    else
        echo "FAIL $name: status $status, expected $want_status and output matching '$want_output'"
        while IFS= read -r line; do echo "     | $line"; done <<<"$output"
        failed=1
    fi
}

pins=(-e TOKEN_USER_PIN=1234 -e TOKEN_SO_PIN=5678)

check "the self-test passes" 0 '^all checks passed$' \
    "$image" softhsm2pqc-selftest

check "the default command lists the slots" 0 '^Slot 0$' \
    "$image"

check "with no TOKEN_LABEL no token is created" 0 'Initialized: +no' \
    "$image"

check "TOKEN_LABEL creates the token" 0 'Label: +ci token *$' \
    -e TOKEN_LABEL='ci token' "${pins[@]}" "$image"

check "the command runs after the token is created" 0 '^done$' \
    -e TOKEN_LABEL=ci "${pins[@]}" "$image" echo 'done'

check "TOKEN_LABEL without the PINs is an error" 1 'needs TOKEN_USER_PIN and TOKEN_SO_PIN' \
    -e TOKEN_LABEL=ci "$image"

check "the PINs are read from files" 0 'Label: +ci *$' \
    -e TOKEN_LABEL=ci -e TOKEN_USER_PIN_FILE=/pins/user -e TOKEN_SO_PIN_FILE=/pins/so \
    --entrypoint /bin/bash "$image" -c \
    'mkdir /pins && echo 1234 > /pins/user && echo 5678 > /pins/so && exec /docker-entrypoint.sh softhsm2-util --show-slots'

check "a user that is not root can create a token" 0 'Label: +ci *$' \
    --user 1000:1000 -e TOKEN_LABEL=ci "${pins[@]}" "$image"

# count_tokens LABEL prints how many tokens on the volume have the label.
count_tokens() {
    docker run --rm -v "$volume:$tokens" "$image" | grep -Ec "Label: +$1 *\$" || true
}

# check_one NAME LABEL: the volume has one token with the label, not more.
check_one() {
    local count
    count=$(count_tokens "$2")
    if [[ $count -eq 1 ]]; then
        echo "ok   $1"
    else
        echo "FAIL $1: $count tokens with the label $2"
        failed=1
    fi
}

# The token directory on a volume: the second container finds the token of
# the first one and does not create another.
check "a token is created on a volume" 0 'Label: +kept *$' \
    -v "$volume:$tokens" -e TOKEN_LABEL=kept "${pins[@]}" "$image"
docker run --rm -v "$volume:$tokens" -e TOKEN_LABEL=kept "${pins[@]}" "$image" >/dev/null
check_one "an existing token is kept" kept

# A token keeps its label padded with spaces, so "padded " is the label "padded".
for _ in 1 2; do
    docker run --rm -v "$volume:$tokens" -e TOKEN_LABEL='padded ' "${pins[@]}" "$image" >/dev/null
done
check_one "a label that ends with a space is found again" padded

# Containers that reach the entrypoint in the same moment: they wait for
# START, so that how long docker takes to start each one does not matter.
start=$(($(date +%s) + 8))
for _ in 1 2 3 4 5 6 7 8; do
    docker run --rm -v "$volume:$tokens" -e TOKEN_LABEL=together "${pins[@]}" -e START="$start" \
        --entrypoint /bin/bash "$image" -c \
        'until (( $(date +%s) >= START )); do sleep 0.01; done; exec /docker-entrypoint.sh true' >/dev/null &
done
wait
check_one "containers that start together create one token" together

exit $failed

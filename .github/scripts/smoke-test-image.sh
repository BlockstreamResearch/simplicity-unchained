#!/usr/bin/env bash
# Starts a built service image and checks that it serves requests through its workers.
# Usage: smoke-test-image.sh IMAGE
set -euo pipefail

image=$1
directory=$(mktemp -d)
container=
cleanup() {
    status=$?
    if [ -n "$container" ]; then
        [ "$status" -eq 0 ] || docker logs "$container"
        docker rm --force "$container" >/dev/null
    fi
    rm -rf "$directory"
}
trap cleanup EXIT

# A throwaway key. The container's user must be able to read the file.
printf '[service]\nport = 30431\nprivate_key = "%s"\nbitcoin_network = "testnet4"\n' \
    "$(openssl rand -hex 32)" >"$directory/config.toml"
chmod 755 "$directory"
chmod 644 "$directory/config.toml"

container=$(docker run --detach --publish 127.0.0.1::30431 \
    --mount "type=bind,src=$directory/config.toml,dst=/app/config.toml,readonly" "$image")
# Fails here if the container has already exited, for example because of a missing library.
address=$(docker port "$container" 30431/tcp) || {
    echo "The container did not stay up" >&2
    exit 1
}
url="http://$address/simplicity-unchained"

for attempt in $(seq 30); do
    curl --silent --fail --output /dev/null "$url/version" && break
    if [ "$attempt" -eq 30 ]; then
        echo "The service did not become ready" >&2
        exit 1
    fi
    sleep 1
done

# Public test keys: BIP-32 accounts of two throwaway seeds.
user_key=tpubDCh9xSXNpSVLTk4ntUBARtRKetfwjmNCK9gmHCAowRPssBAndLori3VT1Wio9VLCafQjJbRVzaoGXnesYXTjQ8WvTg2JEjPivt3urEkWB7c
recovery_key=tpubDCshEXwMFM3FLuFcqnMmERSrW1EQtfBkN6PmiSWpECbHp9xYenvkT6tq9K1LyVtfC5YSPNqHtdzNYgwg92cHG7sNQnetJafAJYQ5fgkcLwJ

# derive CHAIN PROGRAM_BASE64 prints the HTTP status.
derive() {
    curl --silent --show-error "$url/$1/capabilities" |
        jq --arg program "$2" --arg user "$user_key" --arg recovery "$recovery_key" \
            '{contract: {profile, network, program: $program, service_key,
              user_key: $user, recovery_key: $recovery, recovery_delay: {blocks: 144}}}' |
        curl --silent --show-error --output "$directory/reply" --write-out '%{http_code}' \
            --header 'content-type: application/json' --data-binary @- "$url/$1/contract"
}

expect() {
    local description=$1 actual=$2 allowed=$3
    if [[ " $allowed " != *" $actual "* ]]; then
        echo "$description: got HTTP $actual, expected $allowed" >&2
        cat "$directory/reply" >&2
        exit 1
    fi
    echo "$description: HTTP $actual"
}

unit=JA==
# A few dozen bytes whose type inference never finishes.
endless=4+SIECBAgQIECBAgQIECBAgQIECBAgQIECBAgQIECBAgQIECBAgQIECBAgQIECBAgQIECBAgQBx6
for chain in bitcoin liquid; do
    expect "$chain contract" "$(derive "$chain" "$unit")" 200
    expect "$chain endless program" "$(derive "$chain" "$endless")" "504 422"
    expect "$chain contract after it" "$(derive "$chain" "$unit")" 200
done

# Docker kills a container that ignores the stop signal, which gives exit code 137.
docker stop "$container" >/dev/null
exit_code=$(docker inspect --format '{{.State.ExitCode}}' "$container")
if [ "$exit_code" -ne 0 ]; then
    echo "The service did not stop cleanly: exit code $exit_code" >&2
    exit 1
fi
echo "clean stop: exit code $exit_code"

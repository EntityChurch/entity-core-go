#!/bin/bash
# Disk-to-disk folder sync between two live peers, each serving a real
# directory as the host/filesystem root `docs`. Starts the pair with
# peer-manager, runs cmd/disk-sync, and stops the pair it started.
#
# A measurement, not a conformance score: how one disk root is kept the same
# as another peer's is open in the spec (HOST-FILESYSTEM proposal §15.3).
# This drives REVISION pull with the host carrying the bytes; see
# cmd/disk-sync for what each leg does.
#
# Usage:
#   ./scripts/test-disk-sync.sh                 # go and rust, both orders
#   PAIRS="go:rust rust:rust" ./scripts/test-disk-sync.sh
#   ENTITY_RUST_FEATURES=perfile ./scripts/test-disk-sync.sh
#   KEEP=1 ./scripts/test-disk-sync.sh          # leave peers and directories
#   BULK=1 PAIRS=go:go ./scripts/test-disk-sync.sh
#       §15.3's case: hundreds of changes, files copied in and out, a .git
#       directory, each store counted (peers on --storage sqlite; go and rust)
#       FILES=300 ROUNDS=5 NOGIT=1 shape it
#   CANDIDATE=2 PAIRS=go:go ./scripts/test-disk-sync.sh
#       the bulk case under §15.3's candidate 2: a standing subscription at A
#       driving tree puts at B (implies BULK=1)
#   CANDIDATE=2 TWOWAY=1 ...: then a link back from B to A, a change made at
#       B, and one file edited at both ends at once
#   HFS26=1 PAIRS=go:go ./scripts/test-disk-sync.sh
#       HFS-26 (A14-2): B's reverse write loses the first DROP (default 100)
#       file modifications, forced (go and rust: --files-event-drop-modified); a
#       baseline of new files in pulls of BATCH (default 30), then one pull of
#       every file rewritten: missed files are pending, none rolls back.
#       EVENT_BUFFER sets B's buffer as well (a real overflow is rate-bound)
#
# Exit 0 only when every pair's every leg reached the other disk.

set -u

PAIRS="${PAIRS:-go:go go:rust rust:go rust:rust}"
KEEP="${KEEP:-0}"
WAIT="${WAIT:-20s}"
LARGE="${LARGE:-4194304}"
BULK="${BULK:-0}"
HFS26="${HFS26:-0}"
CANDIDATE="${CANDIDATE:-1}"
[ "$HFS26" = "1" ] && BULK=1
[ "$CANDIDATE" != "1" ] && BULK=1
[ "$BULK" = "1" ] && WAIT="${WAIT_BULK:-120s}"
STAMP="$(date +%Y%m%d-%H%M%S)-$$"
SCRATCH="${HOME:?}/.cache/scratch/disk-sync/${STAMP}"
mkdir -p "${SCRATCH:?}"

BIN="${SCRATCH:?}/disk-sync"
if ! go build -o "$BIN" ./cmd/disk-sync; then
    echo "ERROR: cmd/disk-sync did not build" >&2
    exit 2
fi

started=()
cleanup() {
    if [ "$KEEP" = "1" ]; then
        echo "KEEP=1: peers ${started[*]:-none} left running; directories under ${SCRATCH}"
        return
    fi
    for n in "${started[@]}"; do
        go run ./cmd/peer-manager stop "$n" >/dev/null 2>&1
        # peer-manager keeps a stopped peer's state; a sqlite store is MBs.
        case "$n" in ds-*) rm -rf -- "${HOME:?}/.entity/peers/${n:?}" ;; esac
    done
    rm -rf -- "${SCRATCH:?}"
}
trap cleanup EXIT

start_peer() { # name type dir [extra peer-manager args] → prints addr, or nothing
    local storage=()
    [ "$BULK" = "1" ] && storage=(--storage sqlite)
    go run ./cmd/peer-manager start --name "$1" --type "$2" --debug "${storage[@]}" --files "docs:$3" "${@:4}" 2>&1 |
        sed -n 's/.*addr=\([^ ]*\).*/\1/p'
}

store_of() { # name type → the peer's sqlite store, where peer-manager keeps it
    case "$2" in
        go) echo "${HOME:?}/.entity/peers/$1/peer.db" ;;
        rust) echo "${HOME:?}/.entity/peers/$1/store.db" ;;
        *) echo "" ;;
    esac
}

rc=0
for pair in $PAIRS; do
    ta="${pair%%:*}"; tb="${pair##*:}"
    n="ds-${ta}-${tb}-${STAMP##*-}"
    da="${SCRATCH:?}/${n}-a"; db="${SCRATCH:?}/${n}-b"
    mkdir -p "$da" "$db"
    echo "==> A=$ta B=$tb (rust features: ${ENTITY_RUST_FEATURES:-default})"
    a=$(start_peer "${n}-a" "$ta" "$da"); [ -n "$a" ] && started+=("${n}-a")
    bextra=()
    if [ "$HFS26" = "1" ]; then
        bextra=(--files-event-drop-modified "${DROP:-100}")
        [ -n "${EVENT_BUFFER:-}" ] && bextra+=(--files-event-buffer "$EVENT_BUFFER")
    fi
    b=$(start_peer "${n}-b" "$tb" "$db" "${bextra[@]}"); [ -n "$b" ] && started+=("${n}-b")
    if [ -z "$a" ] || [ -z "$b" ]; then
        # A pair that did not start is a failure, never a skip.
        echo "ERROR: a peer did not start (A='$a' B='$b')" >&2
        rc=2
        continue
    fi
    mode=()
    if [ "$BULK" = "1" ]; then
        sa=$(store_of "${n}-a" "$ta"); sb=$(store_of "${n}-b" "$tb")
        if [ -z "$sa" ] || [ -z "$sb" ]; then
            echo "ERROR: no sqlite store for a $ta or $tb peer; BULK runs go and rust" >&2
            rc=2
            continue
        fi
        mode=(-bulk -a-db "$sa" -b-db "$sb" -files "${FILES:-300}" -rounds "${ROUNDS:-5}")
        [ "${NOGIT:-0}" = "1" ] && mode+=(-no-git)
        mode+=(-candidate "$CANDIDATE")
        [ "${TWOWAY:-0}" = "1" ] && mode+=(-two-way)
        [ "$HFS26" = "1" ] && mode=(-hfs26 -a-db "$sa" -b-db "$sb" -files "${FILES:-300}" -batch "${BATCH:-30}")
    fi
    systemd-run --user --scope -q -p MemoryMax=8G -p MemorySwapMax=0 \
        timeout 5700 "$BIN" -a "$a" -a-dir "$da" -b "$b" -b-dir "$db" -wait "$WAIT" -large "$LARGE" "${mode[@]}"
    r=$?
    [ "$r" -ne 0 ] && [ "$rc" -eq 0 ] && rc=$r
    echo
done
exit "$rc"

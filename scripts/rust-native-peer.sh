#!/usr/bin/env bash
# Build rust's `entity` binary natively, for a peer that must run on the host:
# host/workload's runner drives the host's podman, which a peer's container
# does not have (peer-manager start --type rust --workload-runner).
#
#   ./scripts/rust-native-peer.sh [REF] [PATCH]
#
# REF    a rust commit-ish, default origin/dev. Read with `git archive`, so the
#        build is of a pinned commit and rust's working tree is never touched.
# PATCH  optional: a diff applied to the export, for a row's mutation (the
#        mutated peer go has no workload of its own to plant one in).
#
# Prints the line to eval: export ENTITY_RUST_BIN=<path>. Builds under
# ~/.cache/scratch/rust-native-peer/<pin>[-<patch sha>], never /tmp.
#
# Cargo.lock is not tracked in rust (its .gitignore), so the lock its own
# builds resolved is copied from its working tree, and the build is
# --locked --offline: a lock that does not cover the export fails rather than
# resolve something rust never built against.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
rust=${ENTITY_RUST_DIR:-$here/../entity-core-rust}
ref=${1:-origin/dev}
patch=${2:-}

[ -d "$rust/.git" ] || { echo "rust-native-peer: no rust repo at $rust (set ENTITY_RUST_DIR)" >&2; exit 2; }
[ -f "$rust/Cargo.lock" ] || { echo "rust-native-peer: $rust/Cargo.lock is missing: build rust once there first" >&2; exit 2; }
pin=$(git -C "$rust" rev-parse --short=8 "$ref^{commit}") || { echo "rust-native-peer: $ref is not a commit in $rust" >&2; exit 2; }

key=$pin
if [ -n "$patch" ]; then
	[ -f "$patch" ] || { echo "rust-native-peer: no patch at $patch" >&2; exit 2; }
	key=$pin-$(sha256sum "$patch" | cut -c1-12)
fi
root=${XDG_CACHE_HOME:-$HOME/.cache}/scratch/rust-native-peer
dir=$root/$key
target=$root/target # shared: unchanged crates are not rebuilt per mutation

if [ ! -f "$dir/.built" ]; then
	rm -rf "$dir"
	mkdir -p "$dir/src"
	git -C "$rust" archive "$pin" | tar -x -C "$dir/src"
	# git archive stamps the commit time, and cargo judges a local crate fresh
	# when its sources are older than the artifacts in the shared target: a
	# second pin would ship the first one's binary. Stamp them now.
	find "$dir/src" -exec touch -h {} +
	cp "$rust/Cargo.lock" "$dir/src/"
	if [ -n "$patch" ]; then
		# git apply, not patch(1): an atomic host may not have patch, and a
		# missing tool must not read as a patch that does not apply.
		(cd "$dir/src" && git apply -p1 --check "$patch" && git apply -p1 "$patch") >&2 || { echo "rust-native-peer: $patch does not apply to $pin" >&2; rm -rf "$dir"; exit 2; }
	fi
	echo "rust-native-peer: building $key (rust $pin${patch:+ + $(basename "$patch")})" >&2
	(cd "$dir/src" && CARGO_TARGET_DIR=$target CARGO_INCREMENTAL=0 \
		systemd-run --user --scope -q -p MemoryMax=12G -p MemorySwapMax=0 \
		timeout 1800 cargo build --locked --offline -p entity-cli >&2)
	mkdir -p "$dir/bin"
	cp "$target/debug/entity" "$dir/bin/entity"
	printf '%s\n' "$pin" >"$dir/.pin"
	touch "$dir/.built"
fi
echo "export ENTITY_RUST_BIN=$dir/bin/entity"

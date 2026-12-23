#!/usr/bin/env bash
# The teeth of validate-peer's host_workload rows. go holds no workload
# supervisor to plant a bug in, so each row is shown red against rust's,
# built from a pinned export with one patch from scripts/rust-workload-mutations/.
#
#   ./scripts/rust-workload-mutations.sh [IDENTITY] [MUTATION...]
#
# IDENTITY  the validator identity granted host/workload (default wl-a;
#           `go run ./cmd/peer-manager identity init wl-a` makes one).
#           Three more are granted the postures WL-24's ["*"] arm and WL-33's
#           admitting and one-origin arms run as: wl-star (=*), wl-any (reach
#           any), wl-one (reach https://example.org). `identity init` each once.
# MUTATION  patch names without .patch; default every patch in the directory.
#
# For each: build (scripts/rust-native-peer.sh), start a native rust peer with
# the runner on rust's own runtime image, score host_workload, stop it. Read
# each block: the row the patch names is red, and no other row moved. Then
# the unpatched build, every row green. A patch that no longer applies to
# REF (default origin/dev) stops the run: re-cut it against rust's source.
#
# Each build keeps a ~300 MB debug binary under ~/.cache/scratch/rust-native-peer;
# delete those directories when done.
set -uo pipefail
cd "$(dirname "$0")/.."

ident=${1:-wl-a}
shift || true
dir=scripts/rust-workload-mutations
ref=${REF:-origin/dev}
if [ $# -eq 0 ]; then
	set -- $(cd "$dir" && ls *.patch | sed 's/\.patch$//') none
fi
img=$(podman image inspect --format '{{index .RepoDigests 0}}' localhost/entity-core-rust:latest 2>/dev/null) || {
	echo "no localhost/entity-core-rust:latest with a digest: run make build in entity-core-rust" >&2
	exit 2
}

for m in "$@"; do
	echo "=== $m"
	patch=
	[ "$m" = none ] || patch=$PWD/$dir/$m.patch
	line=$(./scripts/rust-native-peer.sh "$ref" $patch) || exit 2
	eval "$line"
	name=wlmut-$m
	addr=$(go run ./cmd/peer-manager start --name "$name" --type rust --debug \
		--workload-runner "$img" --workload-grant "$ident" \
		--workload-grant 'wl-star=*' \
		--workload-grant wl-any --workload-reach wl-any=any \
		--workload-grant wl-one --workload-reach wl-one=https://example.org |
		sed -n 's/.*addr=\([^ ]*\).*/\1/p')
	if [ -z "$addr" ]; then
		echo "the peer did not start" >&2
		exit 2
	fi
	go run ./cmd/validate-peer -addr "$addr" -identity "$ident" -workload-image "$img" \
		-workload-posture-identities wl-star,wl-any,wl-one -category host_workload -failures-only
	go run ./cmd/peer-manager stop "$name" >/dev/null
done

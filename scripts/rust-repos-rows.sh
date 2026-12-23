#!/usr/bin/env bash
# The repos rows (REPOS Am. 9 §13f: C29, C30, C31) against rust, and their
# teeth. go's own peer does not serve app/repos, so each row is shown red
# against rust's, built from a pinned export with one patch from
# scripts/rust-repos-mutations/.
#
#   ./scripts/rust-repos-rows.sh [MUTATION...]
#
# MUTATION  patch names without .patch; default every patch, then none (the
#           unpatched build).
#
# The target is prepared by its host, never through the tree: a write through
# the tree admits nothing (§13f.2). So for each build this script makes three
# directories, starts a native rust peer on one sqlite store with
# --serve-repos and --repo-dir for each (the host's own commit, at every
# start), and restarts it twice, changing hello/f.txt before each start:
#
#   hello    three versions, f.txt changed in each (C29, C31)
#   private  secret.txt, its bytes admitted only for private (C30)
#   shared   the repository C30 writes x.txt into through the tree
#
# then scores -category repos -repos-fixture hello,private,shared, stops the
# peer, and deletes the peer's directory and the fixture. Read each block: the
# row the patch names is red, and no other row moved; unpatched, every row
# green. A patch that no longer applies to REF (default origin/dev) stops the
# run: re-cut it against rust's source.
set -uo pipefail
cd "$(dirname "$0")/.."

dir=scripts/rust-repos-mutations
ref=${REF:-origin/dev}
ident=${IDENTITY:-framework-admin}
if [ $# -eq 0 ]; then
	set -- $(cd "$dir" && ls *.patch | sed 's/\.patch$//') none
fi
scratch=${XDG_CACHE_HOME:-$HOME/.cache}/scratch/rust-repos-rows

for m in "$@"; do
	echo "=== $m"
	patch=
	[ "$m" = none ] || patch=$PWD/$dir/$m.patch
	line=$(./scripts/rust-native-peer.sh "$ref" $patch) || exit 2
	eval "$line"
	name=rrrows-$m-$(date +%s)
	fx=$scratch/$name
	mkdir -p "$fx/hello" "$fx/private" "$fx/shared"
	printf 'g\n' >"$fx/hello/g.txt"
	printf 'the private bytes of %s\n' "$name" >"$fx/private/secret.txt"
	printf 'shared\n' >"$fx/shared/README"
	addr=
	for v in 1 2 3; do
		printf 'f, version %s\n' "$v" >"$fx/hello/f.txt"
		[ "$v" = 1 ] || go run ./cmd/peer-manager stop "$name" >/dev/null
		addr=$(go run ./cmd/peer-manager start --name "$name" --type rust --debug --storage sqlite \
			--serve-repos --repo-dir "hello=$fx/hello" --repo-dir "private=$fx/private" --repo-dir "shared=$fx/shared" |
			sed -n 's/.*addr=\([^ ]*\).*/\1/p')
		if [ -z "$addr" ]; then
			echo "start $v: the peer did not start (log: ~/.entity/logs/$name.log)" >&2
			exit 2
		fi
	done
	# Each start printed what it committed; three versions of hello, or the
	# rows have nothing to read.
	grep -h "repo hello from" "$HOME/.entity/logs/$name.log" | sed 's/^ */  /'
	go run ./cmd/validate-peer -addr "$addr" -identity "$ident" \
		-repos-fixture hello,private,shared -category repos -failures-only
	go run ./cmd/peer-manager stop "$name" >/dev/null
	rm -rf "$fx" "$HOME/.entity/peers/$name"
done

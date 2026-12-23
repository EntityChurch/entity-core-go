#!/usr/bin/env bash
# The teeth of validate-peer's host_process rows, on the wire. Each mutation
# in ext/hostprocess (mut_*.go) and ext/hostprocess/internal/vt names the
# rows it must turn red; this builds a go peer under each tag (peer-manager
# keys a binary by GOFLAGS), scores host_process in PASS 10's posture, and
# compares the rows that failed with the rows expected.
#
#   ./scripts/host-process-mutations.sh [IDENTITY] [MUTATION...]
#
# IDENTITY  the validator identity granted host/process (default
#           framework-admin, validate-complete.sh's ADMIN_ID).
# MUTATION  tag names without mut_; default every one in the table below,
#           then the unmutated build (every row green).
#
# Exit 1 if any build fails a row it should not, or passes one it should
# fail; exit 2 if a peer does not start or the validator prints no score.
# A mutation is in-process only when its row cannot reach it on the wire;
# such a tag is not listed here, and its test says so.
set -uo pipefail
cd "$(dirname "$0")/.."

ident=${1:-framework-admin}
shift || true

# tag → the rows it turns red, space-separated, sorted.
declare -A want=(
	[noresizeitem]="proc_29_a_resize_is_an_item_in_the_log"
	[samesizelogged]="proc_29_a_resize_is_an_item_in_the_log"
	[noanswer]="proc_30_the_bridge_answers_the_program_once"
	[noscreenatdrop]="proc_31_the_screen_rebuilds_what_a_drop_removed"
	[noscreenatend]="proc_32_an_ended_terminal_shows_how_it_was_left"
	[wholepenerase]="proc_31_the_screen_rebuilds_what_a_drop_removed proc_32_an_ended_terminal_shows_how_it_was_left"
	[droppendingwrap]="proc_32_an_ended_terminal_shows_how_it_was_left"
	[privatesequences]="proc_31_the_screen_rebuilds_what_a_drop_removed proc_32_an_ended_terminal_shows_how_it_was_left"
	[none]=""
)
if [ $# -eq 0 ]; then
	set -- noresizeitem samesizelogged noanswer noscreenatdrop noscreenatend wholepenerase droppendingwrap privatesequences none
fi

rc=0
for m in "$@"; do
	if [ -z "${want[$m]+set}" ]; then
		echo "host-process-mutations: no expectation for $m: add it to the table" >&2
		exit 2
	fi
	flags=
	[ "$m" = none ] || flags=-tags=mut_$m
	name=hpmut-$m
	addr=$(GOFLAGS=$flags go run ./cmd/peer-manager start --name "$name" --type go --debug --host-process \
		--host-process-grant "$ident=/bin/sh,/bin/echo,/nonexistent/host-process-program:terminal" \
		--host-process-grant "$ident=*" 2>/dev/null | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
	if [ -z "$addr" ]; then
		echo "host-process-mutations: the $m peer did not start" >&2
		exit 2
	fi
	out=$(go run ./cmd/validate-peer -addr "$addr" -identity "$ident" -category host_process -failures-only 2>&1)
	go run ./cmd/peer-manager stop "$name" >/dev/null 2>&1
	if ! printf '%s\n' "$out" | grep -q '^host_process '; then
		echo "host-process-mutations: $m: the validator printed no score" >&2
		printf '%s\n' "$out" | tail -5 >&2
		exit 2
	fi
	got=$(printf '%s\n' "$out" | sed -n -E 's/^\s+FAIL ([a-z0-9_]+).*/\1/p' | sort | tr '\n' ' ' | sed 's/ $//')
	exp=$(printf '%s\n' ${want[$m]} | sort | tr '\n' ' ' | sed 's/ $//')
	if [ "$got" = "$exp" ]; then
		echo "ok   $m: red ${exp:-(none)}"
	else
		echo "FAIL $m: red [${got}], want [${exp}]"
		rc=1
	fi
done
exit $rc

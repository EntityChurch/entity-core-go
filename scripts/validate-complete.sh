#!/usr/bin/env bash
# Validate a peer with EVERY surface turned on.
#
# WHY THIS EXISTS
#
# The plain `validate-peer -addr <a>` invocation does not exercise the whole
# suite. Several categories are gated on the peer being STARTED with a surface
# enabled and the validator being PASSED the matching flag, and when either is
# missing those checks skip. A default run against a bare peer scores 1458 with
# 10 F and 26 S; this one scores 1566 · 0F · 0S in pass 1, plus 55 in pass 2 and
# 12 in pass 3 (go, measured at the commit that added this line, under BOTH
# content_hash_formats). The difference is not noise — it is:
#
#   - the LOCAL-FILES read/write/list/delete round-trip and frame-budget chunking
#   - the published-root / manifest / HTTP-poll serving face
#   - origination (the peer DISPATCHING, not just answering)
#   - §7a concurrent-reentry attestation
#   - the §5.4 keepalive-escalation and §4.1 reconnect/retry vectors
#
# Those checks are not decorative: the first fully-configured run of this script
# surfaced failures in the registry and published-root vectors that no default
# run had ever executed. A suite that silently omits them does not report a
# smaller number — it reports a different claim.
#
# THIS PROJECT IMPLEMENTS EVERYTHING. An unimplemented surface is an untested
# surface, so the target here is zero skips and zero failures. Do not close a
# gap with -allow-skip; close it by configuring the surface or building it.
#
# Usage:
#   ./scripts/validate-complete.sh                 # start a Go peer, validate it
#   ./scripts/validate-complete.sh rust            # ditto against a rust peer
#   ./scripts/validate-complete.sh python
#
# Env:
#   KEEP=1     leave the peers running afterwards (default: stop them)
#   PARALLEL=0 run passes 6 and 8 after pass 7, in sequence (default 1: they
#              run beside pass 1, on POLL_PORT+3/+7 and PI_PORT+1/+2)
#   EXTRA=...  extra flags appended to validate-peer
#   HASH_TYPE=sha384
#              run the whole thing on a SHA-384 home content_hash_format
#              (V7 §1.2). Sets --hash-type on EVERY peer and -hash-format on
#              the validator, because §1.2a makes a single-format network the
#              supported deployment and a mix of homes the experimental
#              two-address-space mode — starting one peer SHA-384 and leaving
#              the rest SHA-256 would be testing the non-v1 case by accident.
#
#              Worth running, not decorative: `--hash-type sha384` shipped in
#              all three implementations long before anything ever set it, and
#              the first run under it found ComputePubkeyHash authoring pubkey
#              hashes under SHA-256 on a SHA-384 peer. Everything a default run
#              exercises, it exercises under exactly one format.
#
#              AGAINST A GO PEER THIS IS A GATE, NOT A DIAGNOSTIC. Arch ruled
#              both blocking gaps on 2026-08-10 (NETWORK §6.5.3.1 the hex length
#              follows its own format byte and is never assumed; SIGNALING §6.3
#              drops the fixed-33 on inner_content_hash) and set the promotion
#              condition explicitly: sha384 becomes a gate once the impl lands
#              the ruling and the validator's own SHA-256 assumptions land with
#              it. Go did both at e166971. Run it; treat a failure as a failure.
#
#              AND FOR TWO DAYS NOBODY DID. Promoted to a gate 2026-08-10, first
#              measured 2026-08-12 (e): it was **1 F**, and had been the whole
#              time — published_root.v5_outbound_dial, `signer
#              ecf-sha256:ef55… ≠ pinned identity ecfv1-sha384:f2ed…`, the
#              validator deriving the publisher's identity under its own home
#              format while the publisher authored it at the §4.5a item 1a
#              floor. Two more of the same defect were invisible until
#              core/entity started refusing the construction. All three fixed;
#              this run is now 1571 · 0F · 0S · 0W / 633 / 55 / 19, exit 0 on
#              all four passes.
#
#              THE LESSON IS NOT THE BUG. A gate whose number no tracker carries
#              is indistinguishable from one nobody runs — the same class as a
#              conformance profile nothing invokes (G-2/G-2a). docs/status/
#              WORK-STATUS.md §1 now has a row for this run, and it is not
#              redundant with the SHA-256 row: every check exercises exactly one
#              format, so a home-format defect is reachable ONLY here.
#
#              This block previously read "IT DOES NOT PASS TODAY, AND THAT IS
#              THE FINDING — 27 F + 1 S in pass 1, 13 F in pass 2 at 502ac9c."
#              Every word of that was true when written and false four commits
#              later. It is left named rather than quietly deleted because a
#              measurement pinned to a commit that has since moved is the
#              stale-build-state defect this repo keeps catching in OTHER
#              people's text (AGENTS.md, "Verify build state before you assert
#              it"), and it is worth one recorded instance of catching it in
#              our own.
#
#              STILL A DIAGNOSTIC AGAINST `rust` / `python`, and the reason is
#              a build-state fact with a pin, not an assumption: at
#              entity-core-rust b8e0ae2 the poll route is still
#              `content/{hex33}` (core/peer/src/http_live.rs) and
#              bindings/ffi/src/hash.rs still rejects `hex.len() != 66`, so a
#              SHA-384 run against a rust peer measures the pre-ruling gate.
#              Re-read that tree before trusting this sentence — it decays the
#              moment rust commits.

set -euo pipefail
cd "$(dirname "$0")/.."

# Impl is the POSITIONAL arg, never $TYPE. The env-var form reads natural
# (`TYPE=rust ./validate-complete.sh`) and is the exact footgun that shipped a
# perfect go score labelled as rust this cycle: $TYPE gets overwritten by
# ${1:-go} below, so the run silently measures go. Refuse it loudly rather than
# print a plausible wrong number.
_ENV_TYPE="${TYPE:-}"
TYPE="${1:-go}"
if [ -n "$_ENV_TYPE" ] && [ "$_ENV_TYPE" != "$TYPE" ]; then
    echo "REFUSING TO RUN: impl is the POSITIONAL arg, not \$TYPE." >&2
    echo "  You exported TYPE=$_ENV_TYPE, but this script reads \$1 (='$TYPE')." >&2
    echo "  As written it would measure '$TYPE' and print it as a '$_ENV_TYPE' score." >&2
    echo "  Run:  ./scripts/validate-complete.sh $_ENV_TYPE" >&2
    exit 2
fi
STAMP="c$$"
# The validator's named identity, for the two passes that need one: PASS 10
# grants it host/process with the programs its rows start (a grant with no
# allowances starts none, process Am. 5 16.4), and PASS 7b arms it as admin.
# Every other pass runs as the default identity under the open-access grant,
# which covers host/filesystem (EXTENSION-HOST-FILESYSTEM 0.2: the grant is
# read as the core reads it). Seeding a policy entry for the validator's
# identity caps its capability `request` (core §6.2: at request the entry is
# the per-peer ceiling), so a narrow seed in pass 1 fails every row that mints
# outside it.
ADMIN_ID=framework-admin
# The tree this run measures. peer-manager builds entity-peer from the working
# tree at every start, so a Go file changed mid-run — an edit, a stash, a
# checkout — puts a different binary under a later pass. The run then measured
# more than one tree, and its exit 0 would claim one. Docs may change freely,
# committed or not: the signature is HEAD's Go blobs, never the commit id, so a
# docs-only commit no longer refuses a run (it did until 2026-11-28, and the
# sentence above said otherwise).
tree_sig() {
    {
        git ls-tree -r HEAD | grep -E $'\t(.*\\.(go|mod|sum)|go\\.work)$'
        git diff HEAD --binary -- '*.go' '*.mod' '*.sum' go.work
        git ls-files -o --exclude-standard -- '*.go' | LC_ALL=C sort | xargs -r sha256sum
    } 2>&1 | sha256sum | cut -c1-16
}
# Fail closed on its own input: without git, both signatures would hash the same
# error and agree, and the check would pass while measuring nothing.
if ! git rev-parse --verify -q HEAD >/dev/null; then
    echo "validate-complete: cannot read the git tree here, so it cannot tell whether the tree" >&2
    echo "  changed under the run; refusing to measure. Run it from the entity-core-go checkout." >&2
    exit 2
fi
# Count, never grep -q: under pipefail an early-exiting grep SIGPIPEs ls-tree
# and the pipeline reads as no match (it refused every run that way once).
GO_BLOBS="$(git ls-tree -r HEAD | grep -cE $'\t(.*\\.(go|mod|sum)|go\\.work)$' || true)"
if [ "${GO_BLOBS:-0}" -eq 0 ]; then
    echo "validate-complete: HEAD lists no Go source, so the tree signature would hash nothing" >&2
    echo "  and agree with itself; refusing to measure." >&2
    exit 2
fi
TREE_AT_START="$(tree_sig)"
TARGET="vc-${STAMP}"
REF="vcref-${STAMP}"
FILES_DIR="$(mktemp -d)"
POLL_PORT="${POLL_PORT:-9451}"
PI_DIR="$(mktemp -d)"
PI_PORT="${PI_PORT:-9401}"

# The transport floor (PROPOSAL-POST-0.8.3.30-B §3): a listening peer serves
# ecs over WebSocket and publishes that address, scored by
# negotiation.floor_websocket_listener, which dials the websocket profile the
# target publishes. A go peer does both with no flag. rust's listener is off
# unless --ws-addr is given, so a rust target gets one on its http-poll port
# + 10; whether rust publishes it is what the row then measures. python has
# no WebSocket listener, and its row FAILs until it does.
ws_peer_args() { # <http-poll-port>
    case "$TYPE" in rust) echo "--ws-addr 127.0.0.1:$(( $1 + 10 ))" ;; esac
}

# Home content_hash_format for every peer, and the matching validator
# advertisement. Empty (the default) leaves both alone so the SHA-256 path is
# byte-for-byte what it always was.
HASH_ARGS_PEER=()
HASH_ARGS_VALIDATE=()
if [ -n "${HASH_TYPE:-}" ]; then
    HASH_ARGS_PEER=(--hash-type "$HASH_TYPE")
    HASH_ARGS_VALIDATE=(-hash-format "$HASH_TYPE")
fi

# C1=1 — a DIAGNOSTIC, not the gate (py -23-b §4 item 1). Pass 1's whole
# surface with the target at a SHA-384 home and the validator and reference
# peer at the floor, so every connection negotiates below the target's home.
# PASS 9 drives only active_format in this configuration; a defect that
# re-addresses a received entity under the home (subscribe, continuation,
# capability, attestation) shows only here. Runs passes 1 and 1b, then stops.
# It sets the formats itself, so HASH_TYPE is refused rather than half-applied.
C1="${C1:-0}"
TARGET_HASH_ARGS=("${HASH_ARGS_PEER[@]}")
if [ "$C1" = "1" ]; then
    if [ -n "${HASH_TYPE:-}" ]; then
        echo "FATAL: C1=1 runs the target at sha384 and the validator at the floor; unset HASH_TYPE." >&2
        exit 2
    fi
    TARGET_HASH_ARGS=(--hash-type sha384)
elif [ "$C1" != "0" ]; then
    echo "FATAL: C1=$C1 — the only values are 0 and 1." >&2
    exit 2
fi

# Every pass runs the session (operator, 2026-10-13). Passes 1-5 and 7 run
# over TARGET_CHANNEL's binding, ecs unless the operator names plain
# (scripts/lib/channel.sh); pass 6 runs plain for a target that has built it.
# shellcheck source=lib/channel.sh
. "$(dirname "$0")/lib/channel.sh"
# A target started without plain must refuse it (§4.4 rule 3): pass 1 says
# so, which declares the row. Under TARGET_CHANNEL=plain it was started with.
PLAIN_REFUSED_VALIDATE=()
[ "${#CH_PEER[@]}" -eq 0 ] && PLAIN_REFUSED_VALIDATE=(-plain-refused)

# Every peer this run starts is named <role>-${STAMP}, and teardown stops them
# by the stamp. It listed names by hand until 2026-10-16 and missed six of the
# twelve (vcns, vcreg, vcrsb, vccs, vctl, vctlref): a run interrupted inside
# passes 2-5 or 8 left them up, holding the fixed ports the next run needs.
# INT/TERM/HUP exit through the trap; a SIGKILL cannot, and
# `peer-manager prune` lists what one leaves behind.
cleanup() {
    if [ "${KEEP:-0}" != "1" ]; then
        go run ./cmd/peer-manager stop --suffix "-${STAMP}" >/dev/null 2>&1 || true
    fi
    rm -rf "$FILES_DIR" "$PI_DIR" "${PAR_DIR:-}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# A real file so the LOCAL-FILES round-trip has something to read, and a
# writable root so write/delete and the frame-budget chunking check can run.
mkdir -p "$FILES_DIR/docs"
printf 'entity-core-go validate-complete fixture\n' > "$FILES_DIR/docs/fixture.txt"
# PASS 7's A and B each get a root of their own: CONTENT v3.9 OC-8's two-peer
# row writes the same bytes at both and carries A's blob to B.
mkdir -p "$FILES_DIR/mpa" "$FILES_DIR/mpb"

# The peer-issued fixture registry (PROPOSAL-PEER-ISSUED-REGISTRY-BACKEND §6).
#
# The target must be started with the registry ALREADY PINNED, before the
# validator stands the fixture server up — which works only because the
# registry's peer-id is a deterministic constant of the generator's fixed
# seed. Read it out of the bundle rather than hard-coding it, so a
# regenerated bundle can never silently drift from the pin.
#
# `-wire` (not the default cohort bundle) is required: the cohort bundle puts
# all six vectors on ONE name as the cross-impl NFC/byte-equality pin, and
# against a single long-lived peer the backend's cacheOnResolve then makes
# each vector resolve the previous vector's leftovers. The validator refuses a
# cohort bundle rather than reporting six green checks that measured nothing.
# Armed where `--peer-issued-registry` exists — now all three. Python landed
# the pin on 2026-08-08 (trust root + §4 chain entry, both halves); Rust's live
# remote-read seam landed at 5c58195 (RegistryTreeReader + HttpPollRegistryReader),
# so its pin reaches the wire rather than resolving against the local store.
#
# Until that seam existed the category SKIPped against rust deliberately:
# pinning a peer whose remote-read surface is genuinely absent reports six MUST
# failures against something that is not there — a false cross-impl finding of
# exactly the kind this repo has withdrawn before. The gate closed on UNBUILT,
# not on impl identity, so building the surface is what opens it.
PI_ARGS_PEER=()
# EXTENSION-INBOX §3.2a: go builds carried admission, so its inbox_carried_admission
# control must execute there. NOT APPLICABLE is a FAIL for go, and a harness
# that breaks the control cannot report a clean go run. rust and python
# report NOT APPLICABLE (a WARN) until they build §3.2a.
REQ_CARRIED_VALIDATE=()
if [ "$TYPE" = "go" ]; then
    REQ_CARRIED_VALIDATE=(-require-carried-admission)
fi
# The same array carries EXTENSION-REVISION fetch client mode (A-67 §14.1):
# go and python build it, so revision.client_fetch_authorized_as_pull must
# not read NOT APPLICABLE there. rust has no client mode and reads it (a WARN).
if [ "$TYPE" = "go" ] || [ "$TYPE" = "python" ]; then
    REQ_CARRIED_VALIDATE+=(-require-fetch-client)
fi
# Live http is fenced at every seat (arch ROUTING-2026-11-16-h §2): PASS 7 still
# starts each peer with --http-addr, and post_unprotected and
# cross_peer_http_subscription probe that the fence holds there; their
# dependent rows read NOT APPLICABLE (a WARN) at all three.
PI_ARGS_VALIDATE=()
if [ "$TYPE" = "go" ] || [ "$TYPE" = "python" ] || [ "$TYPE" = "rust" ]; then
    echo "==> peer-issued fixture registry bundle"
    go run ./cmd/peerissued-fixtures -wire -out "$PI_DIR" >/dev/null
    PI_PID=$(cat "$PI_DIR/registry/peer_id.txt")
    echo "    registry $PI_PID → http://127.0.0.1:${PI_PORT}"
    PI_ARGS_PEER=(--peer-issued-registry "${PI_PID}@http://127.0.0.1:${PI_PORT}")
    PI_ARGS_VALIDATE=(-peer-issued-bundle "$PI_DIR" -peer-issued-addr "127.0.0.1:${PI_PORT}")
else
    echo "==> peer-issued fixture registry: SKIPPED for $TYPE"
    echo "    --peer-issued-registry is unavailable for $TYPE; the six"
    echo "    REG-PEERISSUED-* vectors will skip rather than fail an unbuilt surface."
fi

# PASS 0 — the conformance corpora, before any peer starts.
#
# A-3, closed 2026-08-12. This is a STATIC artifact check: it decodes the
# corpus, re-derives every crypto vector, and asserts the file sha. It needs no
# peer, so it runs first and fails fast — a bad corpus invalidates every
# cross-impl claim made against it, and finding that out after four peer passes
# is four passes too late.
#
# It is wired here rather than left as a manual command because that is the
# defect that produced A-3 in the first place: the corpus was generated once by
# a script that was never committed, drifted from its source for two months, and
# nothing noticed — because nothing ran. A verifier nobody invokes is the same
# class as the SHA-384 gate nobody read (G-9) and the core profile nothing ran
# (G-2). If it is not in the gate, it is not a check.
#
# TWO ASSERTIONS, AND THEY ARE DIFFERENT. Running only the first is what let the
# corpus drift:
#   artifact-is-expected     — the committed .cbor matches its pinned sha256.
#   source-produces-artifact — re-encoding the committed .diag reproduces it.
# The F16 correction landed in the .cbor and never in the .diag; both files
# stayed internally plausible and the corpus verified 52/0 against itself for
# two months. Only the second assertion can see that.
#
# Both now live in ONE contract (`cmd/internal/corpus`) applied to EVERY
# registered corpus, rather than in one corpus's builder. See CONFORMANCE-
# STANDARD.md §2.
echo "==> PASS 0 — the conformance corpora (static; no peer)"
RC0=0
# Guard on the spec repo's test-vectors dir, NOT a single corpus subdir. The
# crypto-agility corpus was de-versioned (v767/ deleted at core-protocol
# b4ea610, ROUTING-2026-08-22-a); guarding on the parent covers both registered
# corpora and cannot go silently stale when one corpus's dir name changes again.
if [ -d "../entity-core-protocol/specs/test-vectors" ]; then
    set +e
    # ONE CONTRACT, EVERY CORPUS. `corpus-check` holds each registered corpus to
    # the same three assertions — artifact-is-expected (pinned sha),
    # source-produces-artifact (re-encode), and copies-agree. Registry:
    # cmd/internal/corpus.
    #
    # This replaced a per-corpus process. crypto-agility had both gates while
    # ecf-conformance — 71 vectors against 13, and the more widely vendored —
    # had NEITHER: its only test read the .cbor and never the .diag, so the
    # exact drift that hid for two months on the first corpus was structurally
    # undetectable on the second. Adding a corpus is now a registry entry, not
    # a third process.
    go run ./cmd/corpus-check
    RC0=$?
    if [ "$RC0" -eq 0 ]; then
        echo "    crypto-agility depth (re-derives every crypto vector):"
        # Layered ON TOP of the contract, not instead of it: this one decodes
        # the agility corpus and re-derives all 13 vectors' hashes, signatures
        # and key material. Corpus-specific by nature — the contract is the
        # floor every corpus meets, this is the depth one corpus has.
        go run ./cmd/agility-corpus-verify
        RC0=$?
    fi
    set -e
else
    SKIP0=1
    echo "    SKIPPED — ../entity-core-protocol is not present."
    echo "    This is the spec repo's artifact; without it there is nothing to verify."
    echo "    Clone the sibling to run this pass. Not an allowlisted skip: it is an"
    echo "    absent input, and it is reported rather than silently passed."
fi
echo

# PASS 0b — the conformance register, also static, also before any peer.
#
# The corpus checks assert that the VECTORS are what they claim. This asserts
# that the CHECKS are: every check declares a spec citation, and this resolves
# each one against the live spec trees. A citation to a section that does not
# exist is a check whose grounds cannot be read — the oracle still runs it, the
# peer still passes or fails it, and nobody can say against what.
#
# It is a RATCHET, not a pass/fail on the whole register: a large minority of
# citations do not resolve today (proposals, guides, sections with no document
# named), and those are pinned in the committed baseline. What fails the gate is
# a NEW one — a citation that stops resolving because the spec moved under it,
# which is precisely the drift no amount of review catches.
#
# Runs against the sibling spec trees, read-only. Skipped, loudly, without them.
echo "==> PASS 0b — conformance register (static; no peer)"
RC0B=0
if [ -d "../entity-core-protocol/specs" ] && [ -d "../entity-system-architecture/specs" ]; then
    set +e
    go run ./cmd/conformance-register -check
    RC0B=$?
    set -e
else
    SKIP0B=1
    echo "    SKIPPED — a sibling spec tree is not present."
    echo "    The register resolves citations against ../entity-core-protocol and"
    echo "    ../entity-system-architecture. Without them every citation would read as"
    echo "    unresolved, which is a missing checkout reported as a thousand findings."
fi
echo

echo "==> reference peer (origination / A-role target)"
REF_ADDR=$(go run ./cmd/peer-manager start --name "$REF" --type go --debug \
    "${HASH_ARGS_PEER[@]}" \
    "${CH_PEER[@]}" \
    | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
echo "    $REF_ADDR"
if [ -z "$REF_ADDR" ]; then
    echo "validate-complete: HARNESS FAILURE: the reference go peer did not start; nothing was measured" >&2
    exit 2
fi

# Every surface the suite knows how to gate on:
#   --signaling-node   §4/§5 rendezvous node (the punch carrier)
#   --validate         §7a echo + dispatch-outbound scaffold (concurrent reentry)
#   --publish-root     signed system/peer/published-root on every root change
#   --http-poll-addr   exposes the manifest + content on the wire
#   --serve-closure-root
#                      the content scope, and the ONLY one of the three that is
#                      correct alongside --publish-root. Getting here took two
#                      wrong tries, both of which the suite caught:
#                        --serve-namespace  → v5_outbound_dial and
#                          v7_trie_closure_content_get 404 on the signature
#                          pointer and the root hash. §6.5.6 Amendment 10 makes
#                          the CLOSURE of the signed root the serving floor once
#                          signed_pointer is advertised; trie nodes are
#                          hash-linked, not path-bound (V7 §1.7), so a namespace
#                          scope cannot serve a CHAMP interior node.
#                        --serve-scope-whole-store → the four T4 checks fail,
#                          because if everything is in scope then nothing is
#                          out of scope and "out-of-scope MUST 404" is
#                          unsatisfiable. It is also a DEBUG opt-in that logs a
#                          startup warning.
#                      Closure scope satisfies both: the signed root's closure is
#                      served, everything else 404s.
#   --files            a writable HOST-FILESYSTEM root (go, rust, python)
#   --publish-descriptors
#                      arms DOMAIN-LOCAL-FILES §10.5 V3 (file reads write
#                      system/content/descriptor/{hash} into the tree). Without
#                      it v3_descriptor_publish_exercised WARNs "not exercised"
#                      — a behavioral check quietly not running, which is the
#                      exact class this script exists to eliminate.
#   --keepalive        a short §2.3 envelope so §5.4 escalation is observable

# FAIL CLOSED on the http-poll listener's config BEFORE the peer starts. If
# POLL_PORT (target, pass 1) or POLL_PORT+1 (NS_PORT, pass 2's serving target)
# is already bound — a leftover peer, a sibling squatting it, the same
# cross-session collision class as PI_PORT 9401 — entity-peer logs
# "WARNING: http-poll listener: … address already in use" and CONTINUES with no
# content server, so serving_mode 404s EVERY in-scope serve (~23 checks) and the
# gate scores them as conformance FAILs indistinguishable from a real defect. The
# peer's warn-and-continue is a fail-open; the gate must fail closed for it. This
# is a PRE-flight check (the port must be FREE now), not an after-start liveness
# probe — a squatted port IS listening, so "something answers" cannot tell the
# target's own listener from the squatter's. Cost a bisect to attribute on
# 2026-09-04.
# FAIL CLOSED on a FIXED listener port that sits inside the kernel's EPHEMERAL
# source-port range: a free-now port there can be grabbed mid-run by an outbound
# connection (the suite's own load test does exactly this), and the peer's
# listener then dies with EADDRINUSE ONE PASS LATER — presenting as "the peer
# won't come up" right after whatever change ran that pass, a regression story
# that is really a harness collision (py nearly mis-attributed it 2026-09-12,
# [Errno 98]; routed the guard to go). The pre-flight free-port probe above
# cannot see this because the port IS free at start. go's defaults (9451/9401)
# sit below the range, so this only fires on an operator-supplied ephemeral port.
# Fail-closed on OWN config: if the range file is unreadable we WARN and proceed
# (missing input is distinguishable from a pass), not silently skip.
if [ -r /proc/sys/net/ipv4/ip_local_port_range ]; then
    read -r EPH_LO EPH_HI < /proc/sys/net/ipv4/ip_local_port_range
    for probe in "${POLL_PORT}:POLL_PORT" "$((POLL_PORT + 1)):NS_PORT" "${PI_PORT}:PI_PORT"; do
        p="${probe%%:*}"; name="${probe##*:}"
        if [ "$p" -ge "$EPH_LO" ] && [ "$p" -le "$EPH_HI" ]; then
            echo "ABORT: ${name}=${p} is inside the kernel ephemeral source-port range (${EPH_LO}-${EPH_HI})." >&2
            echo "       A fixed listener there will collide with an outbound source port grabbed mid-run," >&2
            echo "       and the peer dies with EADDRINUSE a pass later — a false regression story." >&2
            echo "       Re-run with ports below ${EPH_LO}:  POLL_PORT=9451 PI_PORT=9401 $0 $TYPE" >&2
            exit 2
        fi
    done
else
    echo "WARN: /proc/sys/net/ipv4/ip_local_port_range unreadable — skipping the ephemeral-range port guard." >&2
fi

# PI_PORT is probed too whenever the peer-issued fixture registry is in use. It
# was not until 2026-10-06: the ephemeral-range guard above named it, this
# free-now probe did not, and AGENTS.md said both pre-flighted it. A stray peer
# from another session on PI_PORT then made peerissued-fixtures fail to bind and
# the gate scored the six REG-PEERISSUED-* rows as FAILs (PASS 1 exit 1) instead
# of aborting here with exit 2.
FREE_PROBES=("${POLL_PORT}:target(pass1)" "$((POLL_PORT + 1)):NS_PORT(pass2)" "$((POLL_PORT + 2)):CS_PORT(pass5)" "$((POLL_PORT + 3)):SS_PORT(pass6)" "$((POLL_PORT + 4)):MP_A_HTTP(pass7)" "$((POLL_PORT + 5)):MP_B_HTTP(pass7)" "$((POLL_PORT + 6)):MP_C_HTTP(pass7)" "$((POLL_PORT + 7)):TL_PORT(pass8)")
if [ "${#PI_ARGS_VALIDATE[@]}" -gt 0 ]; then
    FREE_PROBES+=("${PI_PORT}:PI_PORT(peer-issued registry)" "$((PI_PORT + 1)):PI_PORT+1(pass6 registry)" "$((PI_PORT + 2)):PI_PORT+2(pass8 registry)")
fi
for probe in "${FREE_PROBES[@]}"; do
    p="${probe%%:*}"; role="${probe##*:}"
    if (exec 3<>"/dev/tcp/127.0.0.1/${p}") 2>/dev/null; then
        # NB: close fd 3 with a bare `exec 3>&-` — do NOT append `2>/dev/null`,
        # which on an exec line redirects the SHELL's stderr to /dev/null for
        # good and swallows the abort message below (caught 2026-09-04).
        exec 3>&-
        echo "ABORT: 127.0.0.1:${p} — the ${role} port — is already bound before we start the peer." >&2
        echo "       A leftover peer is squatting it (this box's recurring cross-session collision). If we" >&2
        echo "       continued, the target's http-poll listener would fail to bind, serving_mode would 404" >&2
        echo "       every in-scope serve, and the gate would score ~23 FALSE conformance FAILs." >&2
        echo "       Re-run on free ports:  POLL_PORT=<free> PI_PORT=<free> $0 $TYPE" >&2
        # The operator stops it, so hand over the exact command, never a
        # port to resolve. A PID that cannot be read says so; it is never
        # printed as a command that would do nothing.
        sq_pid=$(ss -ltnpH "sport = :${p}" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
        if [ -n "$sq_pid" ]; then
            echo "       The squatter is:       $(ps -o pid=,user=,args= -p "$sq_pid" 2>/dev/null | cut -c1-120)" >&2
            echo "       To stop it (operator): kill ${sq_pid}" >&2
        else
            echo "       The squatter's PID could not be read (another user's process, or ss missing)." >&2
            echo "       To find it (operator): sudo ss -ltnp 'sport = :${p}'" >&2
        fi
        exit 2
    fi
done

# files_args <type> <dir>: a writable root named docs at <dir>. go and rust
# serve EXTENSION-HOST-FILESYSTEM: the root is a name (its prefix
# host/filesystem/docs/ by construction), reached under the connection's
# open-access grant. rust moved at its 5bb034ef (2026-12-14) and refuses the
# three-part form; until this line followed it, no rust target started and
# the gate measured nothing against rust. python moved at its 78b50c7
# (2026-12-15, py -15-a P-15a-1). An unknown type gets the same form: there
# is no other.
files_args() {
    printf '%s\n' --files "docs:$2"
}

echo "==> target peer ($TYPE) with every surface enabled"
TARGET_ADDR=$(go run ./cmd/peer-manager start --name "$TARGET" --type "$TYPE" --debug \
    --signaling-node --validate --publish-root \
    --http-poll-addr "127.0.0.1:${POLL_PORT}" \
    --serve-closure-root \
    $(files_args "$TYPE" "${FILES_DIR}/docs") \
    --publish-descriptors \
    "${PI_ARGS_PEER[@]}" \
    "${TARGET_HASH_ARGS[@]}" \
    "${CH_PEER[@]}" \
    $(ws_peer_args "$POLL_PORT") \
    --keepalive 2000,1000,2 \
    | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
echo "    $TARGET_ADDR"

# Exclude the FOUR T4 checks that are genuinely unsatisfiable under closure
# scope — NOT the whole serving_mode category.
#
# This was `-exclude serving_mode` until 2026-08-07, and that was a coverage
# hole, not a simplification. serving_mode still RUNS under the exclude; the
# flag only drops it from SCORING. So excluding the category silently stopped
# scoring 49 checks that are perfectly meaningful under closure scope, and the
# first cross-impl run after the fix found what that hid: a peer 404ing EVERY
# in-scope serve under closure scope (26 F) while the run still reported 0 F.
# Everything 404ing also makes the out-of-scope T4 checks pass vacuously, so
# the category-wide exclude turned a total serving failure into a clean sheet.
#
# Only these four are unsatisfiable here, and only because --publish-root makes
# the signed root's closure cover the whole store: if everything is in scope,
# nothing is out of scope, so "out-of-scope MUST 404" has nothing to probe.
# Pass 2 scores them against a namespace-scoped peer where they mean something.
T4_UNSATISFIABLE="serving_mode.content_get_out_of_scope_404,serving_mode.content_get_t4_oracle_identity,serving_mode.tree_entity_out_of_scope_404,serving_mode.tree_entity_t4_oracle_identity"

# registry_issuer is scored in PASS 3, against a peer that IS a registry.
#
# THE ORIGINAL REASON IS FIXED, and is recorded here because the fix is what
# makes the current reason legible. This used to read: arming the §6a.9 issuer
# changes the peer's ADMISSION POSTURE, because the issuer seeds its narrow
# register-request grant at the `default` policy pattern and a policy entry is
# a request-time CEILING (V7 v7.62 §4) — so --open-access and
# --issuer-policy-mode, two flags that each GRANT, combined to grant LESS than
# either alone (six `capability` checks 403, two `authz` skipped). That was a
# real defect in our own CLI composition, not a property of the deployment;
# entity-peer now unions the two (issuerSeedGrants, guarded by
# TestIssuerSeedGrantsAreMonotoneUnderOpenAccess). Measured after the fix on a
# single peer carrying BOTH flags: capability 13/13, authz 11/11,
# registry_issuer 12/12.
#
# The remaining reason is state, not authority: registry_issuer drives live
# register / revoke / renew against an armed issuer and leaves bindings behind,
# and it rewrites `system/registry/issuer-policy` to reach all three policy
# modes. Pass 1's target also scores the `registry` and `peer_issued`
# categories, which read that same surface. Keeping them on separate peers
# keeps one pass from resolving the other's leftovers — the same reason the
# peer-issued fixture is pinned with `-wire` rather than the cohort bundle.
#
# `substitute` joins it for a DIFFERENT and sharper reason: pass 1's target is
# started with `--peer-issued-registry <pid>@http://127.0.0.1:…`, and
# peer-manager turns an http:// pin into `-substitute-allow-http` — a flag
# entity-peer itself documents as "insecure; testing only". So pass 1's peer
# deliberately accepts plaintext substitute fetches, and TV-CDN-TLS-1
# (`https_required_at_consume`) correctly FAILS it.
#
# That is not a false positive and the check is not softened for it. **A peer
# running --substitute-allow-http is not TLS-conformant, and ours was — we
# simply had no check that could say so until 2026-08-13.** The right home is a
# peer that is not deliberately insecure, and pass 3's registry target is
# started without the flag. Scoring it there measures the real posture instead
# of scoring the fixture's.
PASS3_ONLY="registry_issuer,substitute"

# relay_store_bounds is EXTENSION-RELAY §8.1 (v1.3), default-off: a relay with no
# configured retention ceiling enforces none, so these checks SKIP could-not-look
# against the bare pass-1 target. They are scored in PASS 4 against a peer started
# with --relay-store-retention-ms. Excluding here keeps pass 1's zero-skip bar
# honest — the surface is UNARMED on this target, not covered.
PASS4_ONLY="relay_store_bounds"

# revision_perfile is EXTENSION-REVISION 4.0's per-file rows. go's default
# build is per-file (4.0); rust and python still build it apart (FEATURES=perfile,
# PERFILE=1), so their default target FAILs the category. It is scored in PASS 11,
# against a peer of the same type built per-file, the same way for every type.
PERFILE_ONLY="revision_perfile"

# PASS 6 and PASS 8 — every surface again, over a second and a third binding.
#
# The contract (channel DRAFT 3 §3) is validated only when the same layer A
# and S checks pass over more than one binding (§5, §9): one binding cannot
# show that nothing above it depends on its details. So pass 1 runs again,
# every surface armed and nothing allowed to skip, over plain (§4.4: no
# protection, layer A/S unchanged) as PASS 6 and over tls13 (§4.2: TLS 1.3,
# X25519MLKEM768, the RFC 9266 exporter) as PASS 8. session_layer swaps
# ecs's two binding-specific rows for each binding's own.
#
# Each runs for a target type that serves the binding (go and rust serve
# tls13 by default and plain under --accept-plain; python serves plain). A type that
# has not built it is NOT RUN, and says so.
binding_pass() {
    local label=$1 channel=$2 port=$3 pi_port=$4 stamp=$5
    shift 5
    local peer_flags=("$@")
    # Its own peer-issued registry port and files root, so it can run beside
    # pass 1 (PARALLEL): the validator LISTENS on -peer-issued-addr, and the
    # local_files rows write and delete under the served root.
    local pi_peer=() pi_val=() fdir="$FILES_DIR/$stamp"
    if [ "${#PI_ARGS_VALIDATE[@]}" -gt 0 ]; then
        pi_peer=(--peer-issued-registry "${PI_PID}@http://127.0.0.1:${pi_port}")
        pi_val=(-peer-issued-bundle "$PI_DIR" -peer-issued-addr "127.0.0.1:${pi_port}")
    fi
    mkdir -p "$fdir/docs"
    cp "$FILES_DIR/docs/fixture.txt" "$fdir/docs/"
    if [ "${TARGET_CHANNEL:-ecs}" = "$channel" ]; then
        echo
        echo "==> $label — $channel NOT RUN separately: TARGET_CHANNEL=$channel already ran passes 1-5 over it"
        return 99
    fi
    # Who serves which binding: go and rust both (rust 2026-10-19); python
    # plain (py 2026-10-18, its tls13 is blocked on Python's ssl, SA-PY-97).
    case "$TYPE:$channel" in
        go:*|rust:*|python:plain) ;;
        *)
            echo
            echo "==> $label — $channel NOT RUN for type=$TYPE (it has not built the $channel binding)"
            return 99
            ;;
    esac
    echo
    echo "==> $label — every surface over $channel (channel DRAFT 3)"
    local ref addr rc
    ref=$(go run ./cmd/peer-manager start --name "${stamp}ref-${STAMP}" --type go --debug "${peer_flags[@]}" \
        "${HASH_ARGS_PEER[@]}" \
        | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
    addr=$(go run ./cmd/peer-manager start --name "${stamp}-${STAMP}" --type "$TYPE" --debug "${peer_flags[@]}" \
        --signaling-node --validate --publish-root \
        --http-poll-addr "127.0.0.1:${port}" \
        --serve-closure-root \
        $(files_args "$TYPE" "${fdir}/docs") \
        --publish-descriptors \
        "${pi_peer[@]}" \
        "${HASH_ARGS_PEER[@]}" \
            $(ws_peer_args "$port") \
        --keepalive 2000,1000,2 \
        | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
    echo "    $addr (reference $ref)"
    # Fail closed on the harness's own inputs: with an empty -reference-peer
    # the validator skips origination and the skip is charged to the target
    # (rust's PASS 8, 2026-12-21: the reference peer's start failed with
    # "text file busy"). A peer that did not start is the harness's failure,
    # and says so.
    if [ -z "$ref" ] || [ -z "$addr" ]; then
        echo "==> $label — HARNESS FAILURE: a peer did not start (target '${addr}', reference '${ref}'); nothing was measured against $TYPE" >&2
        go run ./cmd/peer-manager stop "${stamp}-${STAMP}" >/dev/null 2>&1 || true
        go run ./cmd/peer-manager stop "${stamp}ref-${STAMP}" >/dev/null 2>&1 || true
        return 1
    fi
    go run ./cmd/validate-peer -channel "$channel" \
        "${REQ_CARRIED_VALIDATE[@]}" \
        -addr "$addr" \
        -reference-peer "$ref" \
        -poll-url "http://127.0.0.1:${port}" \
        "${pi_val[@]}" \
        "${HASH_ARGS_VALIDATE[@]}" \
        -keepalive-envelope-ms 6000 \
        -exclude "$T4_UNSATISFIABLE,$PASS3_ONLY,$PASS4_ONLY,$PERFILE_ONLY" \
        ${EXTRA:-}
    rc=$?
    if [ "${KEEP:-0}" != "1" ]; then
        go run ./cmd/peer-manager stop "${stamp}-${STAMP}" >/dev/null 2>&1 || true
        go run ./cmd/peer-manager stop "${stamp}ref-${STAMP}" >/dev/null 2>&1 || true
    fi
    return $rc
}

# PARALLEL (default 1): passes 6 and 8 start here, in the background, beside
# pass 1, and their output is printed where they used to run. Each has its own
# peers, http-poll port, peer-issued registry port and files root, so nothing
# is shared but the box. Run in sequence they were 4.5 of the gate's 10
# minutes (2m13s each at a1b25734). PARALLEL=0 runs them in sequence, as before.
PAR_DIR="$(mktemp -d)"
P6_PID=""; P8_PID=""
if [ "${PARALLEL:-1}" = "1" ]; then
    echo "==> PASS 6 and PASS 8 started beside pass 1 (PARALLEL=1); their output prints in place"
    ( set +e; binding_pass "PASS 6/6" plain $((POLL_PORT + 3)) $((PI_PORT + 1)) vcss --accept-plain ) > "$PAR_DIR/pass6.log" 2>&1 &
    P6_PID=$!
    ( set +e; binding_pass "PASS 8/8" tls13 $((POLL_PORT + 7)) $((PI_PORT + 2)) vctl ) > "$PAR_DIR/pass8.log" 2>&1 &
    P8_PID=$!
    echo
fi

echo "==> PASS 1/2 — every surface, closure-of-signed-root scope"
set +e
go run ./cmd/validate-peer \
    "${REQ_CARRIED_VALIDATE[@]}" \
    -addr "$TARGET_ADDR" \
    -reference-peer "$REF_ADDR" \
    -poll-url "http://127.0.0.1:${POLL_PORT}" \
    "${PI_ARGS_VALIDATE[@]}" \
    "${HASH_ARGS_VALIDATE[@]}" \
    "${CH_VALIDATE[@]}" \
    "${PLAIN_REFUSED_VALIDATE[@]}" \
    -keepalive-envelope-ms 6000 \
    -exclude "$T4_UNSATISFIABLE,$PASS3_ONLY,$PASS4_ONLY,$PERFILE_ONLY" \
    ${EXTRA:-}
RC1=$?
set -e

# PASS 1b — the SAME target, scored under --profile core (V7 v7.72 §9.0).
#
# WHY THIS EXISTS (G-2a, closed 2026-08-12). The core profile was invoked by
# NOTHING. No script ran it, so the core-tier gate existed only as a flag
# someone could type — and "a conformance tool nothing runs is
# indistinguishable from one that does not exist" is the doctrine this repo
# earned the expensive way (it is how the §2.4a register negative half sat in
# a profile nothing invoked, scoring zero peers for weeks).
#
# It reuses pass 1's target rather than starting a fifth peer: --profile core
# changes which checks are SCORED, not which surfaces the peer needs, and the
# pass-1 target already has every surface armed. The core profile's carve-out
# rows (handler_scope_denied_core_1 and friends) are exactly the ones that
# only run here.
#
# NOT a subset of pass 1, which is the point: the core profile scores the §9.0
# core-tier rows on their own terms, and some of them SKIP under full profile
# where the extension-targeted variant runs instead.
echo
echo "==> PASS 1b — the same target under --profile core (V7 v7.72 §9.0 core tier)"
set +e
go run ./cmd/validate-peer \
    -addr "$TARGET_ADDR" \
    -reference-peer "$REF_ADDR" \
    -poll-url "http://127.0.0.1:${POLL_PORT}" \
    "${PI_ARGS_VALIDATE[@]}" \
    "${HASH_ARGS_VALIDATE[@]}" \
    "${CH_VALIDATE[@]}" \
    -keepalive-envelope-ms 6000 \
    -profile core \
    -exclude "$T4_UNSATISFIABLE,$PASS3_ONLY,$PASS4_ONLY,$PERFILE_ONLY" \
    ${EXTRA:-}
RC1B=$?
set -e

if [ "$C1" = "1" ]; then
    echo
    echo "C1 DIAGNOSTIC — NOT THE RELEASE GATE: $TYPE at a SHA-384 home, the validator at the floor."
    echo "PASS 1 exit $RC1 · PASS 1b exit $RC1B. Passes 2-9 did not run. Do not quote this as a gate result."
    [ "$RC1" -eq 0 ] && [ "$RC1B" -eq 0 ] && exit 0
    exit 1
fi

# PASS 2 — serving_mode ONLY, against a namespace-scoped peer.
#
# serving_mode's Amendment 5 §6.5.6 T4 checks require something to be OUT of
# scope ("out-of-scope MUST 404, byte-identical to unbound"). That is
# unsatisfiable under the closure scope pass 1 needs: --publish-root publishes
# the whole tree, so its transitive closure covers essentially the whole store
# and a genuinely out-of-scope hash does not exist to probe. Under whole-store
# it is unsatisfiable by definition.
#
# So the two requirements cannot both hold in ONE peer configuration, and a
# single-configuration run cannot reach zero — it can only choose which four
# checks to fail. Rather than pick, run serving_mode against a second peer
# scoped by namespace, where T4 is meaningful. Every check then runs in the
# configuration where it means something, and the union is real coverage.
#
# (This is a property of the spec surfaces, not a Go defect: §6.5.6 Amendment 10
# makes closure the floor when signed_pointer is advertised, and T4 governs the
# namespace-scoped posture. A peer picks one posture; the suite must cover both.)
echo
echo "==> PASS 2/3 — serving_mode against a namespace-scoped peer (T4 needs an out-of-scope hash)"
NS_TARGET="vcns-${STAMP}"
NS_PORT=$((POLL_PORT + 1))
NS_ADDR=$(go run ./cmd/peer-manager start --name "$NS_TARGET" --type "$TYPE" --debug \
    --http-poll-addr "127.0.0.1:${NS_PORT}" \
    --serve-namespace system/content/public \
    "${HASH_ARGS_PEER[@]}" \
    "${CH_PEER[@]}" \
    | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
set +e
go run ./cmd/validate-peer \
    -addr "$NS_ADDR" \
    -poll-url "http://127.0.0.1:${NS_PORT}" \
    "${HASH_ARGS_VALIDATE[@]}" \
    "${CH_VALIDATE[@]}" \
    -category serving_mode
RC2=$?
set -e
if [ "${KEEP:-0}" != "1" ]; then
    go run ./cmd/peer-manager stop "$NS_TARGET" >/dev/null 2>&1 || true
fi

# PASS 3 — registry_issuer ONLY, against a peer that is a REGISTRY.
#
# EXTENSION-REGISTRY §6a.9's live-registration surface is default-off: without
# --issuer-policy-mode the handler is not registered at all. That is why the
# surface sat fully built and fully unvalidated until 2026-08-10 — peer-manager
# had no passthrough, so no check could start it, and the absent coverage read
# as covered (GUIDE-CONFORMANCE §5.2b).
#
# `open` here is only the ARMING mode. The category writes the
# system/registry/issuer-policy entity itself to drive open / allowlist /
# manual in turn — the Issuer resolves policy store-first — so all three modes
# are measured against this one peer, and the store-wins precedence gets
# exercised as a side effect.
echo
echo "==> PASS 3/3 — registry_issuer against a peer that is a registry (§6a.9 is default-off)"
REG_TARGET="vcreg-${STAMP}"
# --issuer-policy-default-ttl is REQUIRED post-CAP-D11: a live registry with no
# default_ttl can only mint null-ttl bindings (D3 makes them unresolvable), and
# set-issuer-policy/register now refuse that configuration. An armed registry
# with no default_ttl would fail its own register vectors at D12.
# --issuer-policy-max-ttl is REQUIRED post-v1.11: a live policy MUST carry the
# issuer-side ceiling, and REG-TTL-CLAMP-1 exercises clamping against it. The
# ceiling is set well above the default so it never clamps the default-path
# bindings the other register vectors assert on.
REG_ADDR=$(go run ./cmd/peer-manager start --name "$REG_TARGET" --type "$TYPE" --debug \
    --issuer-policy-mode open \
    --issuer-policy-default-ttl 720h \
    --issuer-policy-max-ttl 8760h \
    "${HASH_ARGS_PEER[@]}" \
    "${CH_PEER[@]}" \
    | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
set +e
go run ./cmd/validate-peer \
    -addr "$REG_ADDR" \
    "${HASH_ARGS_VALIDATE[@]}" \
    "${CH_VALIDATE[@]}" \
    -category registry_issuer
RC3=$?
# EXTENSION-SUBSTITUTE §7 — the http convention, on the same peer for the
# reason recorded at PASS3_ONLY: this target is not started with
# --substitute-allow-http, so the TLS refusal means what it says. `-category`
# takes one name, hence the second invocation rather than a list.
go run ./cmd/validate-peer \
    -addr "$REG_ADDR" \
    "${HASH_ARGS_VALIDATE[@]}" \
    "${CH_VALIDATE[@]}" \
    -category substitute
RC3S=$?
if [ "$RC3" -eq 0 ]; then RC3=$RC3S; fi
set -e
if [ "${KEEP:-0}" != "1" ]; then
    go run ./cmd/peer-manager stop "$REG_TARGET" >/dev/null 2>&1 || true
fi

# PASS 4 — relay_store_bounds against a peer armed with a §8.1 retention ceiling.
#
# EXTENSION-RELAY §8.1 (v1.3) is default-off, so these checks SKIP could-not-look
# against every pass-1 target; they are scored here against a peer started with
# --relay-store-retention-ms. RELAY v1.3 was Go-first, but rust (411bee4) and py
# (ROUTING-2026-09-01-b) have now landed it and matched the Go flag strings, and
# peer-manager forwards --relay-store-retention-ms to all three runners, so this
# pass now GATES all three. Formerly `if TYPE = go`: that exit-0-for-rust/py was a
# fail-open control — a pass that never ran reported the same exit 0 as a pass
# (rust 411bee4 §4). An armed peer that does not clamp FAILs (not SKIPs), which is
# the honest signal for a regression or a not-yet-built surface.
RC4=0
echo
echo "==> PASS 4/4 — relay_store_bounds against a $TYPE peer with a §8.1 retention ceiling (default-off)"
RSB_TARGET="vcrsb-${STAMP}"
# A comfortable ceiling (1h): well above the check's runtime so the clamped
# entries do not expire mid-check, and well below the ~100y far probe so the
# clamp is unmistakable.
RSB_ADDR=$(go run ./cmd/peer-manager start --name "$RSB_TARGET" --type "$TYPE" --debug \
    --relay-store-retention-ms 3600000 \
    "${HASH_ARGS_PEER[@]}" \
    "${CH_PEER[@]}" \
    | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
set +e
go run ./cmd/validate-peer \
    -addr "$RSB_ADDR" \
    "${HASH_ARGS_VALIDATE[@]}" \
    "${CH_VALIDATE[@]}" \
    -category relay_store_bounds
RC4=$?
set -e
if [ "${KEEP:-0}" != "1" ]; then
    go run ./cmd/peer-manager stop "$RSB_TARGET" >/dev/null 2>&1 || true
fi

# PASS 5 — serving_cap_scope against a peer served under a CapTokenScope.
#
# EXTENSION-NETWORK Amendment 5 §5A: the HTTP read face can be bracketed by a
# serve_scope CAPABILITY, evaluated by the SAME capability.CheckPathPermission
# the live-EXECUTE surface uses — so a cap EXCLUDE must filter the read face. No
# other pass arms this posture (pass 1 is --serve-closure-root, pass 2 is
# --serve-namespace), and serving_cap_scope is therefore notInAnyRun (it needs
# --serve-cap-scope), so it is scored here, in its own pass, against a peer
# whose serve_scope covers system/validate/served/* MINUS .../served/secret.
# The category's in-scope-served arm proves the scope is not deny-all, so the
# excluded path's 404 is attributable to the cap exclude. Go and rust carry the
# flag (rust 9a4e7f20); py inherits the category the moment it lands it.
RC5=0
if [ "$TYPE" = "go" ] || [ "$TYPE" = "rust" ]; then
    echo
    echo "==> PASS 5/5 — serving_cap_scope against a $TYPE peer served under a CapTokenScope (Amendment 5 §5A)"
    CS_TARGET="vccs-${STAMP}"
    CS_PORT=$((POLL_PORT + 2))
    CS_ADDR=$(go run ./cmd/peer-manager start --name "$CS_TARGET" --type "$TYPE" --debug \
        --http-poll-addr "127.0.0.1:${CS_PORT}" \
        --serve-cap-scope 'system/validate/served/*:system/validate/served/secret' \
        "${HASH_ARGS_PEER[@]}" \
        "${CH_PEER[@]}" \
        | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
    set +e
    go run ./cmd/validate-peer \
        -addr "$CS_ADDR" \
        -poll-url "http://127.0.0.1:${CS_PORT}" \
        "${HASH_ARGS_VALIDATE[@]}" \
        "${CH_VALIDATE[@]}" \
        -category serving_cap_scope
    RC5=$?
    set -e
    if [ "${KEEP:-0}" != "1" ]; then
        go run ./cmd/peer-manager stop "$CS_TARGET" >/dev/null 2>&1 || true
    fi
else
    SKIP5=1
    echo
    echo "==> PASS 5/5 — serving_cap_scope SKIPPED for type=$TYPE (py has no --serve-cap-scope; it inherits the category once it lands the flag)"
fi


# binding_pass is called in an || list so errexit is off for all of it. It
# used to turn set -e back on inside and then return its pass's exit code, so
# the first binding pass that FAILED ended the script there: passes 7 and 8
# and this summary never printed (py over plain, 2026-10-18). Every go run
# returned 0, so it had never fired.
RC6=0
if [ -n "$P6_PID" ]; then
    wait "$P6_PID" || RC6=$?
    cat "$PAR_DIR/pass6.log"
else
    binding_pass "PASS 6/6" plain $((POLL_PORT + 3)) $((PI_PORT + 1)) vcss --accept-plain || RC6=$?
fi
if [ "$RC6" -eq 99 ]; then RC6=0; SKIP6=1; fi

# PASS 7 — the multi-peer suite: the target as peer A of a three-peer cohort.
#
# Passes 0-6 score one peer. Everything that crosses peers — relay forwarding
# and its terminal hop, source routing, controller delegation carried by
# another peer, signature publishing into another peer's tree — runs only
# under `validate-peer -peers`, and until 2026-10-15 this gate ran none of
# it. 566da02 made the session go's default with nine new multi-peer reds
# and no instrument reported them; they were found by hand.
#
# The cohort is the target's type as A plus two go peers as B and C, so a
# rust or py target is measured cross-impl, against go, in the roles where
# it originates. Fresh peers, every run: the route and relay checks write
# state a second run would read (route.go now removes its routes, but a
# cohort reused across runs is not what this pass measures). It runs in the
# target's binding (TARGET_CHANNEL applies here as everywhere) and counts
# toward the exit.
#
# Posture the multi-peer categories need, armed at start:
#   B --inbox-relay-registry A   relay_offline_delivery_registry: B consults
#                                A's tree for inbox-relay declarations. Without
#                                it odr2 reports "default convention fired".
#   --http-addr on each, and     cross_peer_http_subscription (five checks
#   -http-peers to the validator skip without it).
# Scored in PASS 7b, not here: role_stage2_recognize_on_attest_* (three) and
# quorum_revocation_counts_role_recognition, and the three
# role_recognition_* rows (counts_only_signed_certs, and cut H's
# follows_a_handoff_through_the_verifier and
# refuses_a_chain_ending_at_an_untrusted_quorum) need
# a peer that does not grant unknown peers open access, and every other
# multi-peer category relies on that grant. Here they could only skip, so
# pass 7 could exit 0 for no target (py P-19-J); 7b arms their posture.
ROLE_GATED="convergence.role_stage2_recognize_on_attest_positive,convergence.role_stage2_recognize_on_attest_bare_keypair,convergence.role_stage2_recognize_on_attest_unrelated_controller,convergence.quorum_revocation_counts_role_recognition,convergence.role_recognition_counts_only_signed_certs,convergence.role_recognition_follows_a_handoff_through_the_verifier,convergence.role_recognition_refuses_a_chain_ending_at_an_untrusted_quorum"
# Also scored in PASS 7b: subscription_default_grants (EXTENSION-SUBSCRIPTION
# §1.2, phase 2). Its delivery row is the one that tells a presented,
# owner-rooted deliver_token from a delivery on the connection's capability,
# and only where A grants an unknown peer the defaults. Its posture row fails
# closed under open access, so here it would only fail.
SUB_GATED="subscription_default_grants.xsubd_posture_an_unknown_peer_cannot_receive_at_the_owner,subscription_default_grants.xsubd_an_owner_rooted_token_delivers_under_default_grants"
# Also scored in PASS 7b: relay_destination_grant (EXTENSION-RELAY v1.6 §10.1,
# arch G-20i-4). "A relay holding no receive grant from the destination is
# refused 403" — under open access every relay holds that grant, so here the
# refusal row could only fail.
RELAY_GATED="relay_destination_grant"
MP_HA=$((POLL_PORT + 4)); MP_HB=$((POLL_PORT + 5)); MP_HC=$((POLL_PORT + 6))
echo
echo "==> PASS 7/7 — multi-peer: $TYPE as A, go as B and C"
MP_A=$(go run ./cmd/peer-manager start --name "vcmpa-${STAMP}" --type "$TYPE" --debug \
    --http-addr "127.0.0.1:${MP_HA}" \
    $(files_args "$TYPE" "${FILES_DIR}/mpa") \
    "${HASH_ARGS_PEER[@]}" "${CH_PEER[@]}" | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
MP_B=$(go run ./cmd/peer-manager start --name "vcmpb-${STAMP}" --type go --debug \
    --http-addr "127.0.0.1:${MP_HB}" \
    $(files_args go "${FILES_DIR}/mpb") \
    --inbox-relay-registry "vcmpa-${STAMP}" \
    "${HASH_ARGS_PEER[@]}" "${CH_PEER[@]}" | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
MP_C=$(go run ./cmd/peer-manager start --name "vcmpc-${STAMP}" --type go --debug \
    --http-addr "127.0.0.1:${MP_HC}" \
    "${HASH_ARGS_PEER[@]}" "${CH_PEER[@]}" | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
echo "    A $MP_A · B $MP_B · C $MP_C"
RC7=0
if [ -z "$MP_A" ] || [ -z "$MP_B" ] || [ -z "$MP_C" ]; then
    # A cohort that did not start is a failed pass, never a skipped one.
    echo "ERROR: a multi-peer cohort peer did not start (A='$MP_A' B='$MP_B' C='$MP_C')" >&2
    RC7=2
else
    set +e
    go run ./cmd/validate-peer \
        -peers "$MP_A,$MP_B,$MP_C" \
        -http-peers "http://127.0.0.1:${MP_HA}/entity,http://127.0.0.1:${MP_HB}/entity,http://127.0.0.1:${MP_HC}/entity" \
        "${HASH_ARGS_VALIDATE[@]}" \
        "${CH_VALIDATE[@]}" \
        -exclude "$ROLE_GATED,$SUB_GATED,$RELAY_GATED" \
        ${EXTRA:-}
    RC7=$?
    set -e
fi
if [ "${KEEP:-0}" != "1" ]; then
    for m in a b c; do go run ./cmd/peer-manager stop "vcmp${m}-${STAMP}" >/dev/null 2>&1 || true; done
fi

# PASS 7c — relay role rotation (arch ROUTING-2026-11-20-i, G-20i-1). Pass 7
# puts the target in the sender's role only: go relays and go receives, so a
# relayed request reaching a non-go relay or a non-go destination was driven
# nowhere. The relay categories read their roles from -peers order, so the
# same go cohort is rotated around the target:
#   7c-B  go,$TYPE,go  the target as B, the relay: relay_multi_peer,
#                      relay_offline_delivery, relay_multi_principal; and C,
#                      the intermediate hop, in relay_source_route
#   7c-C  go,go,$TYPE  the target as C, the destination: relay_multi_peer;
#                      and D in relay_source_route
# Only the relay categories are scored (-only); every other multi-peer row
# runs and is excluded. A target that does not build relayed delivery FAILS
# its destination rows: a skip would count as a failure anyway, and the
# absence is real. With TYPE=go both layouts are go throughout.
RC7C=0
rotate_pass() {  # $1 label  $2 tag  $3 position of the target (1 or 2)  $4 -only selectors
    local label="$1" tag="$2" pos="$3" sel="$4" peers=() m t
    echo
    echo "==> $label"
    for m in 0 1 2; do
        t=go; [ "$m" = "$pos" ] && t="$TYPE"
        peers[$m]=$(go run ./cmd/peer-manager start --name "${tag}${m}-${STAMP}" --type "$t" --debug \
            "${HASH_ARGS_PEER[@]}" "${CH_PEER[@]}" | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
    done
    echo "    A ${peers[0]} · B ${peers[1]} · C ${peers[2]}"
    local rc=0
    if [ -z "${peers[0]}" ] || [ -z "${peers[1]}" ] || [ -z "${peers[2]}" ]; then
        echo "ERROR: a $label peer did not start" >&2
        rc=2
    else
        set +e
        go run ./cmd/validate-peer -peers "${peers[0]},${peers[1]},${peers[2]}" \
            "${HASH_ARGS_VALIDATE[@]}" "${CH_VALIDATE[@]}" -only "$sel" ${EXTRA:-}
        rc=$?
        set -e
    fi
    if [ "${KEEP:-0}" != "1" ]; then
        for m in 0 1 2; do go run ./cmd/peer-manager stop "${tag}${m}-${STAMP}" >/dev/null 2>&1 || true; done
    fi
    return "$rc"
}
RC7CB=0; RC7CC=0
rotate_pass "PASS 7c-B — relay rotation: $TYPE as B (the relay), go as A and C" vcrb 1 \
    "relay_multi_peer,relay_offline_delivery,relay_multi_principal,relay_source_route" || RC7CB=$?
rotate_pass "PASS 7c-C — relay rotation: $TYPE as C (the destination), go as A and B" vcrc 2 \
    "relay_multi_peer,relay_source_route" || RC7CC=$?
[ "$RC7CB" -eq 0 ] && [ "$RC7CC" -eq 0 ] || RC7C=1

# PASS 7b — the seven role rows pass 7 excludes, under the posture that can
# observe them: --admin-identity seeds a grant for that one identity only and
# turns open access off, so the validator (run as the same identity) stages
# its setup while K, M and N connect as strangers and are gated (handoff
# 2026-08-14-d §2). -only scores exactly those seven; a selector that matches
# no check is an error. A missing admin identity fails the pass, never skips it.
RC7B=0
echo
echo "==> PASS 7b — role recognize-on-attest: $TYPE as A, restrictive posture (--admin-identity $ADMIN_ID)"
if [ ! -f "$HOME/.entity/identities/$ADMIN_ID" ]; then
    echo "ERROR: identity $ADMIN_ID not found under ~/.entity/identities — PASS 7b cannot arm its posture" >&2
    RC7B=2
else
    RA=$(go run ./cmd/peer-manager start --name "vcrla-${STAMP}" --type "$TYPE" --debug --admin-identity "$ADMIN_ID" \
        "${HASH_ARGS_PEER[@]}" "${CH_PEER[@]}" | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
    RB=$(go run ./cmd/peer-manager start --name "vcrlb-${STAMP}" --type go --debug --admin-identity "$ADMIN_ID" \
        "${HASH_ARGS_PEER[@]}" "${CH_PEER[@]}" | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
    echo "    A $RA · B $RB"
    if [ -z "$RA" ] || [ -z "$RB" ]; then
        echo "ERROR: a PASS 7b peer did not start (A='$RA' B='$RB')" >&2
        RC7B=2
    else
        set +e
        go run ./cmd/validate-peer -peers "$RA,$RB" -identity "$ADMIN_ID" \
            "${HASH_ARGS_VALIDATE[@]}" "${CH_VALIDATE[@]}" \
            -only "$ROLE_GATED,$SUB_GATED,$RELAY_GATED" ${EXTRA:-}
        RC7B=$?
        set -e
    fi
    if [ "${KEEP:-0}" != "1" ]; then
        for m in a b; do go run ./cmd/peer-manager stop "vcrl${m}-${STAMP}" >/dev/null 2>&1 || true; done
    fi
fi

# A pass that did not run is reported as NOT RUN, never as "exit 0". Until
# 2026-10-07 a skipped pass printed "exit 0" here — its RC defaults to 0 — so
# a rust run with passes 5 and 6 skipped summarised as "all nine passes exit
# 0", and was quoted that way. A control must not print a pass when it is
# switched off. The exit code is unchanged: a Go-only surface is not a
# sibling's failure. The claim is what changes.
outcome() { if [ "${1:-0}" = "1" ]; then echo "NOT RUN"; else echo "exit $2"; fi; }
echo
RC8=0
if [ -n "$P8_PID" ]; then
    wait "$P8_PID" || RC8=$?
    cat "$PAR_DIR/pass8.log"
else
    binding_pass "PASS 8/8" tls13 $((POLL_PORT + 7)) $((PI_PORT + 2)) vctl || RC8=$?
fi
if [ "$RC8" -eq 99 ]; then RC8=0; SKIP8=1; fi

# PASS 9 — active_format: a home that negotiated down (§4.5a items 1, 1b, 2;
# §4.7 step 4). Every other pass runs the target and the validator at ONE
# format (HASH_TYPE sets both), where active = home = floor and no §4.5a
# authoring row can fail. Here the target always runs --hash-type sha384 and
# the validator runs at the floor, whatever HASH_TYPE says, so the connection
# negotiates below the target's home. go authored its whole wire surface under
# its home until 2026-11-22 and every SHA-384 run was green. The category is in
# no other pass (it is not in ValidationSuite.Run), so it moves no frozen
# pass's check_set_digest. Its posture row FAILs if the target does not
# negotiate down: a pass that measured nothing does not exit 0.
RC9=0
echo
echo "==> PASS 9 — active_format: $TYPE at a SHA-384 home, the validator at the floor (§4.5a)"
AF_TARGET="vcaf-${STAMP}"
AF_ADDR=$(go run ./cmd/peer-manager start --name "$AF_TARGET" --type "$TYPE" --debug \
    --hash-type sha384 \
    "${CH_PEER[@]}" \
    | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
set +e
go run ./cmd/validate-peer \
    -addr "$AF_ADDR" \
    "${CH_VALIDATE[@]}" \
    -category active_format
RC9=$?
set -e
if [ "${KEEP:-0}" != "1" ]; then
    go run ./cmd/peer-manager stop "$AF_TARGET" >/dev/null 2>&1 || true
fi

# PASS 10 — host_process: EXTENSION-HOST-PROCESS (the process draft) against a
# target started with the bridge and two host/process entries for the
# validator's identity: one naming the programs its rows start, one with
# programs ["*"] (Am. 5 16.4). The rows present a child holding the entry
# they need, the narrowest capability for the job (core §5.2 as -P DRAFT 3
# amends it: the first entry that admits the request authorizes). The open-access grant the other passes
# run under reaches the bridge but carries no allowances, so it starts no
# program (process Am. 5 16.4): the category is in no other pass (not in
# ValidationSuite.Run) and moves no other pass's check_set_digest. go and rust serve it (rust -13-k §4: the same flag
# names); peer-manager refuses --host-process for python, and this pass says
# NOT RUN rather than score a peer without the posture.
RC10=0
SKIP10=0
echo
if [ "$TYPE" = "go" ] || [ "$TYPE" = "rust" ]; then
    echo "==> PASS 10 — host_process: $TYPE with the bridge installed, a grant naming its programs for $ADMIN_ID"
    HP_TARGET="vchp-${STAMP}"
    HP_ADDR=$(go run ./cmd/peer-manager start --name "$HP_TARGET" --type "$TYPE" --debug \
        --host-process \
        --host-process-grant "$ADMIN_ID=/bin/sh,/bin/echo,/nonexistent/host-process-program:terminal" \
        --host-process-grant "$ADMIN_ID=*" \
        "${HASH_ARGS_PEER[@]}" \
        "${CH_PEER[@]}" \
        | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
    set +e
    if [ -z "$HP_ADDR" ]; then
        echo "ERROR: the PASS 10 peer did not start" >&2
        RC10=1
    else
        go run ./cmd/validate-peer \
            -addr "$HP_ADDR" \
            -identity "$ADMIN_ID" \
            "${HASH_ARGS_VALIDATE[@]}" \
            "${CH_VALIDATE[@]}" \
            -category host_process
        RC10=$?
    fi
    set -e
    if [ "${KEEP:-0}" != "1" ]; then
        go run ./cmd/peer-manager stop "$HP_TARGET" >/dev/null 2>&1 || true
    fi
else
    echo "==> PASS 10 — host_process: NOT RUN ($TYPE's binary does not serve host/process yet)"
    SKIP10=1
fi

# PASS 11 — revision_perfile against a per-file build of the target's type.
#
# go's default build is per-file (EXTENSION-REVISION 4.0). rust builds it with
# FEATURES=perfile (its image is
# tagged and labelled apart; peer-manager refuses an image whose label is not
# the build asked for). python's default build is per-file since its 71eb0df. A type with no
# per-file build is NOT RUN, never exit 0.
# The category runs against every target; a peer that is not per-file fails
# every row.
RC11=0
SKIP11=0
echo
if [ "$TYPE" = "go" ] || [ "$TYPE" = "rust" ] || [ "$TYPE" = "python" ]; then
    echo "==> PASS 11 — revision_perfile: $TYPE built per-file"
    PF_TARGET="vcpf-${STAMP}"
    if [ "$TYPE" = "go" ]; then
        PF_ADDR=$(go run ./cmd/peer-manager start --name "$PF_TARGET" --type "$TYPE" --debug \
            "${HASH_ARGS_PEER[@]}" \
            "${CH_PEER[@]}" \
            | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
    elif [ "$TYPE" = "python" ]; then
        # py's every build is per-file since its 71eb0df; there is no
        # separate image to ask for (py -21-b P-21b-1).
        PF_ADDR=$(go run ./cmd/peer-manager start --name "$PF_TARGET" --type "$TYPE" --debug \
            "${HASH_ARGS_PEER[@]}" \
            "${CH_PEER[@]}" \
            | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
    else
        PF_ADDR=$(ENTITY_RUST_FEATURES=perfile go run ./cmd/peer-manager start --name "$PF_TARGET" --type "$TYPE" --debug \
            "${HASH_ARGS_PEER[@]}" \
            "${CH_PEER[@]}" \
            | sed -n 's/.*addr=\([^ ]*\).*/\1/p')
    fi
    set +e
    if [ -z "$PF_ADDR" ]; then
        echo "ERROR: the PASS 11 peer did not start" >&2
        RC11=1
    else
        go run ./cmd/validate-peer \
            -addr "$PF_ADDR" \
            "${HASH_ARGS_VALIDATE[@]}" \
            "${CH_VALIDATE[@]}" \
            -category revision_perfile
        RC11=$?
    fi
    set -e
    if [ "${KEEP:-0}" != "1" ]; then
        go run ./cmd/peer-manager stop "$PF_TARGET" >/dev/null 2>&1 || true
    fi
else
    echo "==> PASS 11 — revision_perfile: NOT RUN ($TYPE has no per-file build)"
    SKIP11=1
fi

echo "PASS 0 $(outcome "${SKIP0:-0}" "$RC0") (conformance corpora, static) · PASS 0b $(outcome "${SKIP0B:-0}" "$RC0B") (conformance register, static) · PASS 1 exit $RC1 (all surfaces, closure scope) · PASS 1b exit $RC1B (core profile, same target) · PASS 2 exit $RC2 (serving_mode, namespace scope) · PASS 3 exit $RC3 (registry_issuer, registry posture) · PASS 4 exit $RC4 (relay_store_bounds, §8.1 armed) · PASS 5 $(outcome "${SKIP5:-0}" "$RC5") (serving_cap_scope, cap-token scope) · PASS 6 $(outcome "${SKIP6:-0}" "$RC6") (every surface, plain) · PASS 7 exit $RC7 (multi-peer, $TYPE as A) · PASS 7c-B exit $RC7CB (relay rotation, $TYPE as the relay) · PASS 7c-C exit $RC7CC (relay rotation, $TYPE as the destination) · PASS 7b exit $RC7B (role gating and relay destination grant, restrictive posture) · PASS 8 $(outcome "${SKIP8:-0}" "$RC8") (every surface, tls13) · PASS 9 exit $RC9 (active_format, SHA-384 home negotiated down) · PASS 10 $(outcome "${SKIP10:-0}" "$RC10") (host_process, the bridge installed and granted) · PASS 11 $(outcome "${SKIP11:-0}" "$RC11") (revision_perfile, $TYPE built per-file)"
# Every pass on the line above, counted: 0 0b 1 1b 2 3 4 5 6 7 7c-B 7c-C 7b 8 9 10 11.
PASSES=17
NOT_RUN=$(( ${SKIP0:-0} + ${SKIP0B:-0} + ${SKIP5:-0} + ${SKIP6:-0} + ${SKIP8:-0} + ${SKIP10:-0} + ${SKIP11:-0} ))
if [ "$NOT_RUN" -gt 0 ]; then
    echo "⚠ $NOT_RUN of the $PASSES passes did NOT RUN against this $TYPE peer. Quote this run as"
    echo "  \"$((PASSES - NOT_RUN)) of $PASSES passes ran and exited 0\", never as \"all $PASSES passes exit 0\"."
fi
echo "Every pass prints its check_set_digest under its Summary line. A published number is that pass's"
echo "P/W/F/S, this go commit and that digest (GUIDE-CONFORMANCE rule 7); a pass whose digest line reads"
echo "UNAVAILABLE has no second anchor and is not publishable."
echo "Zero failures AND zero skips is the bar for passes 1, 2, 3, 4, 5, 6, 7, 7b, 9, 10 and 11 — read each COVERAGE"
echo "block for anything that did not run, and close it rather than allowlisting it."
echo
echo "PASS 1b is the one pass that legitimately reports skips (~100), and the distinction"
echo "matters: they are PROFILE-KEYED skips — the extension surface that sits outside the"
echo "v7.72 §9.0 core tier by definition, exempted in HasFailures via isProfileKeyedSkip,"
echo "NOT by an -allow-skip allowlist. A skip there that is not profile-keyed still fails"
echo "the pass. Read 1b's exit code, not its skip count."
TREE_AT_END="$(tree_sig)"
if [ "$TREE_AT_END" != "$TREE_AT_START" ]; then
    echo "⛔ The Go tree changed while this gate ran (tree $TREE_AT_START at start, $TREE_AT_END at end)."
    echo "  A later pass may have built a different entity-peer. This run is not a measurement of"
    echo "  either tree: re-run it with the tree left alone (docs may change; Go, go.mod and HEAD may not)."
    exit 1
fi
[ "$RC0" -eq 0 ] && [ "$RC0B" -eq 0 ] && [ "$RC1" -eq 0 ] && [ "$RC1B" -eq 0 ] && [ "$RC2" -eq 0 ] && [ "$RC3" -eq 0 ] && [ "$RC4" -eq 0 ] && [ "$RC5" -eq 0 ] && [ "$RC6" -eq 0 ] && [ "$RC7" -eq 0 ] && [ "$RC7C" -eq 0 ] && [ "$RC7B" -eq 0 ] && [ "$RC8" -eq 0 ] && [ "$RC9" -eq 0 ] && [ "$RC10" -eq 0 ] && [ "$RC11" -eq 0 ] || exit 1
exit 0

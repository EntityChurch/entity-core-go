# shellcheck shell=bash
# Sourced by the harness scripts. Sets CH_PEER / CH_VALIDATE, the flags that
# put a run on one channel binding (channel DRAFT 3 §4.3–§4.4).
#
# Every run is a session; what varies is the binding under it. Which binding
# the target answers is a property of the PEER YOU STARTED, not of its
# language, so the operator says so:
#
#   TARGET_CHANNEL=ecs     or unset: the floor, every peer serves it
#   TARGET_CHANNEL=tls13   the validator dials -channel tls13 (go peers serve
#                          it by default; a type that has not built it
#                          fails at the first dial)
#   TARGET_CHANNEL=plain   go peers start --accept-plain and the validator
#                          dials -channel plain (no confidentiality; layer A
#                          and S run unchanged). peer-manager refuses
#                          --accept-plain for a peer type that has not built
#                          plain, so a plain run against one fails loudly.
#
# Any other value refuses the run (exit 2). TARGET_PLAINTEXT, the deleted
# pre-session mode's switch, refuses it too if it is set to anything: a run
# that silently ignored it would be scored as the mode its caller did not ask
# for.
CH_PEER=()
CH_VALIDATE=()
if [ -n "${TARGET_PLAINTEXT:-}" ]; then
    echo "ERROR: TARGET_PLAINTEXT is gone with --temporary-plaintext; the plain binding replaced it: TARGET_CHANNEL=plain" >&2
    exit 2
fi
case "${TARGET_CHANNEL:-ecs}" in
    ecs) ;;
    tls13)
        CH_VALIDATE=(-channel tls13)
        echo "NOTE: TARGET_CHANNEL=tls13 — the validator dials tls13" >&2
        ;;
    plain)
        CH_PEER=(--accept-plain)
        CH_VALIDATE=(-channel plain)
        echo "NOTE: TARGET_CHANNEL=plain — go peers accept plain and the validator dials it" >&2
        ;;
    *)
        echo "ERROR: TARGET_CHANNEL must be ecs, tls13 or plain, got '${TARGET_CHANNEL}'" >&2
        exit 2
        ;;
esac

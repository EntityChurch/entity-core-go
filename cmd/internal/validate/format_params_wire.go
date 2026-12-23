package validate

import (
	"context"
	"crypto/rand"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

const (
	rowParamsFmt1 = "params_content_hash_unrun_format_400_unsupported_content_hash_format"
	rowParamsFmt2 = "params_unrun_format_with_a_malformed_member_400_invalid_request"

	paramsFmt1Ref = "ENTITY-CORE-PROTOCOL 0.8.4.14 §5.2 How deep member types goes, §1.2, §3.4, §5.2a (the member-types row; core -L L1, folded at 0.8.4.14), row PARAMS-FMT-1 — an otherwise valid request whose params.content_hash is under a reserved format code → 400 unsupported_content_hash_format, carrying request. Control: params.content_hash under SHA-256 that does not bind → 400 invalid_request"
	paramsFmt2Ref = "ENTITY-CORE-PROTOCOL 0.8.4.14 §5.2 How deep member types goes (malformed wins; core -L L1 and its Am. 1, folded at 0.8.4.14), row PARAMS-FMT-2 and its arm b — PARAMS-FMT-1's request with uri not text, or (arm b) with resource.targets 5 → 400 invalid_request. Control: uri text → PARAMS-FMT-1's answer"
)

// runParamsFormatRows is -L L1 at the request path: the params member's own
// content_hash, judged by member types.
func runParamsFormatRows(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Declare(rowParamsFmt1, paramsFmt1Ref)
	r.Declare(rowParamsFmt2, paramsFmt2Ref)
	unbound := func() []byte {
		b := make([]byte, 33)
		_, _ = rand.Read(b[1:])
		return b
	}
	score := func(contentHash []byte, edit func(map[string]any), st uint, code, ref string) CheckOutcome {
		params, _, err := buildSimpleGetParams()
		if err != nil {
			return FailCheck(err.Error())
		}
		ch, err := mintEditedChain(client, 1, nil)
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		honest, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck("build: " + err.Error())
		}
		env, err := reRootEdited(client, honest, func(m map[string]any) {
			m["params"] = map[string]any{"type": params.Type, "data": cbor.RawMessage(params.Data), "content_hash": contentHash}
			if edit != nil {
				edit(m)
			}
		})
		if err != nil {
			return FailCheck("edit: " + err.Error())
		}
		return scoreNamedRaw(ctx, client, env, st, code, ref)
	}
	r.Run(rowParamsFmt1, func() CheckOutcome {
		if !client.Connected() {
			return SkipCheck("client not connected/handshaked")
		}
		if o := score(unbound(), nil, 400, "invalid_request", paramsFmt1Ref); o.Severity() != Pass {
			return FailCheck("control (SHA-256, does not bind): " + o.message)
		}
		if o := score(reservedAddress().Bytes(), nil, 400, "unsupported_content_hash_format", paramsFmt1Ref); o.Severity() != Pass {
			return FailCheck("params.content_hash under a reserved code: " + o.message)
		}
		return PassCheck("reserved-code params.content_hash → 400 unsupported_content_hash_format, named; control → 400 invalid_request")
	})
	r.Run(rowParamsFmt2, func() CheckOutcome {
		if !client.Connected() {
			return SkipCheck("client not connected/handshaked")
		}
		if o := score(reservedAddress().Bytes(), func(m map[string]any) { m["uri"] = uint64(7) }, 400, "invalid_request", paramsFmt2Ref); o.Severity() != Pass {
			return FailCheck(fmt.Sprintf("uri not text, params.content_hash reserved: %s", o.message))
		}
		// A malformed member typed with the others, not ahead of them: a
		// serve loop that types uri before member types cannot see a
		// format-first ordering through the uri arm (py SA-PY-157).
		if o := score(reservedAddress().Bytes(), func(m map[string]any) { m["resource"] = map[string]any{"targets": uint64(5)} }, 400, "invalid_request", paramsFmt2Ref); o.Severity() != Pass {
			return FailCheck(fmt.Sprintf("resource.targets not an array, params.content_hash reserved: %s", o.message))
		}
		return PassCheck("uri not text, or resource.targets not an array, with a reserved-code params.content_hash → 400 invalid_request (malformed wins); PARAMS-FMT-1 is the control")
	})
}

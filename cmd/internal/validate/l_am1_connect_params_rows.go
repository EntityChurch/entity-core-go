package validate

import (
	"context"
	"crypto/rand"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

const (
	rowConnectParamsFmt = "connect_params_unrun_format_400_unsupported_content_hash_format"

	connectParamsFmtRef = "ENTITY-CORE-PROTOCOL §4.7 step 1a, §5.2 How deep member types goes, as amended by core PROPOSAL-POST-0.8.4-L DRAFT 1 L1 and its row PARAMS-FMT-1, ruled for the connect path 2026-12-09 (SA-PY-157: step 1a inherits L1's code; a format the peer runs is its own set, never what a session advertised or negotiated) — on an established session, a connect:renew whose params.content_hash is under a reserved format code → 400 unsupported_content_hash_format, carrying request. Controls: params.content_hash under SHA-256 that does not bind → 400 invalid_request, carrying request; and, when the target's hello lists a format other than the session's active one, a renew whose params is authored under it → 200, never refused as unrun"
)

// runConnectParamsFormatRow is -L L1 on the connect path (§4.7 step 1a): the
// renew's own params, judged by member types like any EXECUTE's.
func runConnectParamsFormatRow(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Declare(rowConnectParamsFmt, connectParamsFmtRef)
	r.Run(rowConnectParamsFmt, func() CheckOutcome {
		if !client.Connected() || !SessionMode {
			return SkipCheck("connect:renew exists only on an established session")
		}
		active := client.ActiveHashFormat()
		// renew is the session's bare renew with params replaced by an
		// entity {type, data, content_hash}; nothing signs a renew, so the
		// root is re-authored under the active format and sent as is.
		renew := func(params map[string]any) (entity.Envelope, error) {
			base, err := protocol.CreateSessionRenew(active)
			if err != nil {
				return entity.Envelope{}, err
			}
			var m map[string]any
			if err := cbor.Unmarshal(base.Root.Data, &m); err != nil {
				return entity.Envelope{}, err
			}
			m["params"] = params
			raw, err := ecf.Encode(m)
			if err != nil {
				return entity.Envelope{}, err
			}
			root, err := entity.NewEntityFormat(active, types.TypeExecute, cbor.RawMessage(raw))
			if err != nil {
				return entity.Envelope{}, err
			}
			return entity.NewEnvelope(root, nil), nil
		}
		empty := cbor.RawMessage{0xa0}
		score := func(contentHash []byte, st uint, code string) CheckOutcome {
			env, err := renew(map[string]any{"type": "primitive/any", "data": empty, "content_hash": contentHash})
			if err != nil {
				return FailCheck("build: " + err.Error())
			}
			return scoreNamedRaw(ctx, client, env, st, code, connectParamsFmtRef)
		}
		unbound := make([]byte, 33)
		_, _ = rand.Read(unbound[1:])
		if o := score(unbound, 400, "invalid_request"); o.Severity() != Pass {
			return FailCheck("control (renew, params under SHA-256 that does not bind): " + o.message)
		}
		if o := score(reservedAddress().Bytes(), 400, "unsupported_content_hash_format"); o.Severity() != Pass {
			return FailCheck("renew whose params.content_hash is under a reserved code: " + o.message)
		}

		// The peer's own set: a format its hello lists that this session did
		// not negotiate is one it runs, so a params under it is no unrun
		// format (§4.5a item 2: content travels under its own format).
		other := ""
		if h := client.sessionHello; h != nil {
			for _, f := range h.HashFormats {
				if code, _, ok := protocol.NegotiateActiveHashFormat([]string{f}, []string{f}); ok && code != active {
					params, err := entity.NewEntityFormat(code, "primitive/any", empty)
					if err != nil {
						continue
					}
					env, err := renew(map[string]any{"type": params.Type, "data": empty, "content_hash": params.ContentHash.Bytes()})
					if err != nil {
						return FailCheck("build: " + err.Error())
					}
					if o := scoreNamedRaw(ctx, client, env, 200, "", connectParamsFmtRef); o.Severity() != Pass {
						return FailCheck(fmt.Sprintf("control (renew whose params is authored under %s, a format the target's hello lists and this session did not negotiate): %s", f, o.message))
					}
					other = f
					break
				}
			}
		}
		if other == "" {
			return PassCheck("renew: a reserved-code params.content_hash → 400 unsupported_content_hash_format, named; control (SHA-256, does not bind) → 400 invalid_request, named. The own-set control was not driven: the target's hello lists only the session's active format")
		}
		return PassCheck(fmt.Sprintf("renew: a reserved-code params.content_hash → 400 unsupported_content_hash_format, named; controls: SHA-256 that does not bind → 400 invalid_request; params under %s, run by the target and not negotiated here → 200", other))
	})
}

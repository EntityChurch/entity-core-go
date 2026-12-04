package inbox

import (
	"context"
	"encoding/hex"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"

	"github.com/fxamacker/cbor/v2"
)

// DefaultCarriedHorizonMs is the carried horizon this peer applies when its
// own inbox-relay declaration states none: how far ahead of now a carried
// request's expires_at may lie (EXTENSION-INBOX §3.2a step 2). It is this
// implementation's choice, and a declaration overrides it.
const DefaultCarriedHorizonMs = uint64(3_600_000)

// isCarried reports whether a receive payload is a carried request: the
// system/inbox/carried entity itself, or the inner envelope a relay delivers
// with it as root (EXTENSION-RELAY §3.1.1 terminal hop).
func isCarried(p entity.Entity) bool {
	return p.Type == types.TypeInboxCarried || p.Type == types.TypeEnvelope
}

// admitCarried is carried admission (EXTENSION-INBOX v5.10 §3.2a): a carried
// request is executed here only, once, at its audience, before a deadline its
// author signed. The deposit and the record are authorized by the depositor's
// receive capability, already checked; the request's execution by its own.
func (h *Handler) admitCarried(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	carriedEnt, included, resp := carriedParts(req.Params, hctx.Included)
	if resp != nil {
		return resp, nil
	}
	if err := entity.VerifyIncludedKeyBinding(included); err != nil {
		return handler.NewErrorResponse(400, "invalid_request", "carried request: "+err.Error())
	}
	carried, err := types.InboxCarriedDataFromEntity(carriedEnt)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_request", "decode system/inbox/carried: "+err.Error())
	}
	execEnt, ok := included[carried.Request]
	if !ok || execEnt.Type != types.TypeExecute {
		return handler.NewErrorResponse(400, "invalid_request", "the carried EXECUTE is not in included")
	}
	execData, err := types.ExecuteDataFromEntity(execEnt)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_request", "decode carried EXECUTE: "+err.Error())
	}

	// Step 1: both signatures by the EXECUTE's author; a place to deliver; this
	// peer as the audience of both.
	if err := signedBy(included, carriedEnt.ContentHash, execData.Author); err != nil {
		return handler.NewErrorResponse(401, "authentication_failed", "system/inbox/carried: "+err.Error())
	}
	if err := signedBy(included, execEnt.ContentHash, execData.Author); err != nil {
		return handler.NewErrorResponse(401, "authentication_failed", "carried EXECUTE: "+err.Error())
	}
	if execData.DeliverTo == nil {
		return handler.NewErrorResponse(400, "invalid_request", "a carried EXECUTE with no deliver_to: its result has nowhere to go")
	}
	local := string(hctx.LocalPeerID)
	if carried.Audience != local || execData.Audience != local {
		return handler.NewErrorResponse(400, "invalid_request",
			fmt.Sprintf("carried audience %q / EXECUTE audience %q is not this peer", carried.Audience, execData.Audience))
	}

	// Step 2: the author's deadline, on this peer's clock and skew (§5.5).
	now, skew := capability.FreshnessNow(), capability.Skew()
	if now >= carried.ExpiresAt+skew {
		// INBOX 5.13: the author's deadline is request_expired, never a
		// capability's lifetime (G-16d-1; core §3.2).
		return handler.NewErrorResponse(403, "request_expired", "the carried request's expires_at has passed")
	}
	if horizon := h.carriedHorizon(hctx); carried.ExpiresAt > now+horizon {
		return handler.NewErrorResponse(400, "invalid_request",
			fmt.Sprintf("expires_at is beyond this inbox's carried_horizon_ms (%d)", horizon))
	}

	// Steps 3–4: at most once, by the admission record.
	h.pruneAdmitted(hctx, now, skew)
	recordPath := types.InboxAdmittedPrefix + "/" + hex.EncodeToString(carriedEnt.ContentHash.Bytes())
	if hctx.LocationIndex.Has(recordPath) {
		return handler.NewErrorResponse(409, "duplicate_request_id", "this carried request was already admitted")
	}
	if _, err := hctx.Store.Put(carriedEnt); err != nil {
		return nil, fmt.Errorf("store admission record: %w", err)
	}
	if _, err := hctx.TreeSet(recordPath, carriedEnt.ContentHash, "receive"); err != nil {
		return nil, fmt.Errorf("bind admission record %s: %w", recordPath, err)
	}

	// Step 5: dispatch as the author's. The result goes by deliver_to.
	if hctx.AdmitCarried == nil {
		return handler.NewErrorResponse(500, "internal_error", "carried admission is not wired")
	}
	execIncluded := make(map[hash.Hash]entity.Entity, len(included))
	for k, v := range included {
		if k != execEnt.ContentHash && k != carriedEnt.ContentHash {
			execIncluded[k] = v
		}
	}
	status, err := hctx.AdmitCarried(ctx, entity.Envelope{Root: execEnt, Included: execIncluded})
	if err != nil {
		h.debugf("carried %s: dispatch error: %v", recordPath, err)
	} else {
		h.debugf("carried %s: dispatched, status %d", recordPath, status)
	}
	raw, _ := ecf.Encode(map[string]interface{}{"admitted": true})
	result, _ := entity.NewEntity("system/inbox/receive-result", cbor.RawMessage(raw))
	return &handler.Response{Status: 202, Result: result}, nil
}

// carriedParts finds the carried entity and the set its references resolve
// in. A relay delivers the inner envelope's wire bytes unaltered (RELAY
// §3.1.1); a receiver may also pass the carried entity itself, with the rest
// in the request's included.
func carriedParts(params entity.Entity, reqIncluded map[hash.Hash]entity.Entity) (entity.Entity, map[hash.Hash]entity.Entity, *handler.Response) {
	if params.Type == types.TypeInboxCarried {
		return params, reqIncluded, nil
	}
	env, err := wire.DecodeFrame([]byte(params.Data))
	if err != nil {
		resp, _ := handler.NewErrorResponse(400, "invalid_request", "decode the carried inner envelope: "+err.Error())
		return entity.Entity{}, nil, resp
	}
	if env.Root.Type != types.TypeInboxCarried {
		resp, _ := handler.NewErrorResponse(400, "invalid_request",
			fmt.Sprintf("the inner envelope's root is %s, not %s", env.Root.Type, types.TypeInboxCarried))
		return entity.Entity{}, nil, resp
	}
	return env.Root, env.Included, nil
}

// signedBy verifies that included carries a signature over target by author,
// against the author's system/peer entity in included.
func signedBy(included map[hash.Hash]entity.Entity, target, author hash.Hash) error {
	if author.IsZero() {
		return fmt.Errorf("the carried EXECUTE has no author")
	}
	idEnt, ok := included[author]
	if !ok {
		return fmt.Errorf("the author's system/peer is not in included")
	}
	id, err := types.PeerDataFromEntity(idEnt)
	if err != nil {
		return fmt.Errorf("decode the author's system/peer: %w", err)
	}
	kt, ok := id.KeyTypeByte()
	if !ok {
		return fmt.Errorf("unsupported key_type %q", id.KeyType)
	}
	for _, ent := range included {
		if ent.Type != types.TypeSignature {
			continue
		}
		sd, err := types.SignatureDataFromEntity(ent)
		if err != nil || sd.Target != target || sd.Signer != author {
			continue
		}
		if crypto.Verify(kt, id.PublicKey, target.Bytes(), sd.Signature) {
			return nil
		}
	}
	return fmt.Errorf("no signature by the author over %s", target)
}

// carriedHorizon is this peer's declared carried_horizon_ms, else the
// configured one.
func (h *Handler) carriedHorizon(hctx *handler.HandlerContext) uint64 {
	if hh, ok := hctx.LocationIndex.Get(types.InboxRelayStoragePath(string(hctx.LocalPeerID))); ok {
		if ent, ok := hctx.Store.Get(hh); ok {
			if d, err := types.InboxRelayDataFromEntity(ent); err == nil && d.CarriedHorizonMs != nil {
				return *d.CarriedHorizonMs
			}
		}
	}
	if h.carriedHorizonMs != 0 {
		return h.carriedHorizonMs
	}
	return DefaultCarriedHorizonMs
}

// pruneAdmitted drops admission records past expires_at + S: a request that
// old is refused at step 2 without one (§3.2a step 4, "kept until").
func (h *Handler) pruneAdmitted(hctx *handler.HandlerContext, now, skew uint64) {
	for _, le := range hctx.LocationIndex.List(types.InboxAdmittedPrefix + "/") {
		ent, ok := hctx.Store.Get(le.Hash)
		if !ok {
			continue
		}
		d, err := types.InboxCarriedDataFromEntity(ent)
		if err != nil || now < d.ExpiresAt+skew {
			continue
		}
		_, _, _, _ = hctx.TreeRemove(le.Path, "receive") // best effort: the next prune retries a failed one
	}
}

package protocol

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// IngestEnvelopeSignatures is §6.5's ingestion for an envelope this peer
// SOLICITED — the connect response, an EXECUTE_RESPONSE (notably
// request/delegate's), a notification on its own subscription: what it keeps
// is its own decision as the caller (core rev 9 S-10). An inbound EXECUTE does
// not come here; its signatures are request-scoped (PlanEnvelopeSignatures),
// and bound only with an entity an operation binds.
//
// ingestEnvelopeSignatures persists `system/signature` entities from an
// envelope's `included` map into the content store and binds them at
// their V7 invariant pointer paths per ENTITY-CORE-PROTOCOL-V7 v7.37
// §6.5 (dispatcher-level envelope.included signature ingestion;
// formerly EXTENSION-IDENTITY §6.2 SI-11, moved to V7 by Amendment 1
// of PROPOSAL-IDENTITY-V3.2-MIGRATION-FIXES.md / SPEC-25). Run before
// handler dispatch; required so identity / quorum / substrate
// validators can find signatures via `find_signature_by_signer`
// regardless of whether they arrived via cross-peer sync or
// `envelope.included`. The scope is universal — kernel ops
// (`tree:put`), substrate ops (attestation:verify, quorum:verify),
// identity ops, and any extension's handler ops all see ingested
// signatures already bound at their V7 paths.
//
// Mechanism:
//
//  1. Persist any `system/peer` entities referenced from signature
//     entities (so the signer's peer_id is recoverable).
//  2. Persist each `system/signature` entity.
//  3. Bind at /{signer_peer_id}/system/signature/{target_hash_hex}.
//
// Conflict policy (V7 §6.5): the V7 invariant pointer path is content-
// addressed by target_hash; identical signature entities at the same path
// produce no-ops. A different-hash collision indicates either a malformed
// envelope or storage corruption — returns "signature_path_conflict"
// error so the caller can reject the envelope.
//
// Returns nil on success or a wrapped error describing the first conflict
// or persist failure.
//
// Exported so non-dispatch envelope-handling paths (e.g. the connect
// handshake completion in `core/peer/connection.go::PerformConnect`)
// can invoke the same ingest behavior. Without this the connect
// handshake's AUTHENTICATE_RESPONSE envelope sigs (cap signature +
// granter identity sigs) never land in the local store, so any
// subsequent local code that needs to chain-walk the conferred cap
// (e.g. re-attenuation via `core/capability.MintReattenuated`) hits
// `chain_unreachable` immediately. The dispatch path used to be the
// only ingest call site; making it shared closes that gap.
// rootHash is the content_hash of the envelope's ROOT entity (EXECUTE /
// EXECUTE_RESPONSE). Per 0.8.3.18 (§6.5), the signature whose `data.target`
// equals the envelope root is the envelope's OWN signature: verify_request
// consumes it from `included` (§5.2), never from the tree, and nothing
// dereferences a tree binding for it afterwards. Binding one such entry per
// request, forever, is the unbounded per-request leak §4.10(b) forbids, so it
// is NOT ingested — in the content store and the tree alike. Every OTHER
// signature on an included entity is still bound (including a capability's root
// signature). Pass a zero hash.Hash to ingest everything (e.g. an ingest with
// no associated envelope root).
func IngestEnvelopeSignatures(
	cs store.ContentStore,
	li store.LocationIndex,
	included map[hash.Hash]entity.Entity,
	rootHash hash.Hash,
) error {
	// Identity entities first, as before: a solicited envelope's identities
	// (a granter, a grantee) are what a later local chain walk needs.
	for _, ent := range included {
		if ent.Type != types.TypePeer || cs.Has(ent.ContentHash) {
			continue
		}
		if _, err := cs.Put(ent); err != nil {
			return fmt.Errorf("ingest identity %s: %w", ent.ContentHash, err)
		}
	}
	plan, err := PlanEnvelopeSignatures(cs, li, included, rootHash)
	if err != nil {
		return err
	}
	return BindPlannedSignatures(cs, li, plan)
}

// PlannedSignature is one verified signature from an envelope's `included`
// whose invariant-pointer slot does not yet hold it: where it binds, the
// signature, and its signer's system/peer.
type PlannedSignature struct {
	Path      string
	Signature entity.Entity
	Signer    entity.Entity
}

// PlanEnvelopeSignatures is §6.5's ingestion with no write: every
// `system/signature` in `included`, other than the envelope's own (0.8.3.18),
// that verifies against its signer's key (H-11, S-10: verify before bind) and
// whose slot does not already hold it. A slot holding a different signature
// that verifies is a signature_path_conflict; one holding a signature that
// does not verify is reclaimed. What happens next: an envelope this peer
// solicited binds the plan (BindPlannedSignatures); an inbound EXECUTE makes
// it visible for the request alone (addPlannedSignatures), because carrying
// persists nothing — an operation binds what it binds (core rev 9 S-10).
//
// A signer's system/peer resolves from the store, then from `included`.
func PlanEnvelopeSignatures(
	cs store.ContentStore,
	li store.LocationIndex,
	included map[hash.Hash]entity.Entity,
	rootHash hash.Hash,
) ([]PlannedSignature, error) {
	var plan []PlannedSignature
	planned := map[string]struct{}{}
	for _, ent := range included {
		if ent.Type != types.TypeSignature {
			continue
		}
		sigData, err := types.SignatureDataFromEntity(ent)
		if err != nil {
			// Malformed signature in included — skip; downstream validation
			// fails closed if the signature was needed.
			continue
		}
		if sigData.Signer.IsZero() || sigData.Target.IsZero() {
			continue
		}
		// 0.8.3.18 §D1 — skip the envelope's own signature (target == root). It is
		// read from `included` by verify_request and never from the tree; binding
		// it is an unbounded per-request leak (§4.10(b)). A zero rootHash (no
		// associated root) matches nothing here, since a real target is non-zero.
		if !rootHash.IsZero() && sigData.Target == rootHash {
			continue
		}
		signerEnt, ok := cs.Get(sigData.Signer)
		if !ok {
			signerEnt, ok = included[sigData.Signer]
			ok = ok && signerEnt.ContentHash == sigData.Signer
		}
		if !ok || signerEnt.Type != types.TypePeer {
			// Identity unresolvable — cannot bind. Validators that rely on
			// this signature fail closed.
			continue
		}
		idData, err := types.PeerDataFromEntity(signerEnt)
		if err != nil {
			continue
		}
		// v7.65 §1.5: peer_id derives from (public_key, key_type) — canonical
		// form per crypto.CanonicalHashType.
		ktByte, ktOK := idData.KeyTypeByte()
		if !ktOK {
			continue
		}
		signerPID, err := crypto.PeerIDFromPublicKey(idData.PublicKey, ktByte)
		if err != nil {
			continue
		}
		// H-11 (go ROUTING-2026-10-06-d §3.2): verify BEFORE binding. An
		// unverified signature bound first-writer-wins squats the signer's slot:
		// the genuine one then hits signature_path_conflict and every later read
		// of that signer's signature on that target fails — suppression, and
		// revival of a signed revocation once only signed statements count.
		if !signatureVerifies(sigData, idData, ktByte) {
			continue
		}
		path := types.InvariantSignaturePath(string(signerPID), sigData.Target)
		if existing, present := li.Get(path); present {
			if existing == ent.ContentHash {
				continue // identical hash — no-op (idempotent)
			}
			// A different entity holds the slot. If it verifies, this is a
			// genuine conflict. If it does not — a slot squatted before H-11,
			// in a persisted store — the verified signature replaces it.
			if boundSignatureVerifies(cs, existing, sigData.Target, sigData.Signer, idData, ktByte) {
				return nil, fmt.Errorf("signature_path_conflict: %s already bound to %s, envelope offers %s",
					path, existing, ent.ContentHash)
			}
		}
		if _, dup := planned[path]; dup {
			continue // two verifying signatures for one slot: the first planned stands
		}
		planned[path] = struct{}{}
		plan = append(plan, PlannedSignature{Path: path, Signature: ent, Signer: signerEnt})
	}
	return plan, nil
}

// BindPlannedSignatures persists each planned signature and its signer's
// system/peer, and binds the signature at its invariant-pointer slot.
func BindPlannedSignatures(cs store.ContentStore, li store.LocationIndex, plan []PlannedSignature) error {
	for _, p := range plan {
		if !cs.Has(p.Signer.ContentHash) {
			if _, err := cs.Put(p.Signer); err != nil {
				return fmt.Errorf("ingest identity %s: %w", p.Signer.ContentHash, err)
			}
		}
		if !cs.Has(p.Signature.ContentHash) {
			if _, err := cs.Put(p.Signature); err != nil {
				return fmt.Errorf("ingest signature %s: %w", p.Signature.ContentHash, err)
			}
		}
		if err := li.Set(p.Path, p.Signature.ContentHash); err != nil {
			// Per V7 §2688: transient I/O during entity_tree.put MUST
			// short-circuit envelope processing and return status 500.
			return fmt.Errorf("ingest signature bind %s: %w", p.Path, err)
		}
	}
	return nil
}

// addPlannedSignatures makes each planned signature visible at its slot, and
// its signer's system/peer by hash, for one request only (core rev 9 S-10:
// carrying a thing persists nothing — verified, visible through ctx,
// persisted nowhere).
func addPlannedSignatures(o *store.RequestOverlay, plan []PlannedSignature) {
	for _, p := range plan {
		o.Bind(p.Path, p.Signature)
		o.Hold(p.Signer)
	}
}

// carriedByTarget indexes a plan by the entity each signature is over, for
// HandlerContext.TreeSet to bind with that entity (core rev 9 S-10).
func carriedByTarget(plan []PlannedSignature) map[hash.Hash][]handler.CarriedSignature {
	if len(plan) == 0 {
		return nil
	}
	out := make(map[hash.Hash][]handler.CarriedSignature, len(plan))
	for _, p := range plan {
		sd, err := types.SignatureDataFromEntity(p.Signature)
		if err != nil {
			continue
		}
		out[sd.Target] = append(out[sd.Target], handler.CarriedSignature{Path: p.Path, Signature: p.Signature, Signer: p.Signer})
	}
	return out
}

// signatureVerifies checks sig over its target against the signer identity's
// key — the same test attestation.VerifySpecificSigner applies on read.
func signatureVerifies(sig types.SignatureData, id types.PeerData, keyType byte) bool {
	if sig.Algorithm != "" && sig.Algorithm != id.KeyType {
		return false
	}
	return crypto.Verify(keyType, id.PublicKey, sig.Target.Bytes(), sig.Signature)
}

// boundSignatureVerifies reports whether the entity already bound at a slot is
// a signature by signer over target that verifies.
func boundSignatureVerifies(cs store.ContentStore, bound hash.Hash, target, signer hash.Hash, id types.PeerData, keyType byte) bool {
	ent, ok := cs.Get(bound)
	if !ok || ent.Type != types.TypeSignature {
		return false
	}
	sd, err := types.SignatureDataFromEntity(ent)
	if err != nil || sd.Target != target || sd.Signer != signer {
		return false
	}
	return signatureVerifies(sd, id, keyType)
}

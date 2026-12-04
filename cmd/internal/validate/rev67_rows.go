package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

// Core post-0.8.3.25 revisions 6 and 7 — the rows their packets name
// (ROUTING-2026-10-08-a-entity-core-go-revision-6-…, -08-b-…-revision-7-…).
//
// Revision 7's one rule, S-7's durable-write bound: a durable write a request
// causes beyond its operation's own effect is made only for a party the
// operator chose (an exact-match policy entry with non-empty grants, a root
// this peer bound, this peer itself) and charged to it. A fresh identity — on
// the floor — writes nothing durable: its signatures are request-scoped, its
// case-(b) revokes are cached, and a revocation beside its chain is cached.
//
// Each Declare cites LANDED sections as a literal (pass 0b resolves them
// statically); the revision is named in prose.
const (
	k34Ref = "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 9 S-7/S-10 (K-34, carriage persists nothing)"
	k23r9  = "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 9 S-7 (K-23, record lifetime)"
	k27r9  = "V7 §4.6/§5.2 as amended by core post-0.8.3.25 rev 9 S-9 (K-27)"
	k33Ref = "V7 §5.2 as amended by core post-0.8.3.25 rev 6/7 S-5 (K-33, private state)"
	k35Ref = "GUIDE-CONFORMANCE §7a as amended by core post-0.8.3.25 rev 7 R-3 (K-35, the seams)"
	k24Ref = "V7 §5.5/§5.7 as amended by core post-0.8.3.25 rev 7 S-8 G-2/G-6 (K-24)"
	k17Ref = "V7 §4.7 as amended by core post-0.8.3.25 rev 6 S-2 #6 (K-17, through system/validate/discovery-dial)"
	k27r7  = "V7 §4.6/§5.2 as amended by core post-0.8.3.25 rev 7 S-9 (K-27)"
	k29r6  = "V7 §2.10/§5.6/§5.7 as amended by core post-0.8.3.25 rev 6 S-13 (K-29)"
	k23r67 = "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 6/7 S-7 (K-23)"
)

func runCoreRev67Security(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catSecurity)
	r.Declare("durable_write_floor_signatures_bound_nowhere", "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 9 S-7/S-10 (K-34, carriage persists nothing) — a fresh identity on the floor carries signatures over targets of its choosing in an ordinary request's included: each is visible to a handler IN that request (attestation:verify finds it at its pointer), and none is bound afterwards")
	r.Declare("carriage_operator_chain_signatures_bound_nowhere", "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 9 S-7/S-10 (K-34, carriage persists nothing) — the same signature carried on a chain rooted at a policy-named grantee is not bound either: carrying persists nothing, whoever carries it (rev 7 bound it; rev 9 withdrew the distinction)")
	r.Declare("carriage_tree_put_binds_signed_entity", "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 9 S-7/S-10 (K-34, carriage persists nothing) — a tree:put of a signed entity with its signature in included binds both, and a second put re-carrying the same signature leaves its slot unchanged")
	r.Declare("revocation_case_b_marker_lifetime_is_the_chain_s", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 9 S-7 (K-23, record lifetime) — a fresh identity's case-(b) revoke of a link that outlives its parent answers a bound marker whose expires_at is the chain's earliest, not the target's own")
	r.Declare("revocation_case_b_repeat_answers_same_record", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 9 S-7 (K-23, record lifetime) — a repeat case-(b) revoke answers the record already bound; it is never overwritten")
	r.Declare("revocation_case_a_own_handshake_token_bound", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 9 S-7 (K-23, record lifetime) — a holder whose policy entry covers revoke revokes its own handshake-minted token by case (a): a bound marker whose expires_at is the token's, the token is refused, and a fresh handshake mints a different token that is admitted")
	r.Declare("revocation_case_a_unresolvable_404", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 10 S-7 (K-23, record lifetime) — a case-(a) revoke of a hash that resolves to no chain here, not authored by this peer, is 404 target_unresolved and binds nothing under system/capability/revocations/ (rev 9 answered 200 cached: true)")
	r.Declare("revocation_never_refused_for_budget", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 9 S-7 (K-23, record lifetime) — one fresh identity makes 1,100 case-(b) revokes: every one 200 with a bound record, none 429 (revisions 4 to 8's quota is withdrawn)")
	r.Declare("peer_revocation_beside_chain_rooted_here_bound", "V7 §4.6/§5.2 as amended by core post-0.8.3.25 rev 9 S-9 (K-27) — a key's self-revocation delivered beside a chain rooted at a handshake-minted token that names it is bound, and the key's authenticate is refused")
	r.Declare("revocation_unresolvable_404_then_presented_bound", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 10 S-7 (K-23, record lifetime; A-32, py SA-PY-82) — a revoke by bare hash of a link never presented or stored here is 404 target_unresolved and the link stays admitted; the same revoke presenting the chain is bound with the chain's earliest expires_at, and the link is then 403 capability_revoked")
	r.Declare("handshake_token_lifetime_stranger_expires_named_is_the_entry_s", "V7 §5.1/§6.2/§3.6 as amended by core post-0.8.3.25 rev 10 S-7 (K-23, record lifetime) — what the handshake mints for a key no policy entry names carries expires_at; for a key an exact-match entry names it is the entry's ttl_ms, and none when the entry sets none")
	r.Declare("restriction_nested_unknown_field_entry_skipped", "V7 §2.10/§5.6/§5.7 as amended by core post-0.8.3.25 rev 6 S-13 (K-29) — a query grant whose type_scope carries a field query does not understand is unreadable: alone → 403; beside the same grant without it → admitted")
	r.Declare("validity_future_dated_link_not_yet_valid", "V7 §5.5/§5.7 as amended by core post-0.8.3.25 rev 7 S-8 G-2/G-6 (K-24) — a link whose created_at is later than F + S is 403 capability_not_yet_valid (G-2)")
	r.Declare("validity_empty_interval_expired", "V7 §5.5/§5.7 as amended by core post-0.8.3.25 rev 7 S-8 G-2/G-6 (K-24) — a link with an empty interval (ttl 0: expires_at = created_at) is 403 capability_expired (G-6)")
	r.Declare("validity_boundary_through_clock_seam", "V7 §5.5/§5.7 as amended by core post-0.8.3.25 rev 7 S-8 G-2/G-6 (K-24) — through system/validate/clock, at the declared S: F just below start − S → not yet valid; just above → valid; just below end + S → valid; at end + S → expired (2 s margins: the peer's F runs between a step and the request it judges)")
	r.Declare("private_state_published_root_unchanged", "V7 §5.2 as amended by core post-0.8.3.25 rev 6/7 S-5 (K-33, private state) — the published root is unchanged across admitted requests that write nothing to the tree, including a floor request whose included carries foreign signatures")
	r.Declare("seams_request_minted_root_names_no_seam_for_an_unnamed_key", "V7 §6.2/§5.2 as amended by core post-0.8.3.25 rev 10 §7 (K-35; the mint-side half of reading (c), rust R-10-1, built at all three seats) — capability:request mints a root, so a fresh identity asking for system/validate/clock is never minted a root naming it (seam-only → refused; mixed → narrowed or refused), while the operator-named harness asking the same is")
	r.Declare("seams_floor_caller_refused", "V7 §6.2/§5.2 as amended by core post-0.8.3.25 rev 7 R-3 (K-35, the seams; their home at the fold is GUIDE-CONFORMANCE §7a) — a fresh identity holding only the floor: every system/validate/ operation is 404 handler_not_found with conformance mode off, and 403 capability_denied with it on")

	r.Run("durable_write_floor_signatures_bound_nowhere", func() CheckOutcome { return probeFloorSignaturesRequestScoped(ctx, client) })
	r.Run("carriage_operator_chain_signatures_bound_nowhere", func() CheckOutcome { return probeOperatorChainSignaturesNotBound(ctx, client) })
	r.Run("carriage_tree_put_binds_signed_entity", func() CheckOutcome { return probeTreePutBindsSignature(ctx, client) })
	r.Run("revocation_case_b_marker_lifetime_is_the_chain_s", func() CheckOutcome { return probeCaseBMarkerLifetime(ctx, client) })
	r.Run("revocation_case_b_repeat_answers_same_record", func() CheckOutcome { return probeCaseBRepeat(ctx, client) })
	r.Run("revocation_case_a_own_handshake_token_bound", func() CheckOutcome { return probeCaseAOwnHandshakeToken(ctx, client) })
	r.Run("revocation_case_a_unresolvable_404", func() CheckOutcome { return probeCaseAUnresolvable404(ctx, client) })
	r.Run("revocation_never_refused_for_budget", func() CheckOutcome { return probeRevocationNeverRefused(ctx, client) })
	r.Run("peer_revocation_beside_chain_rooted_here_bound", func() CheckOutcome { return probeRevocationBesideChainBound(ctx, client) })
	r.Run("revocation_unresolvable_404_then_presented_bound", func() CheckOutcome { return probeUnresolvableThenPresented(ctx, client) })
	r.Run("handshake_token_lifetime_stranger_expires_named_is_the_entry_s", func() CheckOutcome { return probeHandshakeLifetime(ctx, client) })
	r.Run("restriction_nested_unknown_field_entry_skipped", func() CheckOutcome { return probeNestedConstraintSkipped(ctx, client) })
	r.Run("validity_future_dated_link_not_yet_valid", func() CheckOutcome {
		now := uint64(time.Now().UnixMilli())
		exp := now + 3_600_000
		return probeLinkValidity(client, now+600_000, &exp, 403, "capability_not_yet_valid")
	})
	r.Run("validity_empty_interval_expired", func() CheckOutcome {
		created := uint64(time.Now().UnixMilli()) - 1000
		exp := created
		return probeLinkValidity(client, created, &exp, 403, "capability_expired")
	})
	r.Run("validity_boundary_through_clock_seam", func() CheckOutcome { return probeValidityBoundaryThroughSeam(ctx, client) })
	r.Run("private_state_published_root_unchanged", func() CheckOutcome { return probePublishedRootUnchanged(ctx, client) })
	r.Run("seams_floor_caller_refused", func() CheckOutcome { return probeSeamsFloorRefused(ctx, client) })
	r.Run("seams_request_minted_root_names_no_seam_for_an_unnamed_key", func() CheckOutcome { return probeRequestMintedRootNamesNoSeam(ctx, client) })
	return r.Results()
}

// --- helpers ---

// freshFloorClient connects a new identity that holds only what any fresh
// identity gets here: the floor.
func freshFloorClient(ctx context.Context, client *PeerClient) (*PeerClient, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, err
	}
	return connectAsKeypair(ctx, client.addr, kp)
}

// signedTargets returns n fresh entities and, for each, a signature over it by
// kp — signatures over targets of the signer's own choosing.
func signedTargets(kp crypto.Keypair, n int) (targets []hash.Hash, inc map[hash.Hash]entity.Entity, err error) {
	id, err := kp.IdentityEntity()
	if err != nil {
		return nil, nil, err
	}
	inc = map[hash.Hash]entity.Entity{id.ContentHash: id}
	for i := 0; i < n; i++ {
		raw, _ := ecf.Encode(map[string]any{"k34": i, "at": time.Now().UnixNano()})
		t, err := entity.NewEntity("test/k34-target", cbor.RawMessage(raw))
		if err != nil {
			return nil, nil, err
		}
		sig, err := signEntity(t.ContentHash, kp, id)
		if err != nil {
			return nil, nil, err
		}
		inc[sig.ContentHash] = sig
		targets = append(targets, t.ContentHash)
	}
	return targets, inc, nil
}

func slotPath(kp crypto.Keypair, target hash.Hash) string {
	return types.InvariantSignaturePath(string(kp.PeerID()), target)
}

// bound reports whether path holds a binding at the peer, read by the
// harness; err is set when the read itself failed.
func bound(ctx context.Context, client *PeerClient, path string) (bool, error) {
	return treeGetExistsClient(ctx, client, path)
}

// ensureOperatorChosen makes the harness an operator-chosen party: an
// exact-match policy entry with non-empty grants for its own identity, which
// mirrors the grants it already holds (an exact-match entry is also
// capability:request's ceiling) and adds the conformance surface. Having
// written it, the harness re-handshakes, so its connection capability is the
// one every later handshake mints under that entry — the reconnect-stability
// rows compare exactly that.
func ensureOperatorChosen(ctx context.Context, client *PeerClient) error {
	pattern := hex.EncodeToString(client.identityEntity.ContentHash.Bytes())
	if ok, err := bound(ctx, client, "system/capability/policy/"+pattern); err == nil && ok {
		return nil
	}
	grants := append([]types.GrantEntry(nil), client.Grants()...)
	// One entry per seam handler, by name: a handshake mint keeps only the
	// entries the peer's advertised served-scope covers, and it advertises
	// each registered handler by its pattern, so a single system/validate/*
	// entry is dropped from the token (core rev 10 §7: the root must name the
	// seams; nothing is looked up to find them).
	for _, h := range []string{conformance.PatternClock, conformance.PatternDiscoveryDial, conformance.PatternEcho, conformance.PatternDispatchOutbound} {
		grants = append(grants, types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{h}},
			Resources:  types.CapabilityScope{Include: []string{"*", "/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
			Peers:      &types.CapabilityScope{Include: []string{"*"}},
		})
	}
	entry := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: grants,
		Notes: "validate-peer harness: operator-chosen (core rev 7 S-7) and holding the conformance surface (R-3)"}
	params, err := entry.ToEntity()
	if err != nil {
		return err
	}
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/capability", client.remotePeerID), "configure", params,
		&types.ResourceTarget{Targets: []string{"system/capability/policy/" + pattern}})
	if err != nil {
		return err
	}
	if st := rdStatus(env); st != 200 {
		return fmt.Errorf("configure of an exact-match policy entry for the harness answered %d", st)
	}
	return client.Reconnect(ctx)
}

// --- K-34 ---

func probeFloorSignaturesRequestScoped(ctx context.Context, client *PeerClient) CheckOutcome {
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	// verifyIncluded sends attestation:verify for a fresh attestation by
	// signer, carried with its signature in `included` only, from c. The
	// handler must find the signature at its pointer (find_signature_by_signer).
	verifyIncluded := func(c *PeerClient, signer crypto.Keypair, extra map[hash.Hash]entity.Entity) (types.AttestationVerifyResultData, hash.Hash, error) {
		id, _ := signer.IdentityEntity()
		attRaw, _ := ecf.Encode(types.AttestationData{Attesting: id.ContentHash, Attested: id.ContentHash,
			Properties: map[string]cbor.RawMessage{"k34": mustCBOR(time.Now().UnixNano())}})
		att, err := entity.NewEntity(types.TypeAttestation, cbor.RawMessage(attRaw))
		if err != nil {
			return types.AttestationVerifyResultData{}, hash.Hash{}, err
		}
		attSig, err := signEntity(att.ContentHash, signer, id)
		if err != nil {
			return types.AttestationVerifyResultData{}, hash.Hash{}, err
		}
		inc := map[hash.Hash]entity.Entity{id.ContentHash: id, att.ContentHash: att, attSig.ContentHash: attSig}
		for h, e := range extra {
			inc[h] = e
		}
		params, err := types.AttestationVerifyRequestData{AttestationHash: att.ContentHash}.ToEntity()
		if err != nil {
			return types.AttestationVerifyResultData{}, hash.Hash{}, err
		}
		env, _, err := c.SendExecuteWithIncluded(ctx, fmt.Sprintf("entity://%s/system/attestation", c.remotePeerID), "verify", params, nil, inc)
		if err != nil {
			return types.AttestationVerifyResultData{}, hash.Hash{}, err
		}
		rd, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err != nil {
			return types.AttestationVerifyResultData{}, hash.Hash{}, err
		}
		if rd.Status != 200 {
			return types.AttestationVerifyResultData{}, hash.Hash{}, fmt.Errorf("attestation:verify answered %d", rd.Status)
		}
		var vr types.AttestationVerifyResultData
		_, err = decodeResultData(rd, &vr)
		return vr, att.ContentHash, err
	}
	targets, inc, err := signedTargets(x.keypair, 3)
	if err != nil {
		return FailCheck(err.Error())
	}
	vr, attHash, err := verifyIncluded(x, x.keypair, inc)
	if err != nil {
		return FailCheck("the floor identity's attestation:verify: " + err.Error())
	}
	// The R-1 half: nothing the floor request carried is bound after it.
	for _, tgt := range append(targets, attHash) {
		ok, err := bound(ctx, client, slotPath(x.keypair, tgt))
		if err != nil {
			return FailCheck("read slot: " + err.Error())
		}
		if ok {
			return FailCheck(fmt.Sprintf("a floor identity's signature over a target of its choosing is bound at %s after the request: carrying persists nothing (rev 9 S-10)", slotPath(x.keypair, tgt)))
		}
	}
	if vr.Valid {
		return PassCheck("a handler in the request found the signature at its pointer; none of the floor identity's 4 signatures is bound afterwards")
	}
	// The visibility half failed. Control: the same shape from a
	// policy-named caller. If the handler refuses that too, its refusal is
	// about the attestation, not the signature's visibility.
	if err := ensureOperatorChosen(ctx, client); err != nil {
		return FailCheck(fmt.Sprintf("the handler in the floor request did not find the signature (verify: %q), and the control cannot run: %v", vr.Reason, err))
	}
	ctlKP, _ := crypto.Generate()
	ctl, _, err := verifyIncluded(client, ctlKP, nil)
	if err != nil || !ctl.Valid {
		return FailCheck(fmt.Sprintf("nothing was bound (the R-1 half holds), but the handler arm is not drivable here: attestation:verify refused an attestation carried in included even from a policy-named caller (control: valid=%v %q, %v), as it did on the floor (%q) — its refusal is about the attestation, not the signature's visibility", ctl.Valid, ctl.Reason, err, vr.Reason))
	}
	return FailCheck(fmt.Sprintf("nothing was bound, but a handler in the same request did not find the request-scoped signature at its pointer (verify: valid=false, %q), while from a policy-named caller it did; rev 9 S-10: what is carried is visible through ctx for this request's dispatch", vr.Reason))
}

func mustCBOR(v any) cbor.RawMessage {
	b, _ := cbor.Marshal(v)
	return b
}

func probeOperatorChainSignaturesNotBound(ctx context.Context, client *PeerClient) CheckOutcome {
	if err := ensureOperatorChosen(ctx, client); err != nil {
		return FailCheck("the harness could not get a policy entry naming it, so the row cannot run: " + err.Error())
	}
	kp, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	targets, inc, err := signedTargets(kp, 1)
	if err != nil {
		return FailCheck(err.Error())
	}
	if err := carryOnTreeGet(ctx, client, inc); err != nil {
		return FailCheck("send: " + err.Error())
	}
	ok, err := bound(ctx, client, slotPath(kp, targets[0]))
	if err != nil {
		return FailCheck("read slot: " + err.Error())
	}
	if ok {
		return FailCheck("a signature carried on a tree:get by a policy-named caller is bound at its pointer: carrying persists nothing, whoever carries it (rev 9 S-10; rev 7 bound it for an operator-chosen chain, and revision 9 withdrew that)")
	}
	return PassCheck("carried by a policy-named caller on a read, and bound nowhere")
}

// probeTreePutBindsSignature is the positive half of K-34 (rev 9): the
// operation that binds an entity binds the verified signatures carried over
// it. Without it the row above cannot fail a peer that binds nothing at all.
func probeTreePutBindsSignature(ctx context.Context, client *PeerClient) CheckOutcome {
	kp, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	id, _ := kp.IdentityEntity()
	raw, _ := ecf.Encode(map[string]any{"k34-rev9": time.Now().UnixNano()})
	doc, err := entity.NewEntity("test/k34-signed", cbor.RawMessage(raw))
	if err != nil {
		return FailCheck(err.Error())
	}
	sig, err := signEntity(doc.ContentHash, kp, id)
	if err != nil {
		return FailCheck(err.Error())
	}
	inc := map[hash.Hash]entity.Entity{id.ContentHash: id, sig.ContentHash: sig}
	base := fmt.Sprintf("test/k34-rev9/%d", time.Now().UnixNano())
	put := func(path string) error {
		params, resource, err := tree.CreatePutRequest(path, &doc)
		if err != nil {
			return err
		}
		env, _, err := client.SendExecuteWithIncluded(ctx, serverTreeURI(client), "put", params, resource, inc)
		if err != nil {
			return err
		}
		if st, code, _, _ := extractStatusAndCode(env); st != 200 {
			return fmt.Errorf("tree:put at %s answered %d/%q", path, st, code)
		}
		return nil
	}
	if err := put(base + "/a"); err != nil {
		return FailCheck("the harness's tree:put of a signed entity failed, so the row cannot run: " + err.Error())
	}
	slot := slotPath(kp, doc.ContentHash)
	h1, ok, err := treeGetHashClient(ctx, client, slot)
	if err != nil {
		return FailCheck("read slot: " + err.Error())
	}
	if !ok || h1 != sig.ContentHash {
		return FailCheck(fmt.Sprintf("after a tree:put of the signed entity with its signature in included, the slot %s holds %v (bound=%v), not the carried signature: an operation that binds an entity binds the verified signatures carried over it (rev 9 S-10)", slot, h1, ok))
	}
	if err := put(base + "/b"); err != nil {
		return FailCheck("the second put, re-carrying the bound signature: " + err.Error())
	}
	if h2, ok, err := treeGetHashClient(ctx, client, slot); err != nil || !ok || h2 != h1 {
		return FailCheck(fmt.Sprintf("re-carrying a bound signature changed its slot (%v → %v, bound=%v, %v)", h1, h2, ok, err))
	}
	return PassCheck("the entity and the signature carried over it are bound together; a re-carry leaves the slot as it was")
}

// caseBRevoke sends c's case-(b) revoke of chain.links[i], presenting the
// link itself as `capability`.
func caseBRevoke(c *PeerClient, chain selfChain, i int) (entity.Envelope, error) {
	params, err := (types.CapabilityRevokeRequestData{Token: chain.links[i], Reason: "validate-peer rev 7"}).ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	sub := selfChain{links: chain.links[:i+1], included: chain.included}
	env, err := executeWithSelfChainParams(c, sub, fmt.Sprintf("entity://%s/system/capability", c.RemotePeerID()), "revoke", params, nil)
	if err != nil {
		return entity.Envelope{}, err
	}
	resp, _, err := c.SendRawEnvelope(env)
	return resp, err
}

// --- K-29 rev 6 ---

func probeNestedConstraintSkipped(ctx context.Context, client *PeerClient) CheckOutcome {
	queryEntry := func(constraints map[string]any) types.GrantEntry {
		g := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/query"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"find"}},
		}
		if constraints != nil {
			raw, _ := ecf.Encode(constraints)
			g.Constraints = cbor.RawMessage(raw)
		}
		return g
	}
	nested := queryEntry(map[string]any{"type_scope": map[string]any{"include": []string{"*"}, "k29_rev6_unknown": "x"}})
	plain := queryEntry(nil)
	send := func(caps []chainCap) (uint, string, error) {
		chain, err := mintSelfChain(client, caps)
		if err != nil {
			return 0, "", err
		}
		params, err := makeQueryParams(types.QueryExpressionData{TypeFilter: "system/peer"})
		if err != nil {
			return 0, "", err
		}
		env, err := executeWithSelfChainParams(client, chain, fmt.Sprintf("entity://%s/system/query", client.RemotePeerID()), "find", params, nil)
		if err != nil {
			return 0, "", err
		}
		resp, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return 0, "", err
		}
		st, code, _, _ := extractStatusAndCode(resp)
		return st, code, nil
	}
	if st, code, err := send([]chainCap{{grant: plain}}); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("positive control: a plain query grant answered %d/%q (%v), so the row cannot discriminate", st, code, err))
	}
	if st, code, err := send([]chainCap{{grant: nested}}); err != nil || st != 403 {
		return FailCheck(fmt.Sprintf("a lone entry whose type_scope carries a field query does not understand answered %d/%q (%v); rev 6 S-13: fail-closed all the way down — the entry is unreadable, 403", st, code, err))
	}
	if st, code, err := send([]chainCap{{grant: nested, extra: []types.GrantEntry{plain}}}); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("the same entry beside a readable sibling answered %d/%q (%v); the entry is skipped, and the sibling authorizes", st, code, err))
	}
	return PassCheck("the nested unknown field made its entry unreadable (403 alone, admitted beside a readable sibling)")
}

// --- K-24 ---

func probeLinkValidity(client *PeerClient, createdAt uint64, expiresAt *uint64, wantStatus uint, wantCode string) CheckOutcome {
	identity := client.IdentityEntity()
	parent := client.CapEntity().ContentHash
	td := types.CapabilityTokenData{
		Grants:  []types.GrantEntry{validChainCaps(nil, 1)[0].grant},
		Granter: types.SingleSigGranter(identity.ContentHash), Grantee: identity.ContentHash,
		Parent: &parent, CreatedAt: createdAt, ExpiresAt: expiresAt,
	}
	capEnt, sig, err := createCapabilityToken(td, client.Keypair(), identity)
	if err != nil {
		return FailCheck("mint: " + err.Error())
	}
	params, _, _ := buildSimpleGetParams()
	env, err := buildDelegatedExecute(client, capEnt, sig, serverTreeURI(client), "get", params, admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	resp, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	st, code, _, _ := extractStatusAndCode(resp)
	if st != wantStatus || code != wantCode {
		return FailCheck(fmt.Sprintf("answered %d/%q, want %d/%q", st, code, wantStatus, wantCode))
	}
	return PassCheck(fmt.Sprintf("%d/%q", st, code))
}

// clockSeam drives system/validate/clock.
func clockSeam(ctx context.Context, client *PeerClient, op string, params map[string]any) (conformance.ClockRead, uint, error) {
	raw, _ := ecf.Encode(params)
	p, err := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
	if err != nil {
		return conformance.ClockRead{}, 0, err
	}
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/%s", client.remotePeerID, conformance.PatternClock), op, p, nil)
	if err != nil {
		return conformance.ClockRead{}, 0, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return conformance.ClockRead{}, 0, err
	}
	var cr conformance.ClockRead
	if rd.Status == 200 {
		_, err = decodeResultData(rd, &cr)
	}
	return cr, rd.Status, err
}

func probeValidityBoundaryThroughSeam(ctx context.Context, client *PeerClient) CheckOutcome {
	start, st, err := clockSeam(ctx, client, "read", map[string]any{})
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("system/validate/clock read answered %d (%v): K-24 is driven through the declared seam only; until the seam answers, the row is not driven (%s)", st, err, client.SeamAuthority))
	}
	// Steps are relative to the clock the peer reports, and are undone at
	// the end; nothing is discarded, so R does not move.
	offset := int64(0)
	stepTo := func(target uint64) error {
		cur, st, err := clockSeam(ctx, client, "read", map[string]any{})
		if err != nil || st != 200 {
			return fmt.Errorf("read: %d %v", st, err)
		}
		d := int64(target) - int64(cur.F)
		if _, st, err := clockSeam(ctx, client, "step", map[string]any{"delta_ms": d}); err != nil || st != 200 {
			return fmt.Errorf("step: %d %v", st, err)
		}
		offset += d
		return nil
	}
	defer func() { _, _, _ = clockSeam(ctx, client, "step", map[string]any{"delta_ms": -offset}) }()
	const s = uint64(30_000) // the declared S (RECOMMENDED; go declares it)
	createdAt := start.F + 120_000
	expiresAt := start.F + 180_000
	for _, tc := range []struct {
		f    uint64
		st   uint
		code string
	}{
		// The peer's F keeps running between a step and the request it
		// judges, so each arm sits a margin inside its side of the boundary
		// rather than on the millisecond the row names.
		{createdAt - s - 2_000, 403, "capability_not_yet_valid"},
		{createdAt - s + 2_000, 200, ""},
		{expiresAt + s - 2_000, 200, ""},
		{expiresAt + s, 403, "capability_expired"},
	} {
		if err := stepTo(tc.f); err != nil {
			return FailCheck("drive the clock seam: " + err.Error())
		}
		out := probeLinkValidity(client, createdAt, &expiresAt, tc.st, tc.code)
		if out.severity != Pass {
			return FailCheck(fmt.Sprintf("at F = %+d ms from start: %s", int64(tc.f)-int64(start.F), out.message))
		}
	}
	return PassCheck("not yet valid below start − S, valid inside, expired at end + S — on the peer's own F, moved through the seam")
}

// --- K-33 ---

func probePublishedRootUnchanged(ctx context.Context, client *PeerClient) CheckOutcome {
	const rootPath = "system/peer/published-root"
	read := func() (hash.Hash, error) {
		e, _, err := client.TreeGet(ctx, rootPath)
		return e.ContentHash, err
	}
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	// Connection lifecycle writes operational state (system/peer/status/…)
	// under the tracked prefix — any client connecting or leaving moves the
	// root, unrelated to these requests. So the row looks for one quiet
	// window in three: a peer that writes on every admitted request moves the
	// root in all three and fails.
	var before hash.Hash
	quiet := false
	for attempt := 1; attempt <= 3 && !quiet; attempt++ {
		time.Sleep(300 * time.Millisecond)
		b, err := read()
		if err != nil {
			return FailCheck("the published root is not readable at " + rootPath + " (start the peer with --publish-root): " + err.Error())
		}
		before = b
		for i := 0; i < 3; i++ {
			params, resource, _ := buildSimpleGetParams()
			if _, _, err := x.SendExecute(ctx, serverTreeURI(x), "get", params, resource); err != nil {
				return FailCheck("send: " + err.Error())
			}
		}
		_, inc, err := signedTargets(x.keypair, 2)
		if err != nil {
			return FailCheck(err.Error())
		}
		if err := carryOnTreeGet(ctx, x, inc); err != nil {
			return FailCheck("send with foreign signatures: " + err.Error())
		}
		time.Sleep(300 * time.Millisecond)
		after, err := read()
		if err != nil {
			return FailCheck("re-read: " + err.Error())
		}
		quiet = after == before
	}
	if !quiet {
		return FailCheck("the published root moved across admitted requests that write nothing, in each of 3 windows — a record, a count or a request-scoped signature reached the tree (rev 6/7 K-33)")
	}
	// The observable is live: a write moves it.
	raw, _ := ecf.Encode(map[string]any{"k33": time.Now().UnixNano()})
	ent, _ := entity.NewEntity("test/k33", cbor.RawMessage(raw))
	// Under the tracked prefix: go publishes the root of its own system/
	// subtree, so a write elsewhere would not move it either.
	if _, err := client.TreePut(ctx, fmt.Sprintf("system/note/k33-%d", time.Now().UnixNano()), ent); err != nil {
		return FailCheck("positive control: tree:put: " + err.Error())
	}
	for i := 0; i < 20; i++ {
		time.Sleep(100 * time.Millisecond)
		if h, err := read(); err == nil && h != before {
			return PassCheck("unchanged across 4 admitted requests that wrote nothing (one carrying foreign signatures); a tree:put then moved it")
		}
	}
	return FailCheck("positive control: a tree:put did not move the published root within 2 s, so 'unchanged' proves nothing here")
}

// --- K-35 ---

func probeSeamsFloorRefused(ctx context.Context, client *PeerClient) CheckOutcome {
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	statuses := map[string]uint{}
	for _, pattern := range []string{conformance.PatternEcho, conformance.PatternDispatchOutbound, conformance.PatternClock, conformance.PatternDiscoveryDial} {
		raw, _ := ecf.Encode(map[string]any{})
		p, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
		env, _, err := x.SendExecute(ctx, fmt.Sprintf("entity://%s/%s", x.remotePeerID, pattern), "read", p, nil)
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		statuses[pattern] = rdStatus(env)
	}
	mode := ""
	for pattern, st := range statuses {
		switch {
		case st == 404 && (mode == "" || mode == "off"):
			mode = "off"
		case st == 403 && (mode == "" || mode == "on"):
			mode = "on"
		default:
			return FailCheck(fmt.Sprintf("a floor-only caller reached %s with %d (all: %v); rev 7 R-3: 404 with the mode off, 403 capability_denied with it on — never served", pattern, st, statuses))
		}
	}
	if mode == "off" {
		return PassCheck("conformance mode off: every system/validate/ operation answered 404 handler_not_found")
	}
	return PassCheck("conformance mode on: a floor-only caller was refused 403 at every system/validate/ operation")
}

// requestMint sends capability:request for grants from c and answers the
// status and, on 200, the minted token's data.
func requestMint(ctx context.Context, c *PeerClient, grants []types.GrantEntry) (uint, *types.CapabilityTokenData, error) {
	params, err := types.CapabilityRequestData{Grants: grants}.ToEntity()
	if err != nil {
		return 0, nil, err
	}
	env, _, err := c.SendExecute(ctx, fmt.Sprintf("entity://%s/system/capability", c.remotePeerID), "request", params, nil)
	if err != nil {
		return 0, nil, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil || rd.Status != 200 {
		return rdStatus(env), nil, err
	}
	var res entity.Entity
	if err := ecf.Decode(rd.Result, &res); err != nil {
		return rd.Status, nil, err
	}
	var grant types.CapabilityGrantData
	if err := ecf.Decode(res.Data, &grant); err != nil {
		return rd.Status, nil, err
	}
	tokEnt, ok := env.Included[grant.Token]
	if !ok {
		return rd.Status, nil, fmt.Errorf("minted token %s not in included", grant.Token)
	}
	tok, err := types.CapabilityTokenDataFromEntity(tokEnt)
	return rd.Status, &tok, err
}

// handlerIncludes lists every grant entry's handler includes, for a failure
// message that says what was minted rather than only that it was wrong.
func handlerIncludes(gs []types.GrantEntry) [][]string {
	out := make([][]string, 0, len(gs))
	for _, g := range gs {
		out = append(out, g.Handlers.Include)
	}
	return out
}

// probeRequestMintedRootNamesNoSeam drives the mint-side half of rev 10 §7's
// reading (c). The dispatch gate reads the chain's root, and request mints a
// root from the caller's own requested grants, so on an open-access peer a
// floor `*` caller asking for a seam would otherwise hold a root that names it.
// The control — the operator-named harness minted the same — keeps a peer that
// refuses every request from passing.
func probeRequestMintedRootNamesNoSeam(ctx context.Context, client *PeerClient) CheckOutcome {
	seam := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{conformance.PatternClock}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	st, tok, err := requestMint(ctx, x, []types.GrantEntry{seam})
	if err != nil {
		return FailCheck("seam-only request: " + err.Error())
	}
	if tok != nil && capability.RootNamesSeams(*tok) {
		return FailCheck(fmt.Sprintf("a fresh identity asked capability:request for system/validate/clock and was minted a root naming it: RootNamesSeams admits it at dispatch (rev 10 §7; a root names a seam only for a key an exact-match policy entry names); the minted root's handler includes: %v", handlerIncludes(tok.Grants)))
	}
	seamOnly := st
	mixed := "not driven: the fresh identity holds no grant to pair with the seam"
	if fg := x.Grants(); len(fg) > 0 {
		st, tok, err = requestMint(ctx, x, []types.GrantEntry{fg[0], seam})
		if err != nil {
			return FailCheck("mixed request: " + err.Error())
		}
		if tok != nil && capability.RootNamesSeams(*tok) {
			return FailCheck(fmt.Sprintf("a fresh identity's request pairing its floor grant (handlers %v) with system/validate/clock was minted a root naming the seam (rev 10 §7); the minted root's handler includes: %v",
				fg[0].Handlers.Include, handlerIncludes(tok.Grants)))
		}
		mixed = fmt.Sprintf("mixed %d, minted root names no seam", st)
	}
	if err := ensureOperatorChosen(ctx, client); err != nil {
		return FailCheck("make the harness operator-named (the control): " + err.Error())
	}
	st, tok, err = requestMint(ctx, client, []types.GrantEntry{seam})
	if err != nil {
		return FailCheck("control request: " + err.Error())
	}
	if st != 200 || tok == nil || !capability.RootNamesSeams(*tok) {
		return FailCheck(fmt.Sprintf("the control failed: the harness, named by an exact-match policy entry that names system/validate/clock, asked for it and got %d without a seam-naming root — the rule must strip seams for unnamed keys, not refuse everyone", st))
	}
	return PassCheck(fmt.Sprintf("fresh identity: seam-only %d, %s; operator-named harness: 200, root names the seam", seamOnly, mixed))
}

// --- K-17 ---

func probeDiscoveryDialSeam(ctx context.Context, client *PeerClient) CheckOutcome {
	if _, st, err := clockSeam(ctx, client, "read", map[string]any{}); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("the conformance surface is not reachable (%d, %v; %s): K-17 is driven through system/validate/discovery-dial only", st, err, client.SeamAuthority))
	}
	resp, err := startSessionResponder(ctx)
	if err != nil {
		return FailCheck("start the check set's responder: " + err.Error())
	}
	defer resp.Close()
	dial := func(accept []string) (conformance.DiscoveryDialResult, uint, error) {
		raw, _ := ecf.Encode(conformance.DiscoveryDialParams{Address: resp.Addr(), Accept: accept})
		p, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
		env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/%s", client.remotePeerID, conformance.PatternDiscoveryDial), "dial", p, nil)
		if err != nil {
			return conformance.DiscoveryDialResult{}, 0, err
		}
		rd, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err != nil {
			return conformance.DiscoveryDialResult{}, 0, err
		}
		var out conformance.DiscoveryDialResult
		if rd.Status == 200 {
			_, err = decodeResultData(rd, &out)
		}
		return out, rd.Status, err
	}
	refused, st, err := dial([]string{})
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("dial (accept nobody) answered %d (%v); the peer must dial the responder at %s over a session", st, err, resp.Addr()))
	}
	if refused.Accepted || refused.PeerID != resp.PeerID() {
		return FailCheck(fmt.Sprintf("dial (accept nobody): accepted=%v peer_id=%q; want refused, decided on the responder's id %q", refused.Accepted, refused.PeerID, resp.PeerID()))
	}
	if n := resp.Authenticated(); n != 0 {
		return FailCheck(fmt.Sprintf("the refused dial still sent authenticate (%d seen at the responder): the decision ran after the initiator identified itself", n))
	}
	accepted, st, err := dial([]string{resp.PeerID()})
	if err != nil || st != 200 || !accepted.Accepted {
		return FailCheck(fmt.Sprintf("dial (accept the responder) answered %d accepted=%v (%v)", st, accepted.Accepted, err))
	}
	if !resp.WaitAuthenticated(1, 2*time.Second) {
		return FailCheck("the accepted dial never authenticated at the responder")
	}
	return PassCheck("refused: no authenticate reached the responder; accepted: authenticate followed — decided on the received peer_id")
}

// --- K-21 (the arms the clock seam drives without a discard) ---

const k21Ref = "V7 §5.2 as amended by core post-0.8.3.25 rev 5/6 S-5 (K-21, through system/validate/clock)"

// probeClockStepsWithoutDiscard drives K-21's non-destructive arms through
// the seam: a request admitted, then the clock set back past its issue (within
// S) → the repeat is 409, never re-executed; a forward step of years with no
// discard → a fresh request is refused during it and served at once after
// it; D never passes F, and R never moves without a discard. The discard,
// restart and crash arms need the harness to restart the instance and are
// not driven here.
func probeClockStepsWithoutDiscard(ctx context.Context, client *PeerClient) CheckOutcome {
	start, st, err := clockSeam(ctx, client, "read", map[string]any{})
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("system/validate/clock read answered %d (%v): K-21 is driven through the declared seam only (%s)", st, err, client.SeamAuthority))
	}
	offset := int64(0)
	// While the peer's F is far from ours, our requests are stale on it — the
	// correcting step included. S-5's sender's offset is the remedy: stamp
	// issued_at by the peer's F, as an authenticated refusal's `now` reports.
	step := func(d int64) error {
		defer withSenderOffset(offset)()
		if _, st, err := clockSeam(ctx, client, "step", map[string]any{"delta_ms": d}); err != nil || st != 200 {
			return fmt.Errorf("step %d: %d %v", d, st, err)
		}
		offset += d
		return nil
	}
	defer func() {
		if offset != 0 {
			// The token may have expired on the stepped clock (rev 9 S-7):
			// renew on the session first, then correct, then re-handshake.
			func() { defer withSenderOffset(offset)(); _ = client.Renew(ctx) }()
			_ = step(-offset)
			_ = client.Reconnect(ctx)
		}
	}()

	// Arm 1: admitted, clock set back 10 s past its issue (inside S), resent.
	env, err := s5Request(client, func(*types.ExecuteData) {})
	if err != nil {
		return FailCheck(err.Error())
	}
	if st, _, ed, err := sendExact(client, env); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("positive control: the request answered %d/%q (%v)", st, ed.Code, err))
	}
	ed, _ := types.ExecuteDataFromEntity(env.Root)
	cur, _, _ := clockSeam(ctx, client, "read", map[string]any{})
	if err := step(int64(ed.IssuedAt) - int64(cur.F) - 10_000); err != nil {
		return FailCheck(err.Error())
	}
	if st, _, e, err := sendExact(client, env); err != nil || st != 409 || e.Code != "duplicate_request_id" {
		return FailCheck(fmt.Sprintf("with the clock set back past the request's issue, its repeat answered %d/%q (%v); a recorded request is never executed twice — 409", st, e.Code, err))
	}
	if err := step(-offset); err != nil {
		return FailCheck(err.Error())
	}

	// Arm 2: a forward step of ten years, no discard.
	const years = int64(10 * 365 * 24 * 3_600_000)
	if err := step(years); err != nil {
		return FailCheck(err.Error())
	}
	during, _, _ := clockSeam(ctx, client, "read", map[string]any{})
	env2, err := s5Request(client, func(*types.ExecuteData) {})
	if err != nil {
		return FailCheck(err.Error())
	}
	if st, _, e, err := sendExact(client, env2); err != nil || st != 401 || e.Code != "stale_request" {
		return FailCheck(fmt.Sprintf("during a forward step of ten years a fresh request answered %d/%q (%v); it is expired on F — 401 stale_request", st, e.Code, err))
	}
	if during.F == 0 {
		restore := withSenderOffset(offset)
		during, _, _ = clockSeam(ctx, client, "read", map[string]any{})
		restore()
	}
	// Rev 9: D's advancement is a note, not a rule the check set drives.
	// What a counterparty observes is driven here — the repeat, the refusal
	// during the step, service after it, and R unmoved.
	//
	// Rev 9 S-7: the harness's handshake token expires, and ten years on F it
	// has. The holder's remedy is renewal on the live session (S-6), which
	// mints on F; that token authorizes the correcting step. After it, the
	// harness re-handshakes, since a token minted ten years ahead is not yet
	// valid once F is corrected.
	if err := func() error { defer withSenderOffset(offset)(); return client.Renew(ctx) }(); err != nil {
		return FailCheck("ten years forward the harness's token has expired, and renewing it on the session failed, so the step cannot be corrected: " + err.Error())
	}
	if err := step(-years); err != nil {
		return FailCheck(err.Error())
	}
	if err := client.Reconnect(ctx); err != nil {
		return FailCheck("after the step was corrected the harness could not re-handshake: " + err.Error())
	}
	env3, err := s5Request(client, func(*types.ExecuteData) {})
	if err != nil {
		return FailCheck(err.Error())
	}
	if st, _, e, err := sendExact(client, env3); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("after the step was corrected a fresh request answered %d/%q (%v); with nothing discarded during it, it is served at once", st, e.Code, err))
	}
	end, _, _ := clockSeam(ctx, client, "read", map[string]any{})
	if end.R != start.R {
		return FailCheck(fmt.Sprintf("R moved from %d to %d with no discard; it rises only when state is given up", start.R, end.R))
	}
	return PassCheck("set back past its issue → 409; ten years forward → 401 during, 200 at once after (the harness renewed on the session to correct the step); R unmoved")
}

// withSenderOffset stamps this process's requests offset ms from its wall
// clock until the returned func is called (S-5's sender's offset).
func withSenderOffset(offset int64) (restore func()) {
	if offset == 0 {
		return func() {}
	}
	return capability.SetFreshnessClock(func() uint64 { return uint64(time.Now().UnixMilli() + offset) })
}

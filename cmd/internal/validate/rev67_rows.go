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
	k34Ref = "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 7 S-7/S-10 (K-34, the durable-write bound)"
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
	r.Declare("durable_write_floor_signatures_bound_nowhere", "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 7 S-7/S-10 (K-34, the durable-write bound) — a fresh identity on the floor carries signatures over targets of its choosing in an ordinary request's included: each is visible to a handler IN that request (attestation:verify finds it at its pointer), and none is bound afterwards")
	r.Declare("durable_write_chosen_signatures_bound", "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 7 S-7/S-10 (K-34, the durable-write bound) — the same signature carried on a chain rooted at an operator-chosen grantee IS bound at its invariant pointer (the positive half: the row above cannot pass on a peer that binds nothing)")
	r.Declare("durable_write_floor_case_b_cached", "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 7 S-7/S-10 (K-34, the durable-write bound) — a floor-rooted chain's case-(b) revoke is answered 200 with revoke-result cached: true, writes nothing under system/capability/revocations/, and the revoked link is refused")
	r.Declare("revocation_case_b_marker_charged_to_root_grantee", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 6/7 S-7 (K-23) — under an operator-chosen chain a case-(b) revoke answers a revoke-result naming a bound marker whose charged_to is the chain's root grantee; a repeat answers the same record")
	r.Declare("peer_revocation_beside_floor_rooted_chain_cached", "V7 §4.6/§5.2 as amended by core post-0.8.3.25 rev 7 S-9 (K-27) — a key's self-revocation delivered beside a floor-rooted chain that names it is held in the bounded cache, not bound, and still refuses the key's authenticate")
	r.Declare("restriction_nested_unknown_field_entry_skipped", "V7 §2.10/§5.6/§5.7 as amended by core post-0.8.3.25 rev 6 S-13 (K-29) — a query grant whose type_scope carries a field query does not understand is unreadable: alone → 403; beside the same grant without it → admitted")
	r.Declare("validity_future_dated_link_not_yet_valid", "V7 §5.5/§5.7 as amended by core post-0.8.3.25 rev 7 S-8 G-2/G-6 (K-24) — a link whose created_at is later than F + S is 403 capability_not_yet_valid (G-2)")
	r.Declare("validity_empty_interval_expired", "V7 §5.5/§5.7 as amended by core post-0.8.3.25 rev 7 S-8 G-2/G-6 (K-24) — a link with an empty interval (ttl 0: expires_at = created_at) is 403 capability_expired (G-6)")
	r.Declare("validity_boundary_through_clock_seam", "V7 §5.5/§5.7 as amended by core post-0.8.3.25 rev 7 S-8 G-2/G-6 (K-24) — through system/validate/clock, at the declared S: F just below start − S → not yet valid; just above → valid; just below end + S → valid; at end + S → expired (2 s margins: the peer's F runs between a step and the request it judges)")
	r.Declare("private_state_published_root_unchanged", "V7 §5.2 as amended by core post-0.8.3.25 rev 6/7 S-5 (K-33, private state) — the published root is unchanged across admitted requests that write nothing to the tree, including a floor request whose included carries foreign signatures")
	r.Declare("seams_floor_caller_refused", "V7 §6.2/§5.2 as amended by core post-0.8.3.25 rev 7 R-3 (K-35, the seams; their home at the fold is GUIDE-CONFORMANCE §7a) — a fresh identity holding only the floor: every system/validate/ operation is 404 handler_not_found with conformance mode off, and 403 capability_denied with it on")

	r.Declare("durable_write_recarry_is_not_a_write", "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 7 S-7/R-1 (K-34, the durable-write bound) — an operator-chosen caller re-carries ONE signature on 1,100 requests (past a 1,024 quota), then makes a case-(b) revoke: 200 with a bound marker, never 429 — a binding already held is not a durable write and is not charged")
	r.Run("durable_write_floor_signatures_bound_nowhere", func() CheckOutcome { return probeFloorSignaturesRequestScoped(ctx, client) })
	r.Run("durable_write_chosen_signatures_bound", func() CheckOutcome { return probeChosenSignaturesBound(ctx, client) })
	r.Run("durable_write_recarry_is_not_a_write", func() CheckOutcome { return probeRecarryIsNotAWrite(ctx, client) })
	r.Run("durable_write_floor_case_b_cached", func() CheckOutcome { return probeFloorCaseBCached(ctx, client) })
	r.Run("revocation_case_b_marker_charged_to_root_grantee", func() CheckOutcome { return probeMarkerChargedToRootGrantee(ctx, client) })
	r.Run("peer_revocation_beside_floor_rooted_chain_cached", func() CheckOutcome { return probeRevocationBesideFloorChain(ctx, client) })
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
	grants = append(grants, types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/validate/*"}},
		Resources:  types.CapabilityScope{Include: []string{"*", "/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Peers:      &types.CapabilityScope{Include: []string{"*"}},
	})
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
			return FailCheck(fmt.Sprintf("a floor identity's signature over a target of its choosing is bound at %s after the request: a durable write any fresh identity can make (rev 7 R-1)", slotPath(x.keypair, tgt)))
		}
	}
	if vr.Valid {
		return PassCheck("a handler in the request found the signature at its pointer; none of the floor identity's 4 signatures is bound afterwards")
	}
	// The visibility half failed. Control: the same shape on a chain the
	// operator chose, where the signature binds before the handler runs. If
	// the handler refuses that too, its refusal is not about visibility.
	if err := ensureOperatorChosen(ctx, client); err != nil {
		return FailCheck(fmt.Sprintf("the handler in the floor request did not find the signature (verify: %q), and the control cannot run: %v", vr.Reason, err))
	}
	ctlKP, _ := crypto.Generate()
	ctl, _, err := verifyIncluded(client, ctlKP, nil)
	if err != nil || !ctl.Valid {
		return FailCheck(fmt.Sprintf("nothing was bound (the R-1 half holds), but the handler arm is not drivable here: attestation:verify refused an attestation carried in included even on an operator-chosen chain (control: valid=%v %q, %v), as it did on the floor (%q) — its refusal is about the attestation, not the signature's visibility", ctl.Valid, ctl.Reason, err, vr.Reason))
	}
	return FailCheck(fmt.Sprintf("nothing was bound, but a handler in the same request did not find the request-scoped signature at its pointer (verify: valid=false, %q), while on an operator-chosen chain it did; rev 7 R-1: request-scoped means visible through ctx for this request's dispatch", vr.Reason))
}

func mustCBOR(v any) cbor.RawMessage {
	b, _ := cbor.Marshal(v)
	return b
}

func probeChosenSignaturesBound(ctx context.Context, client *PeerClient) CheckOutcome {
	if err := ensureOperatorChosen(ctx, client); err != nil {
		return FailCheck("the harness could not become operator-chosen, so the row cannot run: " + err.Error())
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
	if !ok {
		return FailCheck("a signature carried on a chain rooted at an operator-chosen grantee is not bound at its pointer; rev 7 R-1 binds it, charged to that grantee")
	}
	return PassCheck("bound at its invariant pointer, on a chain whose root grantee the operator chose")
}

// recarryRequests exceeds the 1,024-write quota go and py declare. A seat whose
// quota is larger is not driven past it, and the PASS says how far it was.
const recarryRequests = 1100

// probeRecarryIsNotAWrite is py's quota finding as a row (py
// ROUTING-2026-10-08-b §3): a seat that charges per signature CARRIED rather
// than per binding WRITTEN empties a chosen party's quota on the entities
// every request re-carries, after which its case-(b) revokes answer 429 — and
// no revocation row says "quota". Here the one signature is bound by the
// first request and merely re-carried by the rest.
func probeRecarryIsNotAWrite(ctx context.Context, client *PeerClient) CheckOutcome {
	if err := ensureOperatorChosen(ctx, client); err != nil {
		return FailCheck("the harness could not become operator-chosen, so the row cannot run: " + err.Error())
	}
	kp, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	targets, inc, err := signedTargets(kp, 1)
	if err != nil {
		return FailCheck(err.Error())
	}
	for i := 0; i < recarryRequests; i++ {
		if err := carryOnTreeGet(ctx, client, inc); err != nil {
			return FailCheck(fmt.Sprintf("request %d of %d re-carrying one signature: %v", i+1, recarryRequests, err))
		}
	}
	if ok, err := bound(ctx, client, slotPath(kp, targets[0])); err != nil || !ok {
		return FailCheck(fmt.Sprintf("the re-carried signature is not bound (bound=%v, %v): the positive half of K-34 (durable_write_chosen_signatures_bound) should have bound it on the first request, so this row cannot say what the re-carries cost", ok, err))
	}
	chain, err := mintSelfChain(client, validChainCaps(nil, 2))
	if err != nil {
		return FailCheck("mint chain: " + err.Error())
	}
	resp, err := caseBRevoke(client, chain, 1)
	if err != nil {
		return FailCheck("send revoke: " + err.Error())
	}
	st, code, _, _ := extractStatusAndCode(resp)
	if st == 429 {
		return FailCheck(fmt.Sprintf("after %d requests re-carrying ONE already-bound signature, a case-(b) revoke answered 429/%q: the quota was charged per signature carried, not per binding written (rev 7 S-7: a binding already held is not a durable write)", recarryRequests, code))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("the case-(b) revoke after the re-carries answered %d/%q, want 200", st, code))
	}
	res, _, err := decodeRevokeResult(resp)
	if err != nil {
		return FailCheck(err.Error())
	}
	if res.Cached || res.Record == nil {
		return FailCheck(fmt.Sprintf("under an operator-chosen chain the marker is bound; revoke-result says cached=%v, record=%v", res.Cached, res.Record))
	}
	return PassCheck(fmt.Sprintf("%d re-carries of one bound signature, then a case-(b) revoke: 200 with a bound marker (drives a quota of at most %d)", recarryRequests, recarryRequests-1))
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

func probeFloorCaseBCached(ctx context.Context, client *PeerClient) CheckOutcome {
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	chain, err := mintSelfChain(x, validChainCaps(nil, 2))
	if err != nil {
		return FailCheck("mint chain: " + err.Error())
	}
	use, err := executeWithSelfChain(x, chain, serverTreeURI(x), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if c := admitOutcome(x, use, "positive control: the floor identity's 2-link chain before any revoke"); c.Severity != Pass {
		return FailCheck("positive control failed, so the row cannot discriminate: " + c.Message)
	}
	resp, err := caseBRevoke(x, chain, 1)
	if err != nil {
		return FailCheck("send revoke: " + err.Error())
	}
	if st, code, _, _ := extractStatusAndCode(resp); st != 200 {
		return FailCheck(fmt.Sprintf("the floor identity's case-(b) revoke of its own link answered %d/%q, want 200", st, code))
	}
	res, _, err := decodeRevokeResult(resp)
	if err != nil {
		return FailCheck(err.Error())
	}
	if !res.Cached || res.Record != nil || res.Path != "" {
		return FailCheck(fmt.Sprintf("revoke-result {path %q, record %v, cached %v}: a floor-rooted chain makes no durable write — rev 7 R-2 answers cached: true, bound nowhere", res.Path, res.Record, res.Cached))
	}
	if ok, err := bound(ctx, client, "system/capability/revocations/"+hex.EncodeToString(chain.links[1].Bytes())); err != nil || ok {
		return FailCheck(fmt.Sprintf("a marker for the floor-rooted link is bound under system/capability/revocations/ (bound=%v, %v)", ok, err))
	}
	after, err := executeWithSelfChain(x, chain, serverTreeURI(x), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	return toOutcome(withCheck(denyOutcome(x, after, "the chain through the cached-revoked link (the cache is consulted beside the marker subtree)", false), "", ""))
}

func probeMarkerChargedToRootGrantee(ctx context.Context, client *PeerClient) CheckOutcome {
	if err := ensureOperatorChosen(ctx, client); err != nil {
		return FailCheck("the harness could not become operator-chosen, so the row cannot run: " + err.Error())
	}
	chain, err := mintSelfChain(client, validChainCaps(nil, 2))
	if err != nil {
		return FailCheck("mint chain: " + err.Error())
	}
	var first hash.Hash
	for i := 0; i < 2; i++ {
		resp, err := caseBRevoke(client, chain, 1)
		if err != nil {
			return FailCheck("send revoke: " + err.Error())
		}
		if st, code, _, _ := extractStatusAndCode(resp); st != 200 {
			return FailCheck(fmt.Sprintf("case-(b) revoke %d answered %d/%q, want 200", i+1, st, code))
		}
		res, rec, err := decodeRevokeResult(resp)
		if err != nil {
			return FailCheck(err.Error())
		}
		if res.Cached || res.Record == nil {
			return FailCheck(fmt.Sprintf("under an operator-chosen chain the marker is bound; revoke-result says cached=%v, record=%v", res.Cached, res.Record))
		}
		var m types.CapabilityRevocationData
		if rec.Type != types.TypeCapRevocation || ecf.Decode(rec.Data, &m) != nil || m.Token != chain.links[1] {
			return FailCheck(fmt.Sprintf("revoke-result's record is a %q, not the marker for the revoked link", rec.Type))
		}
		if m.ChargedTo != client.identityEntity.ContentHash {
			return FailCheck(fmt.Sprintf("the case-(b) marker is charged_to %s, not the chain's root grantee %s (rev 6/7 S-7)", m.ChargedTo, client.identityEntity.ContentHash))
		}
		if i == 0 {
			first = *res.Record
		} else if *res.Record != first {
			return FailCheck("a repeat revoke answered a different record; the record is never overwritten, so a repeat answers the bound one (rev 7 G-3)")
		}
	}
	return PassCheck("a bound marker charged_to the root grantee; the repeat answered the same record")
}

// --- K-27 rev 7 ---

func probeRevocationBesideFloorChain(ctx context.Context, client *PeerClient) CheckOutcome {
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	y, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	yID, _ := y.IdentityEntity()
	// x delegates a tree:get link to y: a floor-rooted chain that names y.
	now := uint64(time.Now().UnixMilli())
	exp := now + 300_000
	parent := x.CapEntity().ContentHash
	link, linkSig, err := createCapabilityToken(types.CapabilityTokenData{
		Grants: []types.GrantEntry{validChainCaps(nil, 1)[0].grant}, Granter: types.SingleSigGranter(x.identityEntity.ContentHash),
		Grantee: yID.ContentHash, Parent: &parent, CreatedAt: now - 1000, ExpiresAt: &exp,
	}, x.keypair, x.identityEntity)
	if err != nil {
		return FailCheck("mint link: " + err.Error())
	}
	rev, err := selfRevocation(y, y)
	if err != nil {
		return FailCheck(err.Error())
	}
	rev[link.ContentHash] = link
	rev[linkSig.ContentHash] = linkSig
	for h, e := range x.AuthenticateIncluded() {
		rev[h] = e
	}
	rev[x.CapEntity().ContentHash] = x.CapEntity()
	if err := carryOnTreeGet(ctx, x, rev); err != nil {
		return FailCheck("carry: " + err.Error())
	}
	if ok, err := bound(ctx, client, "system/peer/revocations/"+hex.EncodeToString(yID.ContentHash.Bytes())); err != nil || ok {
		return FailCheck(fmt.Sprintf("the revocation delivered beside a floor-rooted chain is bound (bound=%v, %v); rev 7: that is S-9's third tier, the bounded cache", ok, err))
	}
	yc, err := connectAsKeypair(ctx, client.addr, y)
	if err == nil {
		yc.Close()
		return FailCheck("the revoked key authenticated: a cached revocation must still be enforced")
	}
	return PassCheck("held in the cache, not bound, and the key's authenticate refused: " + err.Error())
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
			_ = step(-offset)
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
	if during.D > during.F {
		return FailCheck(fmt.Sprintf("D=%d is past F=%d", during.D, during.F))
	}
	if during.D >= start.F+uint64(years)/2 {
		return FailCheck("D followed the step: it advances at ρ × elapsed monotonic time, never with F")
	}
	if err := step(-years); err != nil {
		return FailCheck(err.Error())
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
	return PassCheck("set back past its issue → 409; ten years forward → 401 during, 200 at once after; D ≤ F and D did not follow the step; R unmoved")
}

// withSenderOffset stamps this process's requests offset ms from its wall
// clock until the returned func is called (S-5's sender's offset).
func withSenderOffset(offset int64) (restore func()) {
	if offset == 0 {
		return func() {}
	}
	return capability.SetFreshnessClock(func() uint64 { return uint64(time.Now().UnixMilli() + offset) })
}

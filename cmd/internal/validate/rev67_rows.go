package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

// Core post-0.8.3.25 rows still standing at revision 12: S-10's carriage
// persists nothing (K-34), S-7's markers (K-23), S-6's handshake lifetime
// (K-8), S-13's restrictions (K-29), S-8's validity (K-24) and private state
// (K-33).
//
// Each Declare cites LANDED sections as a literal (pass 0b resolves them
// statically); the revision is named in prose.
const (
	k34Ref = "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 9 S-7/S-10 (K-34, carriage persists nothing)"
	k23r9  = "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 9 S-7 (K-23, record lifetime)"
	k24Ref = "V7 §5.5/§5.7 as amended by core post-0.8.3.25 rev 7 S-8 G-2/G-6 (K-24)"
	k29r6  = "V7 §2.10/§5.6/§5.7 as amended by core post-0.8.3.25 rev 6 S-13 (K-29)"
	k23r67 = "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 6/7 S-7 (K-23)"
)

func runCoreRev67Security(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catSecurity)
	r.Declare("durable_write_floor_signatures_bound_nowhere", "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 9 S-7/S-10 (K-34, carriage persists nothing) — a fresh identity on the floor carries signatures over targets of its choosing in a tree:get's included: none is bound at system/signature/{hex} afterwards")
	r.Declare("carriage_operator_chain_signatures_bound_nowhere", "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 9 S-7/S-10 (K-34, carriage persists nothing) — the same signature carried on a chain rooted at a policy-named grantee is not bound either: carrying persists nothing, whoever carries it (rev 7 bound it; rev 9 withdrew the distinction)")
	r.Declare("carriage_tree_put_binds_signed_entity", "V7 §3.5/§5.1/§6.2/§6.5 as amended by core post-0.8.3.25 rev 9 S-7/S-10 (K-34, carriage persists nothing) — a tree:put of a signed entity with its signature in included binds both, and a second put re-carrying the same signature leaves its slot unchanged")
	r.Declare("revocation_own_handshake_token_revoked", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 rev 12 S-6/S-7 (K-23) — a holder whose own handshake token covers revoke revokes it: the marker is bound at system/capability/revocations/{hex} (read from the tree), the token is refused, and the next handshake mints a different token that is admitted")
	r.Declare("revocation_by_hash_or_presented_binds_marker", "V7 §5.1/§6.2 as amended by core post-0.8.3.25 S-7 (K-23) — a revoke by bare hash of a link never seen here, and one presenting the chain, each bind the marker (read from the tree); the link is 403 capability_revoked after each")
	r.Declare("handshake_token_lifetime_is_the_entry_s", "V7 §4.4/§3.6 as amended by core post-0.8.3.25 rev 12 S-6 (K-8) — a key an exact-match policy entry names gets a handshake token carrying that entry's ttl_ms, and none when the entry sets none")
	r.Declare("validity_future_dated_link_not_yet_valid", "V7 §5.5/§5.7 as amended by core post-0.8.3.25 rev 7 S-8 G-2/G-6 (K-24) — a link whose created_at is later than F + S is 403 capability_not_yet_valid (G-2)")
	r.Declare("validity_empty_interval_expired", "V7 §5.5/§5.7 as amended by core post-0.8.3.25 rev 7 S-8 G-2/G-6 (K-24) — a link with an empty interval (ttl 0: expires_at = created_at) is 403 capability_expired (G-6)")

	r.Run("durable_write_floor_signatures_bound_nowhere", func() CheckOutcome { return probeFloorSignaturesBoundNowhere(ctx, client) })
	r.Run("carriage_operator_chain_signatures_bound_nowhere", func() CheckOutcome { return probeOperatorChainSignaturesNotBound(ctx, client) })
	r.Run("carriage_tree_put_binds_signed_entity", func() CheckOutcome { return probeTreePutBindsSignature(ctx, client) })
	r.Run("revocation_own_handshake_token_revoked", func() CheckOutcome { return probeOwnHandshakeTokenRevoked(ctx, client) })
	r.Run("revocation_by_hash_or_presented_binds_marker", func() CheckOutcome { return probeRevokeByHashOrPresented(ctx, client) })
	r.Run("handshake_token_lifetime_is_the_entry_s", func() CheckOutcome { return probeHandshakeLifetimeIsTheEntrys(ctx, client) })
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

// ensureHarnessEntry writes an exact-match policy entry for the harness's own
// identity, which mirrors the grants it already holds (an exact-match entry is
// also capability:request's ceiling) and adds the conformance handlers. Having
// written it, the harness re-handshakes, so its connection capability is the
// one every later handshake mints under that entry — the reconnect-stability
// rows compare exactly that.
func ensureHarnessEntry(ctx context.Context, client *PeerClient) error {
	pattern := hex.EncodeToString(client.identityEntity.ContentHash.Bytes())
	if ok, err := bound(ctx, client, "system/capability/policy/"+pattern); err == nil && ok {
		return nil
	}
	grants := append([]types.GrantEntry(nil), client.Grants()...)
	// One entry per conformance handler, by name: a handshake mint keeps only
	// the entries the peer's advertised served-scope covers, and it advertises
	// each registered handler by its pattern.
	for _, h := range []string{conformance.PatternEcho, conformance.PatternDispatchOutbound} {
		grants = append(grants, types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{h}},
			Resources:  types.CapabilityScope{Include: []string{"*", "/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
			Peers:      &types.CapabilityScope{Include: []string{"*"}},
		})
	}
	entry := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: grants,
		Notes: "validate-peer harness: its grants and the conformance handlers"}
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

// carryOnTreeGet sends an ordinary tree:get from client with extras in its
// `included`. The request's own verdict is not under test.
func carryOnTreeGet(ctx context.Context, client *PeerClient, extras map[hash.Hash]entity.Entity) error {
	params, resource, err := buildSimpleGetParams()
	if err != nil {
		return err
	}
	_, _, err = client.SendExecuteWithIncluded(ctx, serverTreeURI(client), "get", params, resource, extras)
	return err
}

// --- K-34 ---

// probeFloorSignaturesBoundNowhere is K-34's core half: carried signatures
// on a core tree:get are bound nowhere afterwards. The handler-visibility
// half needs EXTENSION-ATTESTATION and runs in that category
// (probeCarriedSignatureVisibleToHandler).
func probeFloorSignaturesBoundNowhere(ctx context.Context, client *PeerClient) CheckOutcome {
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	targets, inc, err := signedTargets(x.keypair, 3)
	if err != nil {
		return FailCheck(err.Error())
	}
	if err := carryOnTreeGet(ctx, x, inc); err != nil {
		return FailCheck("the floor identity's tree:get carrying signatures: " + err.Error())
	}
	for _, tgt := range targets {
		ok, err := bound(ctx, client, slotPath(x.keypair, tgt))
		if err != nil {
			return FailCheck("read slot: " + err.Error())
		}
		if ok {
			return FailCheck(fmt.Sprintf("a floor identity's signature over a target of its choosing is bound at %s after the request: carrying persists nothing (S-10)", slotPath(x.keypair, tgt)))
		}
	}
	return PassCheck(fmt.Sprintf("none of the floor identity's %d carried signatures is bound afterwards", len(targets)))
}

// probeCarriedSignatureVisibleToHandler is K-34's handler half, in the
// attestation category: a signature carried in included is visible to a
// handler in that request (attestation:verify finds it at its pointer), and
// none is bound afterwards.
func probeCarriedSignatureVisibleToHandler(ctx context.Context, client *PeerClient) CheckOutcome {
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
	if err := ensureHarnessEntry(ctx, client); err != nil {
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
	if err := ensureHarnessEntry(ctx, client); err != nil {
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

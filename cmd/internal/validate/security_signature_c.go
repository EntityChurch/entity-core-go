package validate

import (
	"context"
	"fmt"
	"math/big"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// PROPOSAL-POST-0.8.3.30-C DRAFT 3 §6: a signature means what its math says,
// and the invariant pointer is where you look. These rows replace the five
// that asserted 0.8.3.30's write rule, held pointer and auto-binding
// (signature_junk_does_not_suppress_genuine,
// signature_path_conflict_refuses_and_binds_nowhere,
// signature_ingestion_skips_a_held_slot,
// signature_slot_takes_only_the_signers_own_entity,
// carriage_tree_put_binds_signed_entity). Each refused input sits beside the
// admitted one it differs from in one fact (GUIDE-CONFORMANCE §2.4a).
//
// The Declare citations name LANDED sections as literals (pass 0b resolves
// them statically); the proposal is named in prose.
const cRef = "V7 §3.5, §6.5, §7.3 as amended by post-0.8.3.30 C DRAFT 3"

const (
	rowCNoWriteRule        = "signature_pointer_has_no_write_rule"
	rowCCarryingPersists   = "signature_carrying_persists_nothing_on_a_put"
	rowCStrictVerification = "signature_strict_verification_refuses_s_plus_l"
	rowCAlgorithmIgnored   = "signature_algorithm_is_ignored"
	rowCCarriedRelabel     = "signature_carried_relabel_is_not_located"
)

func declareSignatureCRows(r *CheckRunner) {
	r.Declare(rowCNoWriteRule, "V7 §3.5, §6.5 as amended by post-0.8.3.30 C DRAFT 3 items 1, 4, 6 — a tree:put at the caller's own invariant pointer of a junk signature, then of another signer's signature, is 200 and bound at the path named, never relocated; control: the same put under a child capability that does not cover the pointer → 403")
	r.Declare(rowCCarryingPersists, "V7 §6.5 as amended by post-0.8.3.30 C DRAFT 3 item 3 — a tree:put carrying three verifying signatures over the put entity, each by a fresh key, is 200 and none is bound at its pointer afterwards; control: the caller's own signature written at its pointer under a covering capability is bound")
	r.Declare(rowCStrictVerification, "V7 §7.3 as amended by post-0.8.3.30 C DRAFT 3 item 7 (F175) — a request whose envelope signature has S replaced by S + L is refused 401; control: the same request with S → 200")
	r.Declare(rowCCarriedRelabel, "V7 §3.5, §5.2 as amended by post-0.8.3.30 C DRAFT 7 item 2 (F188) — a chain link's genuine signature carried only in included with its signer rewritten, the pointer empty → 403, as for a link with no signature; control: the same signature with its fields intact → 200")
	r.Declare(rowCAlgorithmIgnored, "V7 §3.5, §7.3 as amended by post-0.8.3.30 C DRAFT 3 item 7a (F174) — a request whose capability's signature is carried with a leftover algorithm member, any value, is admitted as without it (200)")
}

func runSignatureCRows(r *CheckRunner, client *PeerClient) {
	ctx := context.Background()
	r.Run(rowCNoWriteRule, func() CheckOutcome { return probeCNoWriteRule(ctx, client) })
	r.Run(rowCCarryingPersists, func() CheckOutcome { return probeCCarryingPersistsNothing(ctx, client) })
	r.Run(rowCStrictVerification, func() CheckOutcome { return probeCStrictVerification(client) })
	r.Run(rowCAlgorithmIgnored, func() CheckOutcome { return probeCAlgorithmIgnored(client) })
	r.Run(rowCCarriedRelabel, func() CheckOutcome { return probeCCarriedRelabel(client) })
}

// cFreshTarget is a fresh entity for one row to sign.
func cFreshTarget(tag string) (entity.Entity, error) {
	return entity.NewEntity("test/c-target", mustEncode(map[string]any{"at": uint64(time.Now().UnixNano()), "tag": tag}))
}

// putEntityAt sends tree:put of e at path from client, with extras in
// `included`, and returns the status and code.
func putEntityAt(ctx context.Context, client *PeerClient, path string, e entity.Entity, extras map[hash.Hash]entity.Entity) (uint, string, error) {
	params, resource, err := tree.CreatePutRequest(path, &e)
	if err != nil {
		return 0, "", err
	}
	env, _, err := client.SendExecuteWithIncluded(ctx, serverTreeURI(client), "put", params, resource, extras)
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := extractStatusAndCode(env)
	return st, code, err
}

func uncovered(st uint, code string) bool {
	return st == 401 || (st == 403 && code == "capability_denied")
}

func probeCNoWriteRule(ctx context.Context, client *PeerClient) CheckOutcome {
	target, err := cFreshTarget("no-write-rule")
	if err != nil {
		return FailCheck(err.Error())
	}
	id := client.IdentityEntity()
	pointer := signerSlot(client.LocalPeerID(), target.ContentHash)
	junk, err := types.SignatureData{Target: target.ContentHash, Signer: id.ContentHash,
		Signature: make([]byte, 64)}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	stranger, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	strangers, strangerID, err := signFor(stranger, target.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	for _, c := range []struct {
		what string
		e    entity.Entity
		inc  map[hash.Hash]entity.Entity
	}{
		{"a junk signature", junk, nil},
		{"another signer's signature", strangers, map[hash.Hash]entity.Entity{strangerID.ContentHash: strangerID}},
	} {
		st, code, err := putEntityAt(ctx, client, pointer, c.e, c.inc)
		if err != nil {
			return FailCheck(c.what + ": " + err.Error())
		}
		if uncovered(st, code) {
			return SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — unmeasured", pointer, st, code))
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("%s: %s at the caller's own pointer answered %d/%q, want 200 — a write under system/signature/ is governed by capability like any other path (%s items 1, 6)", rowCNoWriteRule, c.what, st, code, cRef))
		}
		if h, ok, err := treeGetHashClient(ctx, client, pointer); err != nil || !ok || h != c.e.ContentHash {
			return FailCheck(fmt.Sprintf("%s: %s answered 200, but %s holds %v (bound %v, err %v) — a write that names a path is bound there (%s item 4)", rowCNoWriteRule, c.what, pointer, h, ok, err, cRef))
		}
	}
	if exists, err := treeGetExistsClient(ctx, client, signerSlot(stranger.PeerID(), target.ContentHash)); err != nil || exists {
		return FailCheck(fmt.Sprintf("%s: the stranger's signature was also bound at its own pointer (err %v) — a write is never relocated (%s item 4)", rowCNoWriteRule, err, cRef))
	}
	// Control: the caller's authority, not the pointer, is what refuses.
	chain, err := mintSelfChain(client, []chainCap{{grant: types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"test/c-elsewhere/*"}},
		Operations: types.CapabilityScope{Include: []string{"put"}},
	}}})
	if err != nil {
		return FailCheck("mint the control's child capability: " + err.Error())
	}
	params, resource, err := tree.CreatePutRequest(pointer, &junk)
	if err != nil {
		return FailCheck(err.Error())
	}
	env, err := executeWithSelfChainParams(client, chain, serverTreeURI(client), "put", params, resource)
	if err != nil {
		return FailCheck("build the control: " + err.Error())
	}
	resp, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return FailCheck("send the control: " + err.Error())
	}
	if st, code, _, _ := extractStatusAndCode(resp); st != 403 {
		return FailCheck(fmt.Sprintf("%s: control: a put at the pointer under a child capability covering only test/c-elsewhere/* answered %d/%q, want 403 — without it the row cannot tell an open tree from one with no write rule", rowCNoWriteRule, st, code))
	}
	return PassCheck("a junk signature and another signer's signature at the caller's pointer: each 200 and bound there; the same put under a capability that does not cover the pointer: 403")
}

func probeCCarryingPersistsNothing(ctx context.Context, client *PeerClient) CheckOutcome {
	doc, err := cFreshTarget("carrying-persists-nothing")
	if err != nil {
		return FailCheck(err.Error())
	}
	inc := map[hash.Hash]entity.Entity{}
	var fresh []crypto.Keypair
	for i := 0; i < 3; i++ {
		kp, err := crypto.Generate()
		if err != nil {
			return FailCheck(err.Error())
		}
		sig, id, err := signFor(kp, doc.ContentHash)
		if err != nil {
			return FailCheck(err.Error())
		}
		inc[sig.ContentHash], inc[id.ContentHash] = sig, id
		fresh = append(fresh, kp)
	}
	path := fmt.Sprintf("test/c-carry/%d", time.Now().UnixNano())
	st, code, err := putEntityAt(ctx, client, path, doc, inc)
	if err != nil {
		return FailCheck("put: " + err.Error())
	}
	if uncovered(st, code) {
		return SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — unmeasured", path, st, code))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("%s: a tree:put carrying three fresh-key signatures over the put entity answered %d/%q, want 200", rowCCarryingPersists, st, code))
	}
	for _, kp := range fresh {
		p := signerSlot(kp.PeerID(), doc.ContentHash)
		ok, err := treeGetExistsClient(ctx, client, p)
		if err != nil {
			return FailCheck("read pointer: " + err.Error())
		}
		if ok {
			return FailCheck(fmt.Sprintf("%s: a fresh key's signature carried on the put is bound at %s afterwards — carrying persists nothing, without exception; a caller with a fresh key per signature would grow the peer's store without bound (%s item 3)", rowCCarryingPersists, p, cRef))
		}
	}
	// Control: a signature the caller writes at its pointer is stored.
	own, ownID, err := signFor(client.Keypair(), doc.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	ptr := signerSlot(client.LocalPeerID(), doc.ContentHash)
	if st, code, err := putEntityAt(ctx, client, ptr, own, map[hash.Hash]entity.Entity{ownID.ContentHash: ownID}); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: control: the caller's own signature written at %s answered %d/%q (%v), want 200 — the row cannot tell a peer that stores nothing from one that stores nothing carried", rowCCarryingPersists, ptr, st, code, err))
	}
	if h, ok, err := treeGetHashClient(ctx, client, ptr); err != nil || !ok || h != own.ContentHash {
		return FailCheck(fmt.Sprintf("%s: control: the written signature is not at %s (bound %v, err %v)", rowCCarryingPersists, ptr, ok, err))
	}
	return PassCheck("three fresh-key signatures carried on a put: none bound afterwards; the caller's own, written at its pointer: bound")
}

// cSelfChainEnvelope builds a tree:get on the admit path under a one-link
// self-delegated chain, and returns it with the hash of its leaf capability.
func cSelfChainEnvelope(client *PeerClient) (entity.Envelope, hash.Hash, error) {
	env, _, err := buildSelfChainExecute(client, validChainCaps(nil, 1), serverTreeURI(client), "get", admitResource())
	if err != nil {
		return entity.Envelope{}, hash.Hash{}, err
	}
	ed, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		return entity.Envelope{}, hash.Hash{}, err
	}
	return env, ed.Capability, nil
}

// cReplaceSignature swaps the signature in env.Included whose target is
// target for the one mutate builds from it. Exactly one must be there.
func cReplaceSignature(env *entity.Envelope, target hash.Hash, mutate func(*types.SignatureData)) error {
	return cReplaceSignatureEntity(env, target, func(sd types.SignatureData) (entity.Entity, error) {
		mutate(&sd)
		return sd.ToEntity()
	})
}

// cReplaceSignatureEntity is cReplaceSignature for a replacement that is not
// a SignatureData (a leftover member, a further field).
func cReplaceSignatureEntity(env *entity.Envelope, target hash.Hash, build func(types.SignatureData) (entity.Entity, error)) error {
	var found []hash.Hash
	for h, e := range env.Included {
		if e.Type != types.TypeSignature {
			continue
		}
		if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == target {
			found = append(found, h)
		}
	}
	if len(found) != 1 {
		return fmt.Errorf("want one signature over %s in included, found %d", target, len(found))
	}
	sd, _ := types.SignatureDataFromEntity(env.Included[found[0]])
	ne, err := build(sd)
	if err != nil {
		return err
	}
	delete(env.Included, found[0])
	env.Included[ne.ContentHash] = ne
	return nil
}

func cSend(client *PeerClient, env entity.Envelope) (uint, string, error) {
	resp, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := extractStatusAndCode(resp)
	return st, code, err
}

func probeCStrictVerification(client *PeerClient) CheckOutcome {
	ctl, _, err := cSelfChainEnvelope(client)
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if st, code, err := cSend(client, ctl); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: control: the request signed with S answered %d/%q (%v), want 200", rowCStrictVerification, st, code, err))
	}
	env, _, err := cSelfChainEnvelope(client)
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if err := cReplaceSignature(&env, env.Root.ContentHash, func(sd *types.SignatureData) { sd.Signature = ed25519AddL(sd.Signature) }); err != nil {
		return FailCheck(err.Error())
	}
	st, code, err := cSend(client, env)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st != 401 {
		return FailCheck(fmt.Sprintf("%s: the request whose envelope signature is S + L answered %d/%q, want 401 — Ed25519 verification is RFC 8032 §5.1.7 and refuses S ≥ L (%s item 7, F175)", rowCStrictVerification, st, code, cRef))
	}
	return PassCheck(fmt.Sprintf("S + L → %d/%q; S → 200", st, code))
}

func probeCAlgorithmIgnored(client *PeerClient) CheckOutcome {
	ctl, _, err := cSelfChainEnvelope(client)
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if st, code, err := cSend(client, ctl); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: control: the request with its capability's signature as signed answered %d/%q (%v), want 200", rowCAlgorithmIgnored, st, code, err))
	}
	for _, alg := range []any{"ed448", "x-not-a-key-type", uint64(7)} {
		env, capHash, err := cSelfChainEnvelope(client)
		if err != nil {
			return FailCheck("build: " + err.Error())
		}
		if err := cReplaceSignatureEntity(&env, capHash, func(sd types.SignatureData) (entity.Entity, error) {
			return entity.NewEntity(types.TypeSignature, mustEncode(map[string]any{
				"target": sd.Target, "signer": sd.Signer, "signature": sd.Signature, "algorithm": alg,
			}))
		}); err != nil {
			return FailCheck(err.Error())
		}
		st, code, err := cSend(client, env)
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("%s: the capability's signature carried with a leftover algorithm member %v answered %d/%q, want 200 — the member no longer exists and is MUST-ignored, and a refusal keyed to it is one a third party controls (%s item 7a, F174)", rowCAlgorithmIgnored, alg, st, code, cRef))
		}
	}
	return PassCheck("the capability's signature carried with a leftover algorithm member (three values): each admitted 200, as without it")
}

// probeCCarriedRelabel: in included a candidate is a system/signature whose
// target and signer name what is asked, and nothing else carried is one
// (F188). The link's own signature, its signer rewritten, is a signature filed
// under the wrong name: not found, so the link has none.
func probeCCarriedRelabel(client *PeerClient) CheckOutcome {
	ctl, _, err := cSelfChainEnvelope(client)
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if st, code, err := cSend(client, ctl); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("%s: control: the link's signature carried with its fields intact answered %d/%q (%v), want 200", rowCCarriedRelabel, st, code, err))
	}
	env, capHash, err := cSelfChainEnvelope(client)
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	stranger, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	strangerID, err := stranger.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	if err := cReplaceSignature(&env, capHash, func(sd *types.SignatureData) { sd.Signer = strangerID.ContentHash }); err != nil {
		return FailCheck(err.Error())
	}
	st, code, err := cSend(client, env)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st != 403 {
		return FailCheck(fmt.Sprintf("%s: the link's genuine signature carried with its signer rewritten, pointer empty, answered %d/%q, want 403 — in included the fields locate, so a relabel is not a candidate and the link has no signature (V7 §3.5, post-0.8.3.30 C DRAFT 7 item 2, F188)", rowCCarriedRelabel, st, code))
	}
	return PassCheck(fmt.Sprintf("carried relabel of the link's signature → %d/%q; fields intact → 200", st, code))
}

// ed25519L is the order of the Ed25519 base point (RFC 8032 §5.1).
var ed25519L, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

// ed25519AddL returns sig with S replaced by S + L: the same scalar, the
// encoding RFC 8032 §5.1.7 refuses. S + L < 2^256 for every reduced S.
func ed25519AddL(sig []byte) []byte {
	if len(sig) != 64 {
		return sig
	}
	rev := func(b []byte) []byte {
		r := make([]byte, len(b))
		for i := range b {
			r[i] = b[len(b)-1-i]
		}
		return r
	}
	s := new(big.Int).SetBytes(rev(sig[32:]))
	s.Add(s, ed25519L)
	return append(append([]byte(nil), sig[:32]...), rev(s.FillBytes(make([]byte, 32)))...)
}

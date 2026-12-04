package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// K-28 — core post-0.8.3.25 rev 3 S-10: a signature is bound at its invariant
// pointer only after it verifies; a slot holding one that does not is
// reclaimed by one that does; a verified binding is never displaced.
//
// The attack it closes: anyone who learns a target hash plants a junk
// signature in a signer's slot first, the genuine one then collides, and every
// later read of that signer's signature on that target fails — suppression,
// and once statements count only when signed, the revival of whatever a
// suppressed signed revocation revoked.
const k28Ref = "V7 §3.5 Signature storage as amended by core post-0.8.3.25 rev 3 S-10 (K-28)"

// probeJunkSignatureDoesNotSuppress puts, at OUR OWN signature slot for a
// fresh target, first a junk signature (right signer, zero bytes) and then the
// genuine one, then the junk again. PASS: junk refused, genuine accepted, junk
// refused again. FAIL: the genuine signature is refused after the junk (the
// suppression), or the junk displaces it. WARN: the junk was bound but the
// genuine one still reclaimed the slot (verify-after-bind — the property
// holds, the store took unverified content).
func probeJunkSignatureDoesNotSuppress(client *PeerClient) CheckOutcome {
	const name = "signature_junk_does_not_suppress_genuine"
	kp := client.Keypair()
	identity := client.IdentityEntity()
	target, err := entity.NewEntity("test/k28-target", mustEncode(map[string]any{"at": uint64(time.Now().UnixNano())}))
	if err != nil {
		return FailCheck("build target: " + err.Error())
	}
	mkSig := func(sig []byte) (entity.Entity, error) {
		return types.SignatureData{Target: target.ContentHash, Signer: identity.ContentHash,
			Algorithm: crypto.KeyTypeString(kp.KeyType), Signature: sig}.ToEntity()
	}
	junk, err := mkSig(make([]byte, len(kp.Sign(target.ContentHash.Bytes()))))
	if err != nil {
		return FailCheck("build junk: " + err.Error())
	}
	genuine, err := mkSig(kp.Sign(target.ContentHash.Bytes()))
	if err != nil {
		return FailCheck("build genuine: " + err.Error())
	}
	slot := types.InvariantSignaturePath(string(client.LocalPeerID()), target.ContentHash)
	uri := fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
	put := func(e entity.Entity) (uint, string, error) {
		params, resource, err := tree.CreatePutRequest(slot, &e)
		if err != nil {
			return 0, "", err
		}
		respEnv, _, err := client.SendExecute(context.Background(), uri, "put", params, resource)
		if err != nil {
			return 0, "", err
		}
		status, code, _, err := extractStatusAndCode(respEnv)
		return uint(status), code, err
	}
	junkStatus, junkCode, err := put(junk)
	if err != nil {
		return FailCheck("put junk: " + err.Error())
	}
	if junkStatus == 401 || (junkStatus == 403 && junkCode == "capability_denied") {
		return SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — unmeasured", slot, junkStatus, junkCode))
	}
	genStatus, genCode, err := put(genuine)
	if err != nil {
		return FailCheck("put genuine: " + err.Error())
	}
	if genStatus < 200 || genStatus >= 300 {
		return FailCheck(fmt.Sprintf("%s: after a junk signature was put at %s (answered %d/%q), the GENUINE signature was refused %d/%q — the junk suppresses it (%s)",
			name, slot, junkStatus, junkCode, genStatus, genCode, k28Ref))
	}
	againStatus, againCode, err := put(junk)
	if err != nil {
		return FailCheck("put junk again: " + err.Error())
	}
	if againStatus >= 200 && againStatus < 300 {
		return FailCheck(fmt.Sprintf("%s: the junk signature displaced the verified one at %s (%d) — a verified binding is never displaced (%s)", name, slot, againStatus, k28Ref))
	}
	if junkStatus >= 200 && junkStatus < 300 {
		return WarnCheck(fmt.Sprintf("the genuine signature reclaimed the slot and was not displaced, but the junk was bound first (%d) — S-10 binds only after verification", junkStatus))
	}
	_ = againCode
	return PassCheck(fmt.Sprintf("junk refused %d/%q, genuine bound, junk refused again — no suppression", junkStatus, junkCode))
}

// d17Ref cites the ruling the slot-conflict row drives.
const d17Ref = "V7 §3.5 as amended by post-0.8.3.29 DRAFT 2 D-17"

// probeSignaturePathConflict drives D-17: a tree:put at a signature slot whose
// signature cannot bind there is refused 400 signature_path_conflict, the
// write lands nowhere, and the same signature at the slot it does bind at is
// admitted. Two refused inputs, each beside its admitted twin:
//
//  1. a stranger's verifying signature at the client's slot → 400; the same
//     signature at the stranger's own slot → 200;
//  2. the client's signature over t′ at its slot for t → 400; the same
//     signature at its slot for t′ → 200.
//
// After each refusal a get of the named path finds nothing — the write was
// neither bound there nor (input 1) relocated to the stranger's slot ahead of
// the admitted twin. 403 permission_denied is the pre-D-17 answer and FAILs:
// §3.3 keeps that code for the executing handler's own grant.
func probeSignaturePathConflict(client *PeerClient) CheckOutcome {
	const name = "signature_path_conflict_refuses_and_binds_nowhere"
	ctx := context.Background()
	stamp := uint64(time.Now().UnixNano())
	newTarget := func(tag string) (entity.Entity, error) {
		return entity.NewEntity("test/d17-target", mustEncode(map[string]any{"at": stamp, "tag": tag}))
	}
	t1, err := newTarget("t")
	if err != nil {
		return FailCheck("build target: " + err.Error())
	}
	t2, err := newTarget("t-prime")
	if err != nil {
		return FailCheck("build target: " + err.Error())
	}
	put := func(path string, sig, id entity.Entity) (uint, string, error) {
		params, resource, err := tree.CreatePutRequest(path, &sig)
		if err != nil {
			return 0, "", err
		}
		uri := fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
		env, _, err := client.SendExecuteWithIncluded(ctx, uri, "put", params, resource,
			map[hash.Hash]entity.Entity{id.ContentHash: id})
		if err != nil {
			return 0, "", err
		}
		st, code, _, err := extractStatusAndCode(env)
		return st, code, err
	}
	refused := func(what, path string, sig, id entity.Entity) *CheckOutcome {
		st, code, err := put(path, sig, id)
		if err != nil {
			o := FailCheck(what + ": " + err.Error())
			return &o
		}
		if st == 401 || (st == 403 && code == "capability_denied") {
			o := SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — unmeasured", path, st, code))
			return &o
		}
		if st != 400 || code != "signature_path_conflict" {
			o := FailCheck(fmt.Sprintf("%s: %s: got %d/%q, want 400/signature_path_conflict (%s)", name, what, st, code, d17Ref))
			return &o
		}
		if exists, err := treeGetExistsClient(ctx, client, path); err != nil || exists {
			o := FailCheck(fmt.Sprintf("%s: %s: refused, but a get of %s then found a binding (err %v) — the write must land nowhere (%s)", name, what, path, err, d17Ref))
			return &o
		}
		return nil
	}
	admitted := func(what, path string, sig, id entity.Entity) *CheckOutcome {
		st, code, err := put(path, sig, id)
		if err != nil {
			o := FailCheck(what + ": " + err.Error())
			return &o
		}
		if st == 401 || (st == 403 && code == "capability_denied") {
			o := SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — the admitted twin is unmeasured", path, st, code))
			return &o
		}
		if st != 200 {
			o := FailCheck(fmt.Sprintf("%s: %s: got %d/%q, want 200 — the refusal must turn on the slot, not the signature (%s)", name, what, st, code, d17Ref))
			return &o
		}
		return nil
	}

	// Input 1: a stranger's signature over t at the client's slot, then at its own.
	stranger, err := crypto.Generate()
	if err != nil {
		return FailCheck("generate stranger: " + err.Error())
	}
	sSig, sID, err := signFor(stranger, t1.ContentHash)
	if err != nil {
		return FailCheck("sign as stranger: " + err.Error())
	}
	strangerSlot := signerSlot(stranger.PeerID(), t1.ContentHash)
	if o := refused("a stranger's verifying signature at the client's slot", signerSlot(client.LocalPeerID(), t1.ContentHash), sSig, sID); o != nil {
		return *o
	}
	if exists, err := treeGetExistsClient(ctx, client, strangerSlot); err != nil || exists {
		return FailCheck(fmt.Sprintf("%s: the refused write was relocated to the stranger's own slot %s (err %v) — refuse, never relocate (%s)", name, strangerSlot, err, d17Ref))
	}
	if o := admitted("the same signature at the stranger's own slot", strangerSlot, sSig, sID); o != nil {
		return *o
	}

	// Input 2: the client's signature over t′ at the slot for t, then at t′'s.
	cSig, cID, err := signFor(client.Keypair(), t2.ContentHash)
	if err != nil {
		return FailCheck("sign as client: " + err.Error())
	}
	if o := refused("a signature over t′ at the slot for t", signerSlot(client.LocalPeerID(), t1.ContentHash), cSig, cID); o != nil {
		return *o
	}
	if o := admitted("the same signature at the slot for t′", signerSlot(client.LocalPeerID(), t2.ContentHash), cSig, cID); o != nil {
		return *o
	}
	return PassCheck("both refusals 400/signature_path_conflict with nothing bound; both twins 200")
}

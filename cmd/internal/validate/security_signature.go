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

const rowIngestHeldSlot = "signature_ingestion_skips_a_held_slot"

const f167Ref = "V7 §3.5, §6.5 as amended by post-0.8.3.29 DRAFT 3 F167"

// probeIngestHeldSlot is F167. The client's slot for target t holds S1, its
// verifying signature. S2 is the same key's signature over t under a second
// system/peer — the client's identity plus a further data member — so it
// derives to the same slot and also verifies. A tree:put of t itself carrying
// S2 in included is an operation that binds the carried signatures over what
// it binds; S2 cannot take the slot, so it is not bound, and the operation is
// not refused for it: 200, slot still S1. Beside it, the refused input: a
// tree:put naming the slot with S2 → 400 signature_path_conflict, still S1.
// Refusing the first would let anyone who replays a verifying signature deny
// the operation that carries it.
func probeIngestHeldSlot(client *PeerClient) CheckOutcome {
	ctx := context.Background()
	stamp := uint64(time.Now().UnixNano())
	t, err := entity.NewEntity("test/f167-target", mustEncode(map[string]any{"at": stamp}))
	if err != nil {
		return FailCheck("build target: " + err.Error())
	}
	kp := client.Keypair()
	s1, id, err := signFor(kp, t.ContentHash)
	if err != nil {
		return FailCheck("sign S1: " + err.Error())
	}
	second, err := decoyIdentity(id, true)
	if err != nil {
		return FailCheck("build the second system/peer: " + err.Error())
	}
	s2, err := types.SignatureData{Target: t.ContentHash, Signer: second.ContentHash,
		Algorithm: crypto.KeyTypeString(kp.KeyType), Signature: kp.Sign(t.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		return FailCheck("sign S2: " + err.Error())
	}
	slot := signerSlot(client.LocalPeerID(), t.ContentHash)
	uri := fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
	put := func(path string, e entity.Entity, included map[hash.Hash]entity.Entity) (uint, string, error) {
		params, resource, err := tree.CreatePutRequest(path, &e)
		if err != nil {
			return 0, "", err
		}
		env, _, err := client.SendExecuteWithIncluded(ctx, uri, "put", params, resource, included)
		if err != nil {
			return 0, "", err
		}
		st, code, _, err := extractStatusAndCode(env)
		return st, code, err
	}
	uncovered := func(st uint, code string) bool { return st == 401 || (st == 403 && code == "capability_denied") }
	held := func(what string) *CheckOutcome {
		h, ok, err := treeGetHashClient(ctx, client, slot)
		if err != nil || !ok || h != s1.ContentHash {
			o := FailCheck(fmt.Sprintf("%s: after %s the slot holds %s (bound %v, err %v), want S1 %s — a verified binding is never displaced (%s)", rowIngestHeldSlot, what, h, ok, err, s1.ContentHash, f167Ref))
			return &o
		}
		return nil
	}

	// Fixture: S1 at the client's slot.
	st, code, err := put(slot, s1, map[hash.Hash]entity.Entity{id.ContentHash: id})
	if err != nil {
		return FailCheck("bind S1: " + err.Error())
	}
	if uncovered(st, code) {
		return SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — unmeasured", slot, st, code))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("fixture: binding S1 at its own slot answered %d/%q, want 200", st, code))
	}

	// Admitted: an operation carrying S2 succeeds, and the slot keeps S1.
	path := fmt.Sprintf("system/validate/f167-%d/t", stamp)
	st, code, err = put(path, t, map[hash.Hash]entity.Entity{second.ContentHash: second, s2.ContentHash: s2})
	if err != nil {
		return FailCheck("put t carrying S2: " + err.Error())
	}
	if uncovered(st, code) {
		return SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — the admitted input is unmeasured", path, st, code))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("%s: a tree:put of t carrying S2 (a verifying signature over t whose slot holds S1) answered %d/%q, want 200 — ingestion refuses nothing; the carried one is not bound (%s)", rowIngestHeldSlot, st, code, f167Ref))
	}
	if o := held("the put carrying S2"); o != nil {
		return *o
	}

	// Refused beside it: naming the slot with S2.
	st, code, err = put(slot, s2, map[hash.Hash]entity.Entity{second.ContentHash: second})
	if err != nil {
		return FailCheck("put S2 at the slot: " + err.Error())
	}
	if st != 400 || code != "signature_path_conflict" {
		return FailCheck(fmt.Sprintf("%s: a tree:put of S2 at the slot holding S1 answered %d/%q, want 400 signature_path_conflict (%s)", rowIngestHeldSlot, st, code, f167Ref))
	}
	if o := held("the refused put of S2"); o != nil {
		return *o
	}
	return PassCheck("an operation carrying a second verifying signature for a held slot → 200, slot unchanged; naming the slot with it → 400 signature_path_conflict, slot unchanged")
}

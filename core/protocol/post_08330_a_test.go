package protocol

import (
	"math/big"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// PROPOSAL-POST-0.8.3.30-A: a signature slot holds one entity, and what the
// signature does not cover is fixed by the slot. Each refused input sits
// beside the admitted one (GUIDE-CONFORMANCE §2.4a).

type slotFixture struct {
	kp     crypto.Keypair
	honest entity.Entity // the identity entity: {public_key, key_type}
	second entity.Entity // same key, a further data member: derives the same peer_id
	target hash.Hash
	slot   string
}

func newSlotFixture(t *testing.T) slotFixture {
	t.Helper()
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	honest, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ecf.Encode(map[string]any{
		"public_key": []byte(kp.PublicKey), "key_type": crypto.KeyTypeString(kp.KeyType), "x": uint64(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	second, err := entity.NewEntity(types.TypePeer, raw)
	if err != nil {
		t.Fatal(err)
	}
	var target hash.Hash
	target.Digest[0] = 0x31
	return slotFixture{kp: kp, honest: honest, second: second, target: target,
		slot: types.InvariantSignaturePath(string(kp.PeerID()), target)}
}

func (f slotFixture) sig(t *testing.T, signer entity.Entity, algorithm string, mutate func([]byte) []byte) entity.Entity {
	t.Helper()
	s := f.kp.Sign(f.target.Bytes())
	if mutate != nil {
		s = mutate(s)
	}
	e, err := types.SignatureData{Target: f.target, Signer: signer.ContentHash, Algorithm: algorithm, Signature: s}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func ingestOrFail(t *testing.T, cs store.ContentStore, li store.LocationIndex, ents ...entity.Entity) {
	t.Helper()
	inc := map[hash.Hash]entity.Entity{}
	for _, e := range ents {
		inc[e.ContentHash] = e
	}
	if err := IngestEnvelopeSignatures(cs, li, inc, hash.Hash{}); err != nil {
		t.Fatal(err)
	}
}

// addL returns an Ed25519 signature whose S is S + L: the second encoding of
// the same scalar that RFC 8032 §5.1.7 refuses (F175). S + L < 2^256 for
// every reduced S, so it fits the 32 bytes.
func addL(sig []byte) []byte {
	l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	le := func(b []byte) []byte {
		r := make([]byte, len(b))
		for i := range b {
			r[i] = b[len(b)-1-i]
		}
		return r
	}
	s := new(big.Int).SetBytes(le(sig[32:]))
	s.Add(s, l)
	out := append([]byte(nil), sig[:32]...)
	sb := s.FillBytes(make([]byte, 32))
	return append(out, le(sb)...)
}

// F173: S2, the honest signature bytes relabelled to a same-key system/peer
// with a further member, carried first, does not take the slot; S1 then binds
// and the read predicate answers yes. Control: S1 alone binds.
//
// Mutation: drop types.IsFloorIdentity from SignatureEntityVerifiesAtSlot →
// S2 binds first and S1 is skipped.
func TestF173RelabelledSignerDoesNotTakeTheSlot(t *testing.T) {
	f := newSlotFixture(t)
	s1 := f.sig(t, f.honest, "ed25519", nil)
	s2 := f.sig(t, f.second, "ed25519", nil)

	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	ingestOrFail(t, cs, li, f.second, s2)
	if got, ok := li.Get(f.slot); ok {
		t.Fatalf("the relabel took the slot: %s", got)
	}
	ingestOrFail(t, cs, li, f.honest, s1)
	if got, _ := li.Get(f.slot); got != s1.ContentHash {
		t.Fatalf("slot holds %s, want S1", got)
	}
	if !capability.SignatureVerifiesAtSlot(cs, s1.ContentHash, string(f.kp.PeerID()), f.target) {
		t.Fatal("the read predicate answers no for the signer's own signature")
	}
}

// F173 self-heal: a store whose slot already holds S2 (bound under 0.8.3.30)
// is reclaimed by S1 the first time it is carried.
func TestF173AStoredRelabelIsReclaimed(t *testing.T) {
	f := newSlotFixture(t)
	s1 := f.sig(t, f.honest, "ed25519", nil)
	s2 := f.sig(t, f.second, "ed25519", nil)

	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	for _, e := range []entity.Entity{f.second, s2} {
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := li.Set(f.slot, s2.ContentHash); err != nil {
		t.Fatal(err)
	}
	ingestOrFail(t, cs, li, f.honest, s1)
	if got, _ := li.Get(f.slot); got != s1.ContentHash {
		t.Fatalf("slot holds %s, want S1 (the relabel reclaimed)", got)
	}
}

// F174: S3, the honest signature with `algorithm` rewritten (or omitted), is
// not bound and does not hold the slot against S1.
//
// Mutation: restore `sd.Algorithm != "" &&` in the predicate → the omitted
// arm binds first and S1 is skipped.
func TestF174RewrittenAlgorithmDoesNotTakeTheSlot(t *testing.T) {
	for _, alg := range []string{"x", "", "ed448"} {
		f := newSlotFixture(t)
		s1 := f.sig(t, f.honest, "ed25519", nil)
		s3 := f.sig(t, f.honest, alg, nil)

		cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
		ingestOrFail(t, cs, li, f.honest, s3)
		if got, ok := li.Get(f.slot); ok {
			t.Fatalf("algorithm %q took the slot: %s", alg, got)
		}
		ingestOrFail(t, cs, li, f.honest, s1)
		if got, _ := li.Get(f.slot); got != s1.ContentHash {
			t.Fatalf("algorithm %q: slot holds %s, want S1", alg, got)
		}
	}
}

// F175: S with L added does not verify anywhere — not at crypto.Verify, not at
// the slot. Control: the reduced S verifies. Go's crypto/ed25519 already
// refuses S ≥ L (RFC 8032 §5.1.7); this pins it so a library swap cannot
// loosen it silently.
func TestF175NonCanonicalSDoesNotVerify(t *testing.T) {
	f := newSlotFixture(t)
	good := f.kp.Sign(f.target.Bytes())
	if !crypto.Verify(f.kp.KeyType, f.kp.PublicKey, f.target.Bytes(), good) {
		t.Fatal("control: the reduced signature does not verify")
	}
	if crypto.Verify(f.kp.KeyType, f.kp.PublicKey, f.target.Bytes(), addL(good)) {
		t.Fatal("S + L verifies: Ed25519 verification is not strict")
	}
	sL := f.sig(t, f.honest, "ed25519", addL)
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	ingestOrFail(t, cs, li, f.honest, sL)
	if got, ok := li.Get(f.slot); ok {
		t.Fatalf("S + L took the slot: %s", got)
	}
}

// The signature entity's own data has the same door F173 found in the
// signer's: §2.10 ignores a further member, so S4 = S1's four fields plus
// one more decodes to the same fields, verifies, and has another content
// hash. Anyone can build it from public bytes. Carried first, it must not
// take the slot; S1 then binds. Control: S1 alone binds (the F173 test).
//
// Mutation: drop types.IsCanonicalSignature from
// SignatureEntityVerifiesAtSlot → S4 binds first and S1 is skipped.
func TestASignatureWithAFurtherMemberDoesNotTakeTheSlot(t *testing.T) {
	f := newSlotFixture(t)
	s1 := f.sig(t, f.honest, "ed25519", nil)
	raw, err := ecf.Encode(map[string]any{
		"target": f.target, "signer": f.honest.ContentHash, "algorithm": "ed25519",
		"signature": f.kp.Sign(f.target.Bytes()), "x": uint64(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	s4, err := entity.NewEntity(types.TypeSignature, raw)
	if err != nil {
		t.Fatal(err)
	}
	if s4.ContentHash == s1.ContentHash {
		t.Fatal("fixture: S4 must be a different entity from S1")
	}

	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	ingestOrFail(t, cs, li, f.honest, s4)
	if got, ok := li.Get(f.slot); ok {
		t.Fatalf("a signature with a further member took the slot: %s", got)
	}
	ingestOrFail(t, cs, li, f.honest, s1)
	if got, _ := li.Get(f.slot); got != s1.ContentHash {
		t.Fatalf("slot holds %s, want S1", got)
	}
}

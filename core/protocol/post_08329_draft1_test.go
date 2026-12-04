package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestResourceAdmissionPairsEveryRefusal is §6.5 admission as post-0.8.3.29
// DRAFT 1 rules it, each refused entry beside an admitted one from just
// outside the refused set (GUIDE-CONFORMANCE §2.4a's mirror shape, F165).
//
//   - D-15, the scheme is not a segment: entity://{p}/x is admitted (it is
//     /{p}/x); entity://{p}//x and entity:///x keep an empty segment through
//     normalize and are refused. entity://{local}//x is refused too — go
//     admitted it until 2026-10-19, because admission read the output of
//     normalizeResourceTargets, which had already turned it into /x.
//   - D-16, control characters: C0 and DEL refused; C1 (U+0085) and SPACE
//     admitted.
//   - F164: a non-peer-id first segment is admitted, beside a malformed path.
//
// Mutations: restore the raw strings.Contains(p, "//") test → the entity://
// admitted rows fail; drop PathRulesHold's ValidatePathChars → the C0/DEL rows
// fail; admit from normalizeResourceTargets' output → the wire row fails.
func TestResourceAdmissionPairsEveryRefusal(t *testing.T) {
	local := crypto.PeerID("12D3KooWQYhTNQdmr3ArTeUHRYzFg94BKyTkoWBDWez9kSCVe2Xo")
	other := "12D3KooWRBy97UB99e3J6hiPesre1MZeuNQvfan4gBziswrRJsNK"
	pairs := []struct{ refused, admitted string }{
		{"entity://" + other + "//x", "entity://" + other + "/x"},
		{"entity:///x", "entity://" + other + "/x"},
		{"entity://" + string(local) + "//x", "entity://" + string(local) + "/x"},
		{"/" + other + "//x", "/" + other + "/x"},
		{"a\x01b", "a\u0085b"},
		{"a\x7fb", "a b"},
		{"/" + other + "/a\x1fb", "/" + other + "/a\u0080b"},
		{"//x", "/not-a-peer-id/x"},
		{"/a//secret", "/*/secret"},
	}
	for _, p := range pairs {
		if inadmissibleResourcePath(p.refused, local) == "" {
			t.Errorf("%q: admitted, want 400 invalid_path", p.refused)
		}
		if msg := inadmissibleResourcePath(p.admitted, local); msg != "" {
			t.Errorf("%q (beside refused %q): refused (%s), want admitted", p.admitted, p.refused, msg)
		}
	}

	// D-15 rule 3: the two spellings canonicalize to one operand, so they
	// answer the same under the same grant.
	for _, x := range []string{other, string(local)} {
		if a, b := capability.Canonicalize("entity://"+x+"/x", local), capability.Canonicalize("/"+x+"/x", local); a != b {
			t.Errorf("Canonicalize(entity://%s/x) = %q, Canonicalize(/%s/x) = %q: one address, two operands", x, a, x, b)
		}
	}
	if c := capability.Canonicalize("entity:///x", local); c != "//x" {
		t.Errorf("Canonicalize(entity:///x) = %q, want normalize's //x (D-15 rule 1)", c)
	}

	// On the wire: entity://{local}//x is 400 at admission, before scope.
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)
	d.Registry.Register("app/ord", &grant813OKHandler{})
	if err := SeedHandlersFromRegistry(d.Store, d.LocationIndex, d.Registry); err != nil {
		t.Fatal(err)
	}
	callerID, _ := callerKP.IdentityEntity()
	lp := string(localKP.PeerID())
	caps := capFromLocal(t, localKP, callerID, "app/ord")
	exp := capability.FreshnessNow() + 5_000
	for i, c := range []struct {
		target string
		want   int
	}{
		{"entity://" + lp + "//x", 400},
		{"entity://" + lp + "/a/b", 200},
	} {
		ed := types.ExecuteData{
			RequestID: "d15-" + string(rune('a'+i)), URI: entity.PathToURI("/" + lp + "/app/ord"), Operation: "get",
			Author: callerID.ContentHash, Capability: caps[0].ContentHash,
			Resource: &types.ResourceTarget{Targets: []string{c.target}},
			Audience: lp, ExpiresAt: &exp,
		}
		env := signExecuteAs(t, callerKP, callerID, ed)
		for _, e := range caps {
			env.Included[e.ContentHash] = e
		}
		cs := NewConnectionState()
		cs.Completed = true
		cs.SessionBinding = make([]byte, 32)
		cs.SessionChannel = "ecs"
		cs.SessionSecure = true
		cs.RemoteIdentityHash = callerID.ContentHash
		cs.RemotePeerID = callerKP.PeerID()
		if st, code := dispatchStatusCode(t, d, env, cs); int(st) != c.want {
			t.Errorf("target %q: got (%d, %q), want %d", c.target, st, code, c.want)
		}
	}
}

// TestSessionHelloAcceptsAnyDerivingIdentity is post-0.8.3.29 F160 at §4.7,
// the initiator's check of the responder's proof. Two system/peer entities
// derive to one peer_id when one carries an extra data member — decoded and
// ignored, so the key is the same — and they differ by content hash. The
// signature names the honest one. A decoy that the check selects first must
// not end the handshake.
//
// Mutation: restore the first-match break before proofSignedBy → the decoy
// is selected in about half of map iterations and this test fails within its
// 64 tries.
func TestSessionHelloAcceptsAnyDerivingIdentity(t *testing.T) {
	kp, _ := crypto.Generate()
	h, err := NewConnectHandler(kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	binding := make([]byte, 32)
	hello, err := h.SessionHelloEnvelope("ecs", binding)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ecf.Encode(map[string]any{
		"public_key": []byte(kp.PublicKey), "key_type": crypto.KeyTypeString(kp.KeyType), "decoy": uint64(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	decoy, err := entity.NewEntity(types.TypePeer, raw)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := types.PeerDataFromEntity(decoy); err != nil || string(d.PublicKey) != string(kp.PublicKey) {
		t.Fatalf("fixture: the decoy does not decode to the responder's key: %v", err)
	}
	included := map[hash.Hash]entity.Entity{decoy.ContentHash: decoy}
	for k, v := range hello.Included {
		if v.Type == types.TypePeer && v.ContentHash == decoy.ContentHash {
			t.Fatal("fixture: the decoy is the honest identity")
		}
		included[k] = v
	}
	planted := entity.NewEnvelope(hello.Root, included)
	for i := 0; i < 64; i++ {
		got, err := VerifySessionHello(planted, kp.PeerID(), "ecs", binding)
		if err != nil {
			t.Fatalf("try %d: a decoy system/peer deriving to the responder's peer_id ended the handshake: %v", i, err)
		}
		if got.Identity.ContentHash == decoy.ContentHash {
			t.Fatal("the decoy, which signed nothing, was returned as the responder's identity")
		}
	}
	// Admitted beside refused: the decoy alone (the honest identity removed)
	// has no verifying signature, and the session ends.
	alone := map[hash.Hash]entity.Entity{}
	for k, v := range included {
		if v.Type != types.TypePeer || v.ContentHash == decoy.ContentHash {
			alone[k] = v
		}
	}
	if _, err := VerifySessionHello(entity.NewEnvelope(hello.Root, alone), kp.PeerID(), "ecs", binding); err == nil {
		t.Fatal("a first frame whose only deriving identity signed nothing was accepted")
	}
}

// TestSessionHelloKeepsTheDerivedIdentityWhenTheDecoySigns is post-0.8.3.29
// DRAFT 3 (F170): §4.7's candidate is the identity entity, whose content hash
// is the floor hash of its own {public_key, key_type}. Here the decoy — the
// same key with a further data member — ALSO carries a verifying signature
// over the proof, so "any candidate that verifies" admits both. The kept
// identity must be the derived one whichever is examined first (map order
// over 64 tries covers both orders), and the decoy alone is refused.
//
// Mutation: drop the types.IsFloorIdentity guard in VerifySessionHello → the decoy
// is kept in about half the tries and the first assertion fails; and the
// decoy-alone frame is accepted, failing the second.
func TestSessionHelloKeepsTheDerivedIdentityWhenTheDecoySigns(t *testing.T) {
	kp, _ := crypto.Generate()
	h, err := NewConnectHandler(kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	binding := make([]byte, 32)
	hello, err := h.SessionHelloEnvelope("ecs", binding)
	if err != nil {
		t.Fatal(err)
	}
	honest, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ecf.Encode(map[string]any{
		"public_key": []byte(kp.PublicKey), "key_type": crypto.KeyTypeString(kp.KeyType), "decoy": uint64(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	decoy, err := entity.NewEntity(types.TypePeer, raw)
	if err != nil {
		t.Fatal(err)
	}
	proof, _, ok := findProof(hello.Included)
	if !ok {
		t.Fatal("fixture: the hello carries no session-proof")
	}
	decoySig, err := types.SignatureData{
		Target:    proof.ContentHash,
		Signer:    decoy.ContentHash,
		Algorithm: crypto.KeyTypeString(kp.KeyType),
		Signature: kp.Sign(proof.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	included := map[hash.Hash]entity.Entity{decoy.ContentHash: decoy, decoySig.ContentHash: decoySig}
	for k, v := range hello.Included {
		included[k] = v
	}
	if !proofSignedBy(included, proof.ContentHash, decoy.ContentHash, kp.KeyType, kp.PublicKey) {
		t.Fatal("fixture: the decoy's signature over the proof does not verify")
	}
	planted := entity.NewEnvelope(hello.Root, included)
	for i := 0; i < 64; i++ {
		got, err := VerifySessionHello(planted, kp.PeerID(), "ecs", binding)
		if err != nil {
			t.Fatalf("try %d: the handshake ended with the honest identity present: %v", i, err)
		}
		if got.Identity.ContentHash != honest.ContentHash {
			t.Fatalf("try %d: kept %s, not the identity derived from the key %s", i, got.Identity.ContentHash, honest.ContentHash)
		}
	}
	// Refused beside admitted: the decoy and its verifying signature alone.
	alone := map[hash.Hash]entity.Entity{}
	for k, v := range included {
		if v.Type == types.TypePeer && v.ContentHash != decoy.ContentHash {
			continue
		}
		alone[k] = v
	}
	if _, err := VerifySessionHello(entity.NewEnvelope(hello.Root, alone), kp.PeerID(), "ecs", binding); err == nil {
		t.Fatal("a first frame whose only signing candidate is not the identity entity was accepted")
	}
}

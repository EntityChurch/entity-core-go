package protocol

import (
	"crypto/rand"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// F159 (0.8.3.29 §5.5 signature_verifies) at the two go sites arch's four did
// not name, found after rust and py each counted more sites than the ruling
// listed: the authenticate.grant / reentry-grant acceptance, and the library's
// pre-session authenticate. go walks included in map order, so a first-match
// lookup denies only when a decoy sorts first; each test plants f159Decoys and
// repeats f159Rounds times so the restored first-match lookup goes red.
const (
	f159Decoys = 16
	f159Rounds = 8
)

// plantNonVerifying adds n signatures over target naming signer, each over a
// random message, so none verifies.
func plantNonVerifying(t *testing.T, kp crypto.Keypair, signer, target hash.Hash, n int, included map[hash.Hash]entity.Entity) {
	t.Helper()
	for i := 0; i < n; i++ {
		msg := make([]byte, 32)
		if _, err := rand.Read(msg); err != nil {
			t.Fatal(err)
		}
		ent, err := types.SignatureData{Target: target, Signer: signer, Algorithm: "ed25519", Signature: kp.Sign(msg)}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		included[ent.ContentHash] = ent
	}
}

func reentryGrantFixture(t *testing.T) (entity.Envelope, crypto.Keypair, hash.Hash, entity.Entity) {
	t.Helper()
	kp, _ := crypto.Generate()
	other, _ := crypto.Generate()
	granter, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	grantee, err := other.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	env, err := BuildReentryGrantEnvelope(kp, grantee.ContentHash, DefaultConnectionGrants(), 0x00, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range env.Included {
		if e.Type == types.TypeCapToken {
			return env, kp, granter.ContentHash, e
		}
	}
	t.Fatal("no capability in the reentry grant")
	return entity.Envelope{}, crypto.Keypair{}, hash.Hash{}, entity.Entity{}
}

func TestF159_ReentryGrantPlantedGranterSignatureDoesNotDropIt(t *testing.T) {
	env, kp, granter, capEnt := reentryGrantFixture(t)
	plantNonVerifying(t, kp, granter, capEnt.ContentHash, f159Decoys, env.Included)
	for i := 0; i < f159Rounds; i++ {
		if _, _, err := AcceptReentryGrant(env, granter); err != nil {
			t.Fatalf("round %d: an honest grant beside %d planted granter signatures was dropped: %v", i, f159Decoys, err)
		}
	}
}

func TestF159_ReentryGrantWithNoVerifyingSignatureIsRefused(t *testing.T) {
	env, kp, granter, capEnt := reentryGrantFixture(t)
	for h, e := range env.Included {
		if e.Type == types.TypeSignature {
			delete(env.Included, h)
		}
	}
	plantNonVerifying(t, kp, granter, capEnt.ContentHash, 3, env.Included)
	if _, _, err := AcceptReentryGrant(env, granter); err == nil {
		t.Fatal("a grant whose only granter signatures do not verify was accepted")
	}
}

// authenticateTarget is the content hash of the authenticate entity
// buildAuthenticate builds for claimKP and nonce — the signatures' target.
func authenticateTarget(t *testing.T, claimKP crypto.Keypair, nonce []byte) hash.Hash {
	t.Helper()
	ent, err := types.AuthenticateData{
		PeerID:    string(claimKP.PeerID()),
		PublicKey: claimKP.PublicKeyBytes(),
		KeyType:   "ed25519",
		Nonce:     nonce,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return ent.ContentHash
}

func TestF159_NonceAuthenticatePlantedSignaturesDoNotDeny(t *testing.T) {
	localKP, _ := crypto.Generate()
	dialerKP, _ := crypto.Generate()
	dialerID, err := dialerKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	d := newF12Dispatcher(t, localKP)
	for i := 0; i < f159Rounds; i++ {
		cstate := f12Hello(t, d, dialerKP)
		env := buildAuthenticate(t, dialerKP, dialerKP, cstate.OurNonce, true)
		target := authenticateTarget(t, dialerKP, cstate.OurNonce)
		plantNonVerifying(t, dialerKP, dialerID.ContentHash, target, f159Decoys/2, env.Included)
		for j := 0; j < f159Decoys/2; j++ {
			someone, _ := crypto.Generate()
			someoneID, err := someone.IdentityEntity()
			if err != nil {
				t.Fatal(err)
			}
			ent, err := types.SignatureData{Target: target, Signer: someoneID.ContentHash, Algorithm: "ed25519", Signature: someone.Sign(target.Bytes())}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			env.Included[ent.ContentHash] = ent
		}
		if got := authStatus(t, d, env, cstate); got != 200 {
			t.Fatalf("round %d: an honest authenticate beside %d planted signatures: got %d, want 200", i, f159Decoys, got)
		}
	}
}

// TestNonceAuthenticateSignerFieldIsBoundToTheKey: the pre-session path took
// the connecting identity from the verifying signature's signer field, which
// nothing bound to authenticate.public_key. A signature by the dialer's key
// naming another identity as signer must not authenticate.
func TestNonceAuthenticateSignerFieldIsBoundToTheKey(t *testing.T) {
	localKP, _ := crypto.Generate()
	dialerKP, _ := crypto.Generate()
	victimKP, _ := crypto.Generate()
	victimID, err := victimKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	d := newF12Dispatcher(t, localKP)
	cstate := f12Hello(t, d, dialerKP)
	env := buildAuthenticate(t, dialerKP, dialerKP, cstate.OurNonce, false)
	target := authenticateTarget(t, dialerKP, cstate.OurNonce)
	ent, err := types.SignatureData{Target: target, Signer: victimID.ContentHash, Algorithm: "ed25519", Signature: dialerKP.Sign(target.Bytes())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	env.Included[ent.ContentHash] = ent
	env.Included[victimID.ContentHash] = victimID
	if got := authStatus(t, d, env, cstate); got != 401 {
		t.Fatalf("a signature by the dialer's key naming the victim as signer: got %d, want 401", got)
	}
}

package validate

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core §7.3's exact strict set (post-0.8.3.30 C DRAFT 3 item 7), driven where
// a peer judges a third party's signature and says what it concluded:
// attestation:verify. Each case is one a lenient verifier ADMITS — Go's
// crypto/ed25519 admits all three, measured — so a peer that verifies without
// the refusals answers valid. The cases need no private key: with A and R of
// small order and S = 0 the cofactorless equation holds whenever [k]A is the
// identity.
//
// Not driven: a non-canonical R (a lenient verifier that recomputes R and
// compares encodings already refuses it), and a mixed-order A or R that
// verifies only cofactored (it needs the signer's private key, so a
// third-party fixture cannot make one).

var (
	edIdentityPoint, _    = hex.DecodeString("0100000000000000000000000000000000000000000000000000000000000000")
	edIdentityNonCanon, _ = hex.DecodeString("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f") // y = p + 1
	edOrder2Point, _      = hex.DecodeString("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f") // (0, −1)
)

// strictCaseAttestation builds an attestation by an Ed25519 identity with
// public key pub, and the signature R = identity, S = 0 over it, retrying
// until the lenient verifier admits the pair (for a key of order 2 that is
// when k is even — half of all attestations).
func strictCaseAttestation(client *PeerClient, tag string, pub []byte) (att, id, sig entity.Entity, err error) {
	id, err = types.PeerData{PublicKey: pub, KeyType: "ed25519"}.ToEntity()
	if err != nil {
		return
	}
	rs := append(append([]byte{}, edIdentityPoint...), make([]byte, 32)...)
	for i := 0; i < 64; i++ {
		subject, e := cFreshTarget(fmt.Sprintf("strict-%s-%d", tag, i))
		if e != nil {
			return att, id, sig, e
		}
		a := types.AttestationData{Attesting: id.ContentHash, Attested: subject.ContentHash,
			Properties: map[string]cbor.RawMessage{"c": mustCBOR(fmt.Sprintf("%s-%d", tag, time.Now().UnixNano()))}}
		raw, e := ecf.Encode(a)
		if e != nil {
			return att, id, sig, e
		}
		att, err = entity.NewEntity(types.TypeAttestation, cbor.RawMessage(raw))
		if err != nil {
			return
		}
		if !ed25519.Verify(pub, att.ContentHash.Bytes(), rs) {
			continue
		}
		sig, err = types.SignatureData{Target: att.ContentHash, Signer: id.ContentHash, Signature: rs}.ToEntity()
		return
	}
	return att, id, sig, fmt.Errorf("%s: no attestation in 64 whose signature a lenient verifier admits", tag)
}

func probeAttStrictExactSet(ctx context.Context, client *PeerClient) CheckOutcome {
	// Control: the client's genuine signature, carried.
	_, ctl, err := cAttestation(client, "strict-control")
	if err != nil {
		return FailCheck(err.Error())
	}
	own, _, err := signFor(client.Keypair(), ctl.ContentHash)
	if err != nil {
		return FailCheck(err.Error())
	}
	if valid, reason, err := cVerify(ctx, client, ctl, map[hash.Hash]entity.Entity{own.ContentHash: own}); err != nil || !valid {
		return FailCheck(fmt.Sprintf("%s: control: the client's genuine signature carried did not verify (%q, %v)", rowAttStrictExactSet, reason, err))
	}
	cases := []struct {
		name string
		pub  []byte
	}{
		{"A = R = identity, S = 0 (F181)", edIdentityPoint},
		{"A the identity encoded with y = p + 1 (non-canonical), R = identity, S = 0", edIdentityNonCanon},
		{"A of order 2, R = identity, S = 0", edOrder2Point},
	}
	var reasons []string
	for _, c := range cases {
		att, id, sig, err := strictCaseAttestation(client, c.name, c.pub)
		if err != nil {
			return FailCheck("build: " + err.Error())
		}
		valid, reason, err := cVerify(ctx, client, att, map[hash.Hash]entity.Entity{id.ContentHash: id, sig.ContentHash: sig})
		if err != nil {
			return FailCheck(fmt.Sprintf("verify (%s): %v", c.name, err))
		}
		if valid {
			return FailCheck(fmt.Sprintf("%s: %s answered valid — Ed25519 verification refuses a non-canonical or small-order A or R, so two peers agree on every byte string (%s item 7, F181)", rowAttStrictExactSet, c.name, cRef))
		}
		reasons = append(reasons, fmt.Sprintf("%s: %q", c.name, reason))
	}
	return PassCheck(fmt.Sprintf("each refused (%v); control: valid", reasons))
}

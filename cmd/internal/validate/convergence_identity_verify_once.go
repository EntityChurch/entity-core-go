package validate

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"

	"github.com/fxamacker/cbor/v2"
)

// IDENTITY repair set §7.7 (arch ROUTING-2026-11-09-a §2.1; cut D D-1): §3.6
// step 5 walks once, and every link chain[1:] passes steps 1–4, step 3
// included. Both rows reach the walk the one way it is reached remotely, a
// local create (§6.3 phase 1), as X-10′ does.
//
// The revoked-middle row is the arm that catches a build which walks once
// and skips step 3 per link: every row that revokes no LINK stays green
// against it. The mutual-pair row is the case §7.7 reasoned from the text
// and no seat had driven: at go, before D-1, the re-walking recursion
// re-entered the outer cert with a fresh walk each time and the process died
// of a stack overflow. Each create has its own deadline, so a seat that
// loops FAILs the row rather than hanging the suite.
//
// Every cert is `internal` (vo77CertProps), and the revoked-middle row's
// control depends on it. A `public` sub-controller cert is handle-bearing and
// names its `attested`, which Q never certified, so Q is not this reader's
// anchor for it and Q's revocation of C2 rightly does not count (§3.6, the
// reader's own anchor). A port with `public` certs reads that correct verdict
// as a broken row (py ROUTING-2026-11-09-a §2).

const (
	rowVO77RevokedMiddle = "identity_r77_a_chain_whose_middle_link_its_anchor_revoked_does_not_verify"
	rowVO77MutualPair    = "identity_r77_two_certs_authorizing_each_others_attesting_both_verify"
	vo77CreateLimit      = 60 * time.Second
)

func addIdentityVerifyOnceRows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowVO77RevokedMiddle, "EXTENSION-IDENTITY §3.6 step 5 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.7 rule 2 — the peer trusts Q = [F]; C1 Q's controller cert for K1, C2 K1's for K2, C3 K2's for K3, all mode internal, each through identity:create_attestation with its signature carried, answer 200 (the control: the chain through C2 verifies). Q then revokes C2 (identity:revoke_attestation, signed by F), and the create of C4, K3's cert for K4, answers 400 attestation_not_verified: every link passes step 3, a revoked middle link fails the chain")
	r.Declare(rowVO77MutualPair, "EXTENSION-IDENTITY §3.6 step 5 with PROPOSAL-THE-IDENTITY-ATTESTATION-QUORUM-REPAIR-SET-AND-THE-UNSPECIFIED-ARRIVAL-PATH §7.7 rules 1 and 4 — Q = [F]; E Q's controller cert for K1, C Q's for K2; A K1's cert for K2 and B K2's for K1, keys chosen so that in content-hash order each one's walk passes through the other (A → B → C, B → A → E). Every create answers 200 within its deadline: both certs are well-founded, and no link is walked again")
	base := "validate/r77/" + suffix
	r.Run(rowVO77RevokedMiddle, func() CheckOutcome { return vo77RevokedMiddle(ctx, a, base+"/middle") })
	r.Run(rowVO77MutualPair, func() CheckOutcome { return vo77MutualPair(ctx, a, base+"/mutual") })
}

func vo77CertProps() (map[string]cbor.RawMessage, error) {
	return types.EncodeProperties(types.IdentityCertProperties{
		Kind: types.KindIdentityCert, Function: types.FunctionController, Mode: types.ModeInternal,
	})
}

// vo77Create creates attesting's controller cert for attested, carrying
// signer's signature, under the row's deadline.
func vo77Create(ctx context.Context, idc *identitysdk.Client, attesting hash.Hash, attested, signer multiSigSigner) (uint, hash.Hash, time.Duration, error) {
	props, err := vo77CertProps()
	if err != nil {
		return 0, hash.Hash{}, 0, err
	}
	cctx, cancel := context.WithTimeout(ctx, vo77CreateLimit)
	defer cancel()
	start := time.Now()
	st, res, err := idc.CreateAttestation(cctx, types.AttestationData{
		Attesting: attesting, Attested: attested.identity.ContentHash, Properties: props,
	}, carry(signer)...)
	return st, res.AttestationHash, time.Since(start).Round(time.Millisecond), err
}

func vo77RevokedMiddle(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(5)
	if err != nil {
		return fixtureFail(err)
	}
	f, k := ks[0], ks[1:]
	idc := identitysdk.NewClient(a)
	st, qr, err := idc.CreateQuorum(ctx, ids(f), 1, base+"/q")
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("create_quorum: status=%d err=%v", st, err))
	}
	// A quorum's revocation counts only under the reader's own anchor.
	if st, _, err := idc.Configure(ctx, types.IdentityConfigureRequestData{TrustsQuorum: qr.QuorumID}); err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("configure trusts_quorum = Q: status=%d err=%v", st, err))
	}
	var middle hash.Hash
	attesting, signer := qr.QuorumID, f
	for i := 0; i < 3; i++ {
		st, h, took, err := vo77Create(ctx, idc, attesting, k[i], signer)
		if err != nil {
			return FailCheck(fmt.Sprintf("the create of C%d did not answer within %s: %v", i+1, vo77CreateLimit, err))
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("control: the create of C%d (a %d-attestation chain, nothing revoked) answered %d in %s; want 200, so a refusal of C4 would not be attributable to the revocation", i+1, i+1, st, took))
		}
		if i == 1 {
			middle = h
		}
		attesting, signer = k[i].identity.ContentHash, k[i]
	}
	st, rev, err := idc.RevokeAttestationBy(ctx, middle, "r77 revoked middle link", qr.QuorumID, carry(f)...)
	if err != nil || !fixtureCreated(st, rev.RevocationHash) {
		return fixtureFail(fmt.Errorf("Q revokes C2: status=%d err=%v", st, err))
	}
	st, _, took, err := vo77Create(ctx, idc, k[2].identity.ContentHash, k[3], k[2])
	if err != nil {
		return FailCheck(fmt.Sprintf("the create of C4 did not answer within %s: %v", vo77CreateLimit, err))
	}
	if st == 200 {
		return FailCheck("Q revoked C2, the middle link of C4's chain Q → C1 → C2 → C3 → C4, and the create of C4 answered 200 — a link was not checked for authority revocation (§3.6 step 3); repair set §7.7 rule 2: every link chain[1:] passes steps 1–4 in full")
	}
	if st != 400 {
		return FailCheck(fmt.Sprintf("the create of C4 after its middle link's revocation answered %d; want 400 attestation_not_verified", st))
	}
	return PassCheck(fmt.Sprintf("C1…C3 created (nothing revoked) → 200; Q revokes C2 → the create of C4 answers 400 attestation_not_verified (in %s)", took))
}

func vo77MutualPair(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	fs, err := q.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	f := fs[0]
	idc := identitysdk.NewClient(a)
	st, qr, err := idc.CreateQuorum(ctx, ids(f), 1, base+"/q")
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("create_quorum: status=%d err=%v", st, err))
	}
	props, err := vo77CertProps()
	if err != nil {
		return fixtureFail(err)
	}
	certHash := func(attesting, attested hash.Hash) (hash.Hash, error) {
		e, err := types.AttestationData{Attesting: attesting, Attested: attested, Properties: props}.ToEntity()
		return e.ContentHash, err
	}
	less := func(x, y hash.Hash) bool { return bytes.Compare(x.Bytes(), y.Bytes()) < 0 }
	// The walk tries a key's authorizers in content-hash order (go's index;
	// EXTENSION-ATTESTATION §5.1 takes the first chain found). The loop needs
	// B before E among K1's authorizers and A before C among K2's.
	var k1, k2 multiSigSigner
	found := false
	for try := 0; try < 64 && !found; try++ {
		ks, err := makeNAuxSigners(2)
		if err != nil {
			return fixtureFail(err)
		}
		k1, k2 = ks[0], ks[1]
		e, err1 := certHash(qr.QuorumID, k1.identity.ContentHash)
		c, err2 := certHash(qr.QuorumID, k2.identity.ContentHash)
		ah, err3 := certHash(k1.identity.ContentHash, k2.identity.ContentHash)
		bh, err4 := certHash(k2.identity.ContentHash, k1.identity.ContentHash)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			return fixtureFail(fmt.Errorf("hash the certs: %v %v %v %v", err1, err2, err3, err4))
		}
		found = less(bh, e) && less(ah, c)
	}
	if !found {
		return fixtureFail(fmt.Errorf("no key pair in 64 gave the mutual walk order; the row drove nothing"))
	}
	for _, k := range []multiSigSigner{k1, k2} {
		if _, err := a.TreePut(ctx, q.base+"/"+q.tag("key"), k.identity); err != nil {
			return fixtureFail(fmt.Errorf("stage key: %w", err))
		}
	}
	steps := []struct {
		name             string
		attesting        hash.Hash
		attested, signer multiSigSigner
	}{
		{"E (Q → K1)", qr.QuorumID, k1, f},
		{"C (Q → K2)", qr.QuorumID, k2, f},
		{"A (K1 → K2)", k1.identity.ContentHash, k2, k1},
		{"B (K2 → K1)", k2.identity.ContentHash, k1, k2},
	}
	var tooks []string
	for _, s := range steps {
		st, _, took, err := vo77Create(ctx, idc, s.attesting, s.attested, s.signer)
		if err != nil {
			return FailCheck(fmt.Sprintf("the create of %s did not answer within %s: %v — a recursion that walks each link again re-enters the outer cert here (repair set §7.7 rule 1: no link is walked again)", s.name, vo77CreateLimit, err))
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("the create of %s answered %d in %s; want 200 — A's outer chain A → B → C and B's B → A → E each reach the quorum (repair set §7.7 rules 1 and 4)", s.name, st, took))
		}
		tooks = append(tooks, fmt.Sprintf("%s %s", s.name[:1], took))
	}
	return PassCheck(fmt.Sprintf("E, C, A and B created → 200 each (%v)", tooks))
}

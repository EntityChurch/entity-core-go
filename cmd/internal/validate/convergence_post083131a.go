package validate

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
)

// Proposal POST-0.8.3.31-A §5, the two rows its fold waits on that no seat
// drove over the wire.
//
// E9 (T-1b): the walk reads only quorum-update statements. Fixture
// Q{a} → U1{b} → U2{c}, the set [c]. A validate-junk statement by Q, signed
// by a, b and c, so that whichever set judges it (U1's, U2's, Q's, the
// current one) it verifies: only its kind can keep it out of the walk.
//
//   - at U1, the proposal's shape: it attests U2 and supersedes U1 — beside
//     U2 among U1's successors. §4.2's walk_update_chain filters by kind and
//     not by attested, so the kind filter excludes it there. Admitted, it is
//     a second verified successor of U1: a fork, and nothing verifies.
//     Control, a fresh fixture: a quorum-update in its place, signed by b
//     → the fork, and c's statement no longer verifies.
//   - at U2, py's shape: it attests Q and supersedes U2 — the one way a walk
//     that also requires attested == Q reaches the kind filter. Admitted, it
//     is the head, and the set is not [c]. Control, a fresh fixture: a
//     quorum-update to [x] in its place, signed by c → the set is [x].
//
// Both arms read the set the way every quorum row does: quorum:verify of a
// fresh statement each key signs alone. A walk that re-enters itself to
// judge the junk (case 5 is current_signer_set) stops answering; that is a
// FAIL here too.
//
// What go measures, and what it does not. go's walk also requires
// attested == Q (chainWalk.links), so the first arm is excluded there
// before the kind is read. And go judges a candidate link by QUORUM's
// verifier, not by set_in_effect(prev): with E8 the junk is case 5, which
// meets the walk already in progress and fails closed (ResolverCycleError).
// So removing go's kind filter alone moves neither arm; removing it and E8
// turns the second arm red, and removing the attested test as well turns
// the first. At a seat that follows §4.2's pseudocode, the kind filter is
// the only thing either arm meets.
//
// X-10′: EXTENSION-ATTESTATION §9.1 as §3 restates it — a chain of at most
// max_depth 32 attestations, the start included, and MUST NOT be raised.
// The walk is reached remotely only through IDENTITY §3.6 step 5, run by a
// local create (§6.3 phase 1, companion DRAFT 15 item 52). Q → C1 → … → C33:
// C1 is Q's controller cert for K1, Ci is K(i−1)'s sub-controller cert for
// Ki, each carried with its signature. The create of Ci closes an
// i-attestation chain: C32 answers 200 (the control: everything C33 is but
// its depth), C33 answers 400 attestation_not_verified. §3.6 read literally
// verifies each link with a fresh walk, which is 2^N; each create has its
// own deadline, so a seat that does that FAILs the row rather than the
// suite.

const (
	rowE9JunkAtU1  = "quorum_walk_reads_only_updates_junk_beside_the_successor"
	rowE9JunkAtU2  = "quorum_walk_reads_only_updates_junk_above_the_head"
	rowX10Depth    = "identity_chain_of_32_accepted_33_refused"
	x10Depth       = 32
	x10CreateLimit = 60 * time.Second
)

func addPost083131ADepthRow(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowX10Depth, "EXTENSION-ATTESTATION §9.1, §5.1 with proposal POST-0.8.3.31-A §3 and §5 (X-10′), reached through EXTENSION-IDENTITY §3.6 step 5 and §6.3 — Q = [F]; C1 Q's controller cert for K1, Ci K(i−1)'s sub-controller cert for Ki, each created through identity:create_attestation with its signature carried: the create of C32 (a 32-attestation chain) answers 200, the create of C33 (33) answers 400 attestation_not_verified")
	r.Run(rowX10Depth, func() CheckOutcome { return x10DepthRow(ctx, a, "validate/x10/"+suffix) })
}

func addPost083131AKindFilterRows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowE9JunkAtU1, "EXTENSION-QUORUM §4.2 with proposal POST-0.8.3.31-A §4 E9 and §5 (T-1b) — Q{a} → U1{b} → U2{c}; a validate-junk statement by Q attesting U2 with supersedes: U1, signed by a, b and c → quorum:verify answers 200 and the set stays [c] (c's statement valid, b's and a's not). Control: a quorum-update by Q superseding U1, signed by b → c's statement not valid (a fork)")
	r.Declare(rowE9JunkAtU2, "EXTENSION-QUORUM §4.2 with proposal POST-0.8.3.31-A §4 E9 and §5 (T-1b) — Q{a} → U1{b} → U2{c}; a validate-junk statement by Q attesting Q with supersedes: U2, signed by a, b and c → quorum:verify answers 200 and the set stays [c] (c's statement valid, b's and a's not). Control: a quorum-update by Q to [x] superseding U2, signed by c → the set is [x]")
	base := "validate/e9/" + suffix
	r.Run(rowE9JunkAtU1, func() CheckOutcome { return e9Row(ctx, a, base+"/u1", false) })
	r.Run(rowE9JunkAtU2, func() CheckOutcome { return e9Row(ctx, a, base+"/u2", true) })
}

// e9Chain builds Q{a} → U1{b} → U2{c} and checks the set is [c].
func e9Chain(q *qd11) (qID hash.Hash, qPath string, ks []multiSigSigner, u1, u2 hash.Hash, err error) {
	if ks, err = q.keys(4); err != nil {
		return
	}
	ka, kb, kc := ks[0], ks[1], ks[2]
	if qID, qPath, err = q.quorum(ids(ka), 1, ""); err != nil {
		return
	}
	if u1, err = q.update(qID, ids(kb), 1, nil, nil); err != nil {
		return
	}
	if err = q.sign(u1, ka); err != nil {
		return
	}
	if u2, err = q.update(qID, ids(kc), 1, &u1, nil); err != nil {
		return
	}
	if err = q.sign(u2, kb); err != nil {
		return
	}
	if o := q.check(qID, qPath, "Q{a} → U1{b} → U2{c}", "", qd11Expect{"c's statement", one(kc), true}, qd11Expect{"b's statement", one(kb), false}); o != nil {
		err = errors.New(o.message)
	}
	return
}

// e9Row is one arm. aboveHead: the junk supersedes U2 and attests Q (py's
// shape); otherwise it supersedes U1 and attests U2 (the proposal's).
func e9Row(ctx context.Context, a *PeerClient, base string, aboveHead bool) CheckOutcome {
	q := newQD11(ctx, a, base)
	qID, qPath, ks, u1, u2, err := e9Chain(q)
	if err != nil {
		return fixtureFail(err)
	}
	ka, kb, kc := ks[0], ks[1], ks[2]
	props, err := types.EncodeProperties(struct {
		Kind string `cbor:"kind"`
	}{Kind: "validate-junk"})
	if err != nil {
		return fixtureFail(err)
	}
	junk := types.AttestationData{Attesting: qID, Attested: u2, Properties: props, Supersedes: &u1}
	shape := "attesting U2, supersedes: U1"
	if aboveHead {
		junk = types.AttestationData{Attesting: qID, Attested: qID, Properties: props, Supersedes: &u2}
		shape = "attesting Q, supersedes: U2"
	}
	jh, err := q.create(junk, "")
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(jh, ka, kb, kc); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "a validate-junk statement by Q "+shape+", signed by a, b and c",
		"the walk read a statement that is not a quorum-update (E9: its candidates are filtered by kind before any verifier runs)",
		qd11Expect{"c's statement", one(kc), true}, qd11Expect{"b's statement", one(kb), false}, qd11Expect{"a's statement", one(ka), false}); o != nil {
		return *o
	}

	// Control, on a fresh fixture: a quorum-update in the junk's place.
	cq := newQD11(ctx, a, base+"/control")
	cID, cPath, cks, cu1, cu2, err := e9Chain(cq)
	if err != nil {
		return FailCheck("control fixture: " + err.Error())
	}
	cb, cc, cx := cks[1], cks[2], cks[3]
	if aboveHead {
		h, err := cq.update(cID, ids(cx), 1, &cu2, nil)
		if err != nil {
			return FailCheck("control fixture: " + err.Error())
		}
		if err := cq.sign(h, cc); err != nil {
			return FailCheck("control fixture: " + err.Error())
		}
		if o := cq.check(cID, cPath, "control: a quorum-update to [x] superseding U2, signed by c",
			"a successor in the junk's place does not move the set, so the junk's not moving it proves nothing",
			qd11Expect{"x's statement", one(cx), true}, qd11Expect{"c's statement", one(cc), false}); o != nil {
			return *o
		}
		return PassCheck("a validate-junk statement by Q attesting Q and superseding U2, signed by every key, left the set [c]; control: a quorum-update in its place moved it to [x]")
	}
	h, err := cq.update(cID, ids(cx), 1, &cu1, nil)
	if err != nil {
		return FailCheck("control fixture: " + err.Error())
	}
	if err := cq.sign(h, cb); err != nil {
		return FailCheck("control fixture: " + err.Error())
	}
	if o := cq.check(cID, cPath, "control: a second quorum-update superseding U1, signed by b",
		"a second verified successor of U1 is not a fork, so the junk's not forking it proves nothing",
		qd11Expect{"c's statement", one(cc), false}); o != nil {
		return *o
	}
	return PassCheck("a validate-junk statement by Q attesting U2 and superseding U1, signed by every key, left the set [c]; control: a quorum-update in its place forked U1")
}

func x10DepthRow(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(x10Depth + 2)
	if err != nil {
		return fixtureFail(err)
	}
	f, chain := ks[0], ks[1:]
	idc := identitysdk.NewClient(a)
	st, qr, err := idc.CreateQuorum(ctx, ids(f), 1, base+"/q")
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("create_quorum: status=%d err=%v", st, err))
	}
	certProps, err := types.EncodeProperties(types.IdentityCertProperties{
		Kind: types.KindIdentityCert, Function: types.FunctionController, Mode: types.ModeInternal,
	})
	if err != nil {
		return fixtureFail(err)
	}
	attesting, signer := qr.QuorumID, f
	for i := 1; i <= x10Depth+1; i++ {
		k := chain[i-1]
		cctx, cancel := context.WithTimeout(ctx, x10CreateLimit)
		start := time.Now()
		st, res, err := idc.CreateAttestation(cctx, types.AttestationData{
			Attesting: attesting, Attested: k.identity.ContentHash, Properties: certProps,
		}, carry(signer)...)
		cancel()
		took := time.Since(start).Round(time.Millisecond)
		if err != nil {
			return FailCheck(fmt.Sprintf("the create of C%d (a chain of %d attestations) did not answer within %s: %v — §3.6 step 5 verifies each link with a fresh walk, which read literally costs 2^N; the row cannot be built", i, i, x10CreateLimit, err))
		}
		switch {
		case i < x10Depth && st != 200:
			return fixtureFail(fmt.Errorf("the create of C%d (a %d-attestation chain, under the bound) answered %d; want 200", i, i, st))
		case i == x10Depth && st != 200:
			return FailCheck(fmt.Sprintf("the create of C32, which closes a 32-attestation chain, answered %d (in %s); want 200 (§9.1: a chain of at most max_depth 32 attestations, the start included, is accepted)", st, took))
		case i == x10Depth+1:
			if st == 200 {
				return FailCheck("the create of C33, which closes a 33-attestation chain, answered 200; want 400 attestation_not_verified (§9.1: max_depth MUST NOT be raised above 32)")
			}
			if st != 400 || res.AttestationHash.IsZero() {
				return FailCheck(fmt.Sprintf("the create of C33 answered %d, not 400 attestation_not_verified (IDENTITY §3.6: every error of identity_verify_cert is 400 attestation_not_verified at an operation)", st))
			}
			return PassCheck(fmt.Sprintf("the create closing a 32-attestation chain answered 200; the one closing a 33-attestation chain, 400 attestation_not_verified (in %s)", took))
		}
		attesting, signer = k.identity.ContentHash, k
	}
	return FailCheck("unreachable: the chain loop ended without C33")
}

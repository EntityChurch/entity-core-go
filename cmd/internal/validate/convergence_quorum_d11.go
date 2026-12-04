package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
)

// Companion DRAFT 11 §4 (items 29–31), and two rows for holes go found
// building it. Every row reads one answer from quorum:verify: whose
// statement verifies as the quorum's. Each fixture is its own, so one row's
// failure never blinds another.
//
//   - a late-signed update takes effect (item 30)
//   - a correctly signed update counts however it was bound (item 30)
//   - an unverified link carries nothing above it (item 30, "forward from
//     the quorum entity"; go took the quorum this way through 77b2ab3)
//   - a successor of an own update is judged by that update's set (item 29)
//   - a quorum revokes its own update (item 29)
//   - a fork determines no set (item 31)
//   - a foreign successor is not judged (item 29)
//   - a diamond is not a cycle (item 29)
//   - a failing member voids its slot (item 29)
//   - an unsigned controller cert controls nothing (IDENTITY §3.6 with
//     companion DRAFT 3 item 15; go resolved one through 77b2ab3)
//
// The walk-terminates row (convergence_quorum_update.go) and the E9 rows
// (convergence_post083131a.go) still run last.

const (
	rowQD11LateSigned      = "quorum_late_signed_update_takes_effect"
	rowQD11BoundAnyhow     = "quorum_signed_update_counts_however_bound"
	rowQD11UnverifiedLink  = "quorum_unverified_link_carries_nothing_above_it"
	rowQD11OwnSuccessor    = "quorum_successor_of_own_update_judged_by_its_set"
	rowQD11RevokesOwn      = "quorum_revokes_its_own_update"
	rowQD11Fork            = "quorum_fork_determines_no_set"
	rowQD11Foreign         = "quorum_foreign_successor_not_judged"
	rowQD11Diamond         = "quorum_diamond_is_not_a_cycle"
	rowQD11VoidSlot        = "quorum_failing_member_voids_its_slot"
	rowQD11UnsignedControl = "identity_resolved_unsigned_controller_cert_controls_nothing"
)

// qd11DeepLevels is how deep the failing member's chain is: well past
// max_resolver_depth 8 under any reading of where the count starts.
const qd11DeepLevels = 12 // the rowQD11VoidSlot citation says 12: a static literal, change both

func addQuorumD11Rows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowQD11LateSigned, "EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 11 item 30 — Q = [F]; quorum:update to [N], nothing signed; then F's signature bound at F's pointer, no other write → N's statement valid as Q's, F's not")
	r.Declare(rowQD11BoundAnyhow, "EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 11 item 30 — Q = [F]; the update to [N] and F's signature written by plain tree:put → N's statement valid as Q's, F's not")
	r.Declare(rowQD11UnverifiedLink, "EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 11 item 30 (forward from the quorum entity) — Q = [F]; an unsigned first update to [X], then a successor of it to [X] signed by X → X's statement not valid as Q's, F's valid; control: F signs the first update → X's valid")
	r.Declare(rowQD11OwnSuccessor, "EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 11 item 29 — Q = [F], U to [N] signed by F; a successor of U to [Z], unsigned and then signed by F (the set U replaced) → N's valid, Z's not; signed by N (U's set) → Z's valid")
	r.Declare(rowQD11RevokesOwn, "EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 11 item 29 — Q = [F], U to [N] signed by F; a revocation of U signed by N → F's valid, N's not. Control: over Q2, the revocation signed by F → N's valid, F's not")
	r.Declare(rowQD11Fork, "EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 11 item 31 — Q = [F1, F2], K = 2; U1 to [N] signed by both; then U1′, also a first update, to [F1, F2] with a later not_before, signed by both → neither N's nor F1+F2's statement valid as Q's. Control: before U1′, N's valid")
	r.Declare(rowQD11Foreign, "EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 11 item 29 — identity-resolved G = [I], I's controller C; an unsigned {attesting: G, supersedes: C's cert} → quorum:verify on G answers, and a statement signed by C is valid as G's")
	r.Declare(rowQD11Diamond, "EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 11 item 29 — identity-resolved G = [I1, I2], K = 2, I1 and I2 each an identity-resolved quorum over the same identity J → a statement signed by both controllers valid as G's; control: by one, not valid")
	r.Declare(rowQD11VoidSlot, "EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 11 item 29 — identity-resolved [A, B], K = 1, A at the top of a 12-deep chain of identity-resolved quorums → B's statement valid; a quorum [A] alone → A's controller's statement not valid. Control: a 2-deep A alone → its controller's valid")
	r.Declare(rowQD11UnsignedControl, "EXTENSION-IDENTITY §3.6, §6.1 with the post-0.8.3.30 C extension companion DRAFT 3 item 15 (a statement counts only if verified) — identity-resolved G = [I]; an unsigned controller cert from I naming X → X's statement not valid as G's; control: the cert signed by I's quorum → valid")

	base := "validate/qd11/" + suffix
	r.Run(rowQD11LateSigned, func() CheckOutcome { return qd11LateSigned(ctx, a, base+"/late") })
	r.Run(rowQD11BoundAnyhow, func() CheckOutcome { return qd11BoundAnyhow(ctx, a, base+"/bound") })
	r.Run(rowQD11UnverifiedLink, func() CheckOutcome { return qd11UnverifiedLink(ctx, a, base+"/link") })
	r.Run(rowQD11OwnSuccessor, func() CheckOutcome { return qd11OwnSuccessor(ctx, a, base+"/succ") })
	r.Run(rowQD11RevokesOwn, func() CheckOutcome { return qd11RevokesOwn(ctx, a, base+"/rev") })
	r.Run(rowQD11Fork, func() CheckOutcome { return qd11Fork(ctx, a, base+"/fork") })
	r.Run(rowQD11Foreign, func() CheckOutcome { return qd11Foreign(ctx, a, base+"/foreign") })
	r.Run(rowQD11Diamond, func() CheckOutcome { return qd11Diamond(ctx, a, base+"/diamond") })
	r.Run(rowQD11VoidSlot, func() CheckOutcome { return qd11VoidSlot(ctx, a, base+"/void") })
	r.Run(rowQD11UnsignedControl, func() CheckOutcome { return qd11UnsignedControl(ctx, a, base+"/ctrl") })
}

// --- fixture helpers ------------------------------------------------------

type qd11 struct {
	ctx  context.Context
	a    *PeerClient
	base string
	n    int
}

func newQD11(ctx context.Context, a *PeerClient, base string) *qd11 {
	return &qd11{ctx: ctx, a: a, base: base}
}

func (q *qd11) tag(s string) string {
	q.n++
	return fmt.Sprintf("%s-%d", s, q.n)
}

func (q *qd11) keys(n int) ([]multiSigSigner, error) {
	ks, err := makeNAuxSigners(n)
	if err != nil {
		return nil, err
	}
	for _, k := range ks {
		if _, err := q.a.TreePut(q.ctx, q.base+"/"+q.tag("key"), k.identity); err != nil {
			return nil, fmt.Errorf("stage key: %w", err)
		}
	}
	return ks, nil
}

func ids(ks ...multiSigSigner) []hash.Hash {
	out := make([]hash.Hash, len(ks))
	for i, k := range ks {
		out[i] = k.identity.ContentHash
	}
	return out
}

// quorum creates a quorum through quorum:create and returns its id and path.
func (q *qd11) quorum(signers []hash.Hash, k uint64, mode string) (hash.Hash, string, error) {
	d := types.QuorumData{Signers: signers, Threshold: k, SignerResolution: mode, Name: q.base + "/" + q.tag("q")}
	ent, err := d.ToEntity()
	if err != nil {
		return hash.Hash{}, "", err
	}
	path := "system/quorum/" + hex.EncodeToString(ent.ContentHash.Bytes())
	params, err := types.QuorumCreateRequestData{QuorumData: d}.ToEntity()
	if err != nil {
		return hash.Hash{}, "", err
	}
	resp, env, _, err := q.a.SendExecuteRaw(q.ctx, fmt.Sprintf("entity://%s/system/quorum", q.a.RemotePeerID()), "create", params,
		&types.ResourceTarget{Targets: []string{path}})
	if err != nil {
		return hash.Hash{}, "", fmt.Errorf("quorum:create: %w", err)
	}
	if resp.Status != 200 {
		_, code, _, _ := extractStatusAndCode(env)
		return hash.Hash{}, "", fmt.Errorf("quorum:create answered %d %q", resp.Status, code)
	}
	var res types.QuorumCreateResultData
	if _, err := decodeResultData(resp, &res); err != nil {
		return hash.Hash{}, "", err
	}
	return res.QuorumID, path, nil
}

func qd11UpdateData(qID hash.Hash, newSigners []hash.Hash, k uint64, supersedes *hash.Hash, notBefore *uint64) (types.AttestationData, error) {
	props, err := types.EncodeProperties(types.QuorumUpdateProperties{Kind: types.KindQuorumUpdate, NewSigners: newSigners, NewThreshold: k})
	if err != nil {
		return types.AttestationData{}, err
	}
	return types.AttestationData{Attesting: qID, Attested: qID, Properties: props, Supersedes: supersedes, NotBefore: notBefore}, nil
}

func qd11EventPath(a *PeerClient, qID, h hash.Hash) string {
	return "/" + string(a.RemotePeerID()) + "/system/quorum/" + hex.EncodeToString(qID.Bytes()) + "/event/" + hex.EncodeToString(h.Bytes())
}

// create writes att through attestation:create at path — a write, which
// verifies nothing (ATTESTATION §6.1) — and returns its hash.
func (q *qd11) create(att types.AttestationData, path string) (hash.Hash, error) {
	ent, err := att.ToEntity()
	if err != nil {
		return hash.Hash{}, err
	}
	if path == "" {
		path = "/" + string(q.a.RemotePeerID()) + "/" + q.base + "/" + q.tag("att")
	}
	params, err := types.AttestationCreateRequestData{AttestationData: att}.ToEntity()
	if err != nil {
		return hash.Hash{}, err
	}
	resp, env, _, err := q.a.SendExecuteRaw(q.ctx, fmt.Sprintf("entity://%s/system/attestation", q.a.RemotePeerID()), "create", params,
		&types.ResourceTarget{Targets: []string{path}})
	if err != nil {
		return hash.Hash{}, fmt.Errorf("attestation:create: %w", err)
	}
	if resp.Status != 200 {
		_, code, _, _ := extractStatusAndCode(env)
		return hash.Hash{}, fmt.Errorf("attestation:create answered %d %q; want 200 (§6.1: create writes, a reader verifies)", resp.Status, code)
	}
	return ent.ContentHash, nil
}

// update writes a quorum-update of qID at its event path, unsigned.
func (q *qd11) update(qID hash.Hash, newSigners []hash.Hash, k uint64, supersedes *hash.Hash, notBefore *uint64) (hash.Hash, error) {
	att, err := qd11UpdateData(qID, newSigners, k, supersedes, notBefore)
	if err != nil {
		return hash.Hash{}, err
	}
	ent, err := att.ToEntity()
	if err != nil {
		return hash.Hash{}, err
	}
	return q.create(att, qd11EventPath(q.a, qID, ent.ContentHash))
}

func (q *qd11) revocation(attesting, target hash.Hash) (hash.Hash, error) {
	props, err := types.EncodeProperties(struct {
		Kind string `cbor:"kind"`
	}{Kind: types.KindRevocation})
	if err != nil {
		return hash.Hash{}, err
	}
	return q.create(types.AttestationData{Attesting: attesting, Attested: target, Properties: props}, "")
}

func (q *qd11) sign(target hash.Hash, by ...multiSigSigner) error {
	return signAttestationKofN(q.ctx, q.a, target, by)
}

// verdict is quorum:verify on qID of a fresh statement signed by each of by.
// valid is the answer; a refusal that names the quorum's chain as forked is
// read as "not valid", so item 31's row measures the set and not the wire.
// The wire answer is DRAFT 12 item 38's, measured strictly by
// rowQD12ForkWire. Any other non-200 is an error.
func (q *qd11) verdict(qID hash.Hash, qPath string, by ...multiSigSigner) (bool, error) {
	_, stmt, err := makeAuxSigner()
	if err != nil {
		return false, err
	}
	if _, err := q.a.TreePut(q.ctx, q.base+"/"+q.tag("stmt"), stmt); err != nil {
		return false, fmt.Errorf("stage statement: %w", err)
	}
	if err := q.sign(stmt.ContentHash, by...); err != nil {
		return false, err
	}
	vp, err := types.QuorumVerifyRequestData{EntityHash: stmt.ContentHash, QuorumID: qID}.ToEntity()
	if err != nil {
		return false, err
	}
	resp, env, _, err := q.a.SendExecuteRaw(q.ctx, fmt.Sprintf("entity://%s/system/quorum", q.a.RemotePeerID()), "verify", vp,
		&types.ResourceTarget{Targets: []string{qPath}})
	if err != nil {
		return false, fmt.Errorf("quorum:verify: %w — a peer whose walk does not terminate stops answering", err)
	}
	if resp.Status != 200 {
		_, code, _, _ := extractStatusAndCode(env)
		if code == "quorum_chain_forked" {
			return false, nil
		}
		return false, fmt.Errorf("quorum:verify answered %d %q; want 200 {valid}", resp.Status, code)
	}
	var vr types.QuorumVerifyResultData
	if _, err := decodeResultData(resp, &vr); err != nil {
		return false, err
	}
	return vr.Valid, nil
}

// expect is one verdict the row requires.
type qd11Expect struct {
	what  string
	by    []multiSigSigner
	valid bool
}

// check runs each verdict; why is appended to a wrong verdict, never to an
// error, so a fixture failure is not reported as the defect.
func (q *qd11) check(qID hash.Hash, qPath, stage, why string, es ...qd11Expect) *CheckOutcome {
	for _, e := range es {
		got, err := q.verdict(qID, qPath, e.by...)
		if err != nil {
			o := FailCheck(stage + ": " + e.what + ": " + err.Error())
			return &o
		}
		if got != e.valid {
			msg := fmt.Sprintf("%s: %s valid=%v, want %v", stage, e.what, got, e.valid)
			if why != "" {
				msg += " — " + why
			}
			o := FailCheck(msg)
			return &o
		}
	}
	return nil
}

func one(k multiSigSigner) []multiSigSigner { return []multiSigSigner{k} }

func fixtureFail(err error) CheckOutcome { return FailCheck("fixture: " + err.Error()) }

// --- item 30 --------------------------------------------------------------

func qd11LateSigned(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	f, n := ks[0], ks[1]
	qID, qPath, err := q.quorum(ids(f), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	updHash, built, err := qupdUpdate(ctx, a, qID, n.identity.ContentHash, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if updHash != built {
		return FailCheck(fmt.Sprintf("quorum:update built %s, not the §3.2 shape %s, so a signature over the update cannot be computed", updHash, built))
	}
	if o := q.check(qID, qPath, "unsigned", "", qd11Expect{"N's statement", one(n), false}, qd11Expect{"F's statement", one(f), true}); o != nil {
		return *o
	}
	if err := q.sign(updHash, f); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "after F's signature was bound, no other write", "an update signed after it was bound never takes effect (§6.2 binds unsigned, so this is the ordinary road)", qd11Expect{"N's statement", one(n), true}, qd11Expect{"F's statement", one(f), false}); o != nil {
		return *o
	}
	return PassCheck("the update took effect at the first call after F's signature was findable")
}

func qd11BoundAnyhow(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	f, n := ks[0], ks[1]
	qID, qPath, err := q.quorum(ids(f), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	upd, err := qd11UpdateData(qID, ids(n), 1, nil, nil)
	if err != nil {
		return fixtureFail(err)
	}
	ent, err := upd.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(ent.ContentHash, f); err != nil {
		return fixtureFail(err)
	}
	if _, err := a.TreePut(ctx, qd11EventPath(a, qID, ent.ContentHash), ent); err != nil {
		return fixtureFail(fmt.Errorf("tree:put the update: %w", err))
	}
	if o := q.check(qID, qPath, "update and signature by tree:put", "where a statement came from confers nothing, so a correctly signed update counts however it was bound", qd11Expect{"N's statement", one(n), true}, qd11Expect{"F's statement", one(f), false}); o != nil {
		return *o
	}
	return PassCheck("a correctly signed update bound by tree:put is in effect")
}

func qd11UnverifiedLink(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	f, x := ks[0], ks[1]
	qID, qPath, err := q.quorum(ids(f), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	u1, err := q.update(qID, ids(x), 1, nil, nil)
	if err != nil {
		return fixtureFail(err)
	}
	u2, err := q.update(qID, ids(x), 1, &u1, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(u2, x); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "an unsigned first update to [X], then its successor signed by X", "the walk judged a successor over a predecessor nobody verified, so any key can take the quorum in two writes", qd11Expect{"X's statement", one(x), false}, qd11Expect{"F's statement", one(f), true}); o != nil {
		return *o
	}
	if err := q.sign(u1, f); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "control: F signs the first update", "", qd11Expect{"X's statement", one(x), true}); o != nil {
		return *o
	}
	return PassCheck("an unverified first update carried nothing above it; control: signed by F, the chain is X's")
}

// --- item 29 --------------------------------------------------------------

func qd11OwnSuccessor(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(3)
	if err != nil {
		return fixtureFail(err)
	}
	f, n, z := ks[0], ks[1], ks[2]
	qID, qPath, err := q.quorum(ids(f), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	u, err := q.update(qID, ids(n), 1, nil, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(u, f); err != nil {
		return fixtureFail(err)
	}
	s1, err := q.update(qID, ids(z), 1, &u, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "an unsigned successor of U", "", qd11Expect{"N's statement", one(n), true}, qd11Expect{"Z's statement", one(z), false}); o != nil {
		return *o
	}
	if err := q.sign(s1, f); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "the successor signed by F, the set U replaced", "", qd11Expect{"N's statement", one(n), true}, qd11Expect{"Z's statement", one(z), false}); o != nil {
		return *o
	}
	if err := q.sign(s1, n); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "control: the successor signed by N, U's set", "", qd11Expect{"Z's statement", one(z), true}, qd11Expect{"N's statement", one(n), false}); o != nil {
		return *o
	}
	return PassCheck("a successor of U counted only when K of U's own set signed it")
}

func qd11RevokesOwn(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	f, n := ks[0], ks[1]
	run := func(signer multiSigSigner) (hash.Hash, string, error) {
		qID, qPath, err := q.quorum(ids(f), 1, "")
		if err != nil {
			return hash.Hash{}, "", err
		}
		u, err := q.update(qID, ids(n), 1, nil, nil)
		if err != nil {
			return hash.Hash{}, "", err
		}
		if err := q.sign(u, f); err != nil {
			return hash.Hash{}, "", err
		}
		rev, err := q.revocation(qID, u)
		if err != nil {
			return hash.Hash{}, "", err
		}
		return qID, qPath, q.sign(rev, signer)
	}
	qID, qPath, err := run(n)
	if err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "U revoked by N, the set U installed", "", qd11Expect{"F's statement", one(f), true}, qd11Expect{"N's statement", one(n), false}); o != nil {
		return *o
	}
	q2, q2Path, err := run(f)
	if err != nil {
		return fixtureFail(err)
	}
	if o := q.check(q2, q2Path, "control: U revoked by F, the set U replaced", "", qd11Expect{"N's statement", one(n), true}, qd11Expect{"F's statement", one(f), false}); o != nil {
		return *o
	}
	return PassCheck("a quorum's revocation of its own update counted by the set it installed, and not by the set it replaced")
}

// --- item 31 --------------------------------------------------------------

func qd11Fork(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(3)
	if err != nil {
		return fixtureFail(err)
	}
	f1, f2, n := ks[0], ks[1], ks[2]
	qID, qPath, err := q.quorum(ids(f1, f2), 2, "")
	if err != nil {
		return fixtureFail(err)
	}
	now := uint64(time.Now().UnixMilli())
	t1, t2 := now-20_000, now-10_000
	u1, err := q.update(qID, ids(n), 1, nil, &t1)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(u1, f1, f2); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "control: U1 alone", "", qd11Expect{"N's statement", one(n), true}); o != nil {
		return *o
	}
	u1b, err := q.update(qID, ids(f1, f2), 2, nil, &t2)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(u1b, f1, f2); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "U1 and U1′ both live first updates", "the peer chose a branch; both tie-break fields are the signer's to pick, so a retired set whose keys leaked takes the quorum back", qd11Expect{"N's statement", one(n), false}, qd11Expect{"F1 and F2's statement", []multiSigSigner{f1, f2}, false}); o != nil {
		return *o
	}
	return PassCheck("a forked chain determined no set; control: U1 alone is in effect")
}

// --- item 29, identity-resolved -------------------------------------------

// identity is a concrete 1-of-1 identity quorum over a fresh key and a
// controller cert for a fresh controller, signed by the key.
func (q *qd11) identity() (hash.Hash, multiSigSigner, hash.Hash, error) {
	ks, err := q.keys(2)
	if err != nil {
		return hash.Hash{}, multiSigSigner{}, hash.Hash{}, err
	}
	qID, _, err := q.quorum(ids(ks[0]), 1, "")
	if err != nil {
		return hash.Hash{}, multiSigSigner{}, hash.Hash{}, err
	}
	cert, err := mintAndSignControllerCert(q.ctx, q.a, identitysdk.NewClient(q.a), qID, ks[1].identity.ContentHash, one(ks[0]))
	return qID, ks[1], cert, err
}

// over is an identity-resolved quorum [member], with a controller cert for a
// fresh controller signed by the member's controller.
func (q *qd11) over(member hash.Hash, memberCtrl multiSigSigner) (hash.Hash, multiSigSigner, error) {
	qID, _, err := q.quorum([]hash.Hash{member}, 1, types.SignerResolutionIdentityResolved)
	if err != nil {
		return hash.Hash{}, multiSigSigner{}, err
	}
	ks, err := q.keys(1)
	if err != nil {
		return hash.Hash{}, multiSigSigner{}, err
	}
	_, err = mintAndSignControllerCert(q.ctx, q.a, identitysdk.NewClient(q.a), qID, ks[0].identity.ContentHash, one(memberCtrl))
	return qID, ks[0], err
}

func qd11Foreign(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	member, ctrl, cert, err := q.identity()
	if err != nil {
		return fixtureFail(err)
	}
	gID, gPath, err := q.quorum([]hash.Hash{member}, 1, types.SignerResolutionIdentityResolved)
	if err != nil {
		return fixtureFail(err)
	}
	if o := q.check(gID, gPath, "control: before the foreign successor", "", qd11Expect{"the member controller's statement", one(ctrl), true}); o != nil {
		return *o
	}
	props, err := types.EncodeProperties(types.IdentityCertProperties{Kind: types.KindIdentityCert, Function: types.FunctionController, Mode: types.ModeInternal})
	if err != nil {
		return fixtureFail(err)
	}
	if _, err := q.create(types.AttestationData{Attesting: gID, Attested: ctrl.identity.ContentHash, Properties: props, Supersedes: &cert}, ""); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(gID, gPath, "after an unsigned {attesting: G, supersedes: the member's controller cert}", "", qd11Expect{"the member controller's statement", one(ctrl), true}); o != nil {
		return *o
	}
	return PassCheck("the peer answered, and a successor from a party not entitled to make it changed nothing")
}

func qd11Diamond(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	j, jctrl, _, err := q.identity()
	if err != nil {
		return fixtureFail(err)
	}
	i1, c1, err := q.over(j, jctrl)
	if err != nil {
		return fixtureFail(err)
	}
	i2, c2, err := q.over(j, jctrl)
	if err != nil {
		return fixtureFail(err)
	}
	gID, gPath, err := q.quorum([]hash.Hash{i1, i2}, 2, types.SignerResolutionIdentityResolved)
	if err != nil {
		return fixtureFail(err)
	}
	if o := q.check(gID, gPath, "J reached through both members", "a resolution reached twice is not a cycle: visited means in progress",
		qd11Expect{"both controllers' statement", []multiSigSigner{c1, c2}, true},
		qd11Expect{"control: one controller's statement", one(c1), false}); o != nil {
		return *o
	}
	return PassCheck("an identity reached through two members resolved for both")
}

func qd11VoidSlot(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	chain := func(levels int) (hash.Hash, multiSigSigner, error) {
		top, ctrl, _, err := q.identity()
		if err != nil {
			return hash.Hash{}, multiSigSigner{}, err
		}
		for i := 0; i < levels; i++ {
			if top, ctrl, err = q.over(top, ctrl); err != nil {
				return hash.Hash{}, multiSigSigner{}, err
			}
		}
		return top, ctrl, nil
	}
	shallow, sctrl, err := chain(2)
	if err != nil {
		return fixtureFail(err)
	}
	sq, sPath, err := q.quorum([]hash.Hash{shallow}, 1, types.SignerResolutionIdentityResolved)
	if err != nil {
		return fixtureFail(err)
	}
	if o := q.check(sq, sPath, "control: a 2-deep member alone", "", qd11Expect{"its controller's statement", one(sctrl), true}); o != nil {
		return *o
	}
	deep, dctrl, err := chain(qd11DeepLevels)
	if err != nil {
		return fixtureFail(err)
	}
	b, bctrl, _, err := q.identity()
	if err != nil {
		return fixtureFail(err)
	}
	pair, pairPath, err := q.quorum([]hash.Hash{deep, b}, 1, types.SignerResolutionIdentityResolved)
	if err != nil {
		return fixtureFail(err)
	}
	if o := q.check(pair, pairPath, "[A, B], A too deep", "one member's failing resolution vetoed the whole set", qd11Expect{"B's controller's statement", one(bctrl), true}); o != nil {
		return *o
	}
	alone, alonePath, err := q.quorum([]hash.Hash{deep}, 1, types.SignerResolutionIdentityResolved)
	if err != nil {
		return fixtureFail(err)
	}
	if o := q.check(alone, alonePath, "[A] alone, A too deep", "", qd11Expect{"A's top controller's statement", one(dctrl), false}); o != nil {
		return *o
	}
	return PassCheck("a member too deep to resolve voided its own slot, and the rest of the set resolved")
}

func qd11UnsignedControl(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	m, x := ks[0], ks[1]
	member, _, err := q.quorum(ids(m), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	cert, err := mintAndSignControllerCert(ctx, a, identitysdk.NewClient(a), member, x.identity.ContentHash, nil)
	if err != nil {
		return fixtureFail(err)
	}
	gID, gPath, err := q.quorum([]hash.Hash{member}, 1, types.SignerResolutionIdentityResolved)
	if err != nil {
		return fixtureFail(err)
	}
	if o := q.check(gID, gPath, "an unsigned controller cert naming X", "the member's controller is whoever binds a cert naming themselves", qd11Expect{"X's statement", one(x), false}); o != nil {
		return *o
	}
	if err := q.sign(cert, m); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(gID, gPath, "control: the cert signed by the member's quorum", "", qd11Expect{"X's statement", one(x), true}); o != nil {
		return *o
	}
	return PassCheck("an unsigned controller cert controlled nothing; signed by the member's quorum, it resolves")
}

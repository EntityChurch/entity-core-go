package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Companion DRAFT 13 §4 (items 32, 33, 41, 42). Each fixture is its own:
//
//   - two handbacks on one chain (items 32, 33): the same-chain answer the
//     retired-set row's control now runs apart from, stated because a reader
//     expects S2 and the answer is S1
//   - a first publish is judged by the current set (item 41)
//   - the initial publish compares sets (item 41)
//   - a publish is not resolved again (item 41)
//   - a keeper does not depend on bind order (item 42), over tree:merge
//
// "A keeper does not depend on bind order" is in-process where the order is
// concerned, because the order is the implementation's (go:
// TestQuorumSyncKeepsWhenTheUpdateBindsBeforeItsQuorum,
// TestQuorumSyncSelectsFromAPredecessorOnlyWhenTheWriteBindsIt). The wire row
// drives one merge per arm: whatever order the peer binds in, the update's
// signatures are kept, and none is kept for an update whose predecessor the
// merge carries and does not bind.

const (
	rowQD13TwoHandbacks = "quorum_two_handbacks_on_one_chain"
	rowQD13FirstPublish = "quorum_first_publish_judged_by_the_current_set"
	rowQD13PublishSets  = "quorum_initial_publish_compares_sets"
	rowQD13PublishKeys  = "quorum_publish_is_not_resolved_again"
	rowQD13KeeperBinds  = "quorum_keeper_selects_from_what_the_merge_binds"
	rowQD13EventPath    = "quorum_event_path_is_checked_against_the_caller"
)

func addQuorumD13Rows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowQD13TwoHandbacks, "EXTENSION-ATTESTATION §5.3, EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 13 §4 (items 32, 33) — the chain of three, S2's revocation of U2, then a revocation of U3 signed by S3 → S1's statement valid as Q's; S2's and S3's not (S2's revocation of U2 is final and counts once no later branch passes through it)")
	r.Declare(rowQD13FirstPublish, "EXTENSION-QUORUM §3.3, §6.3 with the post-0.8.3.30 C extension companion DRAFT 13 item 41 — Q = [F], U to [N] signed by F; a first quorum:publish naming [N] → 200, and attestation:verify of the publish signed by N → valid. Control: a first publish naming [N] signed by F → not valid")
	r.Declare(rowQD13PublishSets, "EXTENSION-QUORUM §6.3 with the post-0.8.3.30 C extension companion DRAFT 13 item 41 — Q = [A, B], K = 2; quorum:publish signers [B, A], threshold 2 → 200. Control: signers [A], threshold 1 → 400 with its default code, invalid_request (item 38)")
	r.Declare(rowQD13PublishKeys, "EXTENSION-QUORUM §3.3 with the post-0.8.3.30 C extension companion DRAFT 13 item 41 — an identity-resolved G = [I1, I2], K = 2, controllers C1, C2; a first publish naming [C1, C2], then a superseding publish signed by C1 and C2 → attestation:verify valid. Control: a superseding publish signed by C1 alone → not valid")
	r.Declare(rowQD13KeeperBinds, "EXTENSION-QUORUM §4.2 with the post-0.8.3.30 C extension companion DRAFT 13 item 42 — one tree:merge binding a quorum entity Q = [F] and its first update U to [N], F's signature over U carried → a statement by N then verifies as Q's with nothing carried, in whatever order the peer binds. Control: a merge binding an update U2 whose predecessor U1 it carries and does not bind, U1's set's signature over U2 carried → nothing is kept at that signer's pointer for U2")

	r.Declare(rowQD13EventPath, "ENTITY-CORE-PROTOCOL §6.8 row 1 (§6.3 check_caller_path), EXTENSION-QUORUM §6 path-as-resource, §7 — quorum:update binds its event at system/quorum/{q}/event/{h}, a path the handler derives and dispatch never sees. A caller presenting a capability attenuated to quorum:update at /{peer}/system/quorum/{q} alone, resource system/quorum/{q} → 403 capability_denied. Control: the same request presenting that path and /{peer}/system/quorum/{q}/* → 200. The resource named is the quorum's path, the convention all three seats accept (rust A-R34-1, py SA-PY-102 ask arch to state it)")

	base := "validate/qd13/" + suffix
	r.Run(rowQD13TwoHandbacks, func() CheckOutcome { return qd13TwoHandbacks(ctx, a, base+"/handbacks") })
	r.Run(rowQD13FirstPublish, func() CheckOutcome { return qd13FirstPublish(ctx, a, base+"/first") })
	r.Run(rowQD13PublishSets, func() CheckOutcome { return qd13PublishSets(ctx, a, base+"/sets") })
	r.Run(rowQD13PublishKeys, func() CheckOutcome { return qd13PublishKeys(ctx, a, base+"/keys") })
	r.Run(rowQD13KeeperBinds, func() CheckOutcome { return qd13KeeperBinds(ctx, a, base+"/keeper") })
	r.Run(rowQD13EventPath, func() CheckOutcome { return qd13EventPath(ctx, a, base+"/eventpath") })
}

// --- §6.8 row 1 at a derived path -----------------------------------------

func qd13EventPath(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	qID, qPath, err := q.quorum(ids(ks[0]), 1, types.SignerResolutionConcrete)
	if err != nil {
		return fixtureFail(err)
	}
	// The caller presents a capability attenuated from its connection token
	// to quorum:update at one resource. The pattern is absolute: a chained
	// cap's granter is this client, whose frame is not the peer's (§5.5a).
	abs := "/" + a.RemotePeerID().String() + "/" + qPath
	update := func(resources ...string) (uint, string, error) {
		capEnt, capSig, err := a.CreateDispatchCapabilityWithGrants([]types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/quorum"}},
			Operations: types.CapabilityScope{Include: []string{"update"}},
			Resources:  types.CapabilityScope{Include: resources},
		}})
		if err != nil {
			return 0, "", fmt.Errorf("mint a capability for quorum:update at %v: %w", resources, err)
		}
		params, err := types.QuorumUpdateRequestData{QuorumID: qID, NewSigners: ids(ks[0]), NewThreshold: 1}.ToEntity()
		if err != nil {
			return 0, "", err
		}
		env, _, err := a.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/quorum", a.RemotePeerID()), "update", params,
			&types.ResourceTarget{Targets: []string{qPath}}, capEnt, capSig, nil)
		if err != nil {
			return 0, "", fmt.Errorf("quorum:update: %w", err)
		}
		st, code, _, _ := extractStatusAndCode(env)
		return st, code, nil
	}
	// The control first: without it a 403 below cannot tell "the derived
	// path was checked" from "this caller could not reach the handler".
	st, code, err := update(abs, abs+"/*")
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("control: quorum:update presenting %s and %s/* answered %d %q, want 200, so the row cannot discriminate", abs, abs, st, code))
	}
	st, code, err = update(abs)
	if err != nil {
		return fixtureFail(err)
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("quorum:update presenting only %s answered %d %q, want 403 capability_denied — the event was bound at a path beneath it that nothing checked against the caller (§6.8 row 1)", abs, st, code))
	}
	return PassCheck("the derived event path is checked against the caller: only the quorum's path → 403, its subtree → 200")
}

// --- items 32, 33 ---------------------------------------------------------

func qd13TwoHandbacks(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	qID, qPath, s, us, err := q.chainOfThree()
	if err != nil {
		return fixtureFail(err)
	}
	for _, step := range []struct {
		target hash.Hash
		by     multiSigSigner
	}{{us[1], s[2]}, {us[2], s[3]}} {
		rev, err := q.revocation(qID, step.target)
		if err != nil {
			return fixtureFail(err)
		}
		if err := q.sign(rev, step.by); err != nil {
			return fixtureFail(err)
		}
	}
	if o := q.check(qID, qPath, "S2 revokes U2, then S3 revokes U3", "S2's revocation of U2 is final (item 33) and counts once no branch above it is live, so S3's handback passes through to S1 (item 32)",
		qd11Expect{"S1's statement", one(s[1]), true},
		qd11Expect{"S2's statement", one(s[2]), false},
		qd11Expect{"S3's statement", one(s[3]), false}); o != nil {
		return *o
	}
	return PassCheck("two handbacks on one chain: S1's valid, S2's and S3's not")
}

// --- item 41 --------------------------------------------------------------

// publishOp is quorum:publish; it answers the status, the code, and the
// publish's hash on 200.
func (q *qd11) publishOp(qID hash.Hash, qPath string, signers []hash.Hash, k uint64, supersedes *hash.Hash) (uint, string, hash.Hash, error) {
	params, err := types.QuorumPublishRequestData{QuorumID: qID, Signers: signers, Threshold: k, Supersedes: supersedes}.ToEntity()
	if err != nil {
		return 0, "", hash.Hash{}, err
	}
	resp, env, _, err := q.a.SendExecuteRaw(q.ctx, fmt.Sprintf("entity://%s/system/quorum", q.a.RemotePeerID()), "publish", params,
		&types.ResourceTarget{Targets: []string{qPath}})
	if err != nil {
		return 0, "", hash.Hash{}, fmt.Errorf("quorum:publish: %w", err)
	}
	if resp.Status != 200 {
		_, code, _, _ := extractStatusAndCode(env)
		return resp.Status, code, hash.Hash{}, nil
	}
	var res types.QuorumPublishResultData
	if _, err := decodeResultData(resp, &res); err != nil {
		return 0, "", hash.Hash{}, err
	}
	return 200, "", res.PublishHash, nil
}

// publishAtt writes a quorum-publish through attestation:create at its event
// path, unsigned. A distinct past not_before makes two otherwise equal
// publishes distinct entities.
func (q *qd11) publishAtt(qID hash.Hash, signers []hash.Hash, k uint64, supersedes *hash.Hash) (hash.Hash, error) {
	props, err := types.EncodeProperties(types.QuorumPublishProperties{Kind: types.KindQuorumPublish, Signers: signers, Threshold: k})
	if err != nil {
		return hash.Hash{}, err
	}
	q.n++
	nb := uint64(time.Now().UnixMilli()) - 60_000 - uint64(q.n)
	att := types.AttestationData{Attesting: qID, Attested: qID, Properties: props, Supersedes: supersedes, NotBefore: &nb}
	ent, err := att.ToEntity()
	if err != nil {
		return hash.Hash{}, err
	}
	return q.create(att, qd11EventPath(q.a, qID, ent.ContentHash))
}

// valid is attestation:verify of h; any non-200 is an error.
func (q *qd11) valid(h hash.Hash) (bool, error) {
	ok, why, err := qsoleVerify(q.ctx, q.a, h)
	if err != nil {
		return false, err
	}
	if !ok && len(why) > 0 && why[0] >= '1' && why[0] <= '5' {
		return false, fmt.Errorf("attestation:verify answered %s; want 200 {valid}", why)
	}
	return ok, nil
}

func qd13FirstPublish(ctx context.Context, a *PeerClient, base string) CheckOutcome {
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
	u, err := q.update(qID, ids(n), 1, nil, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(u, f); err != nil {
		return fixtureFail(err)
	}
	st, code, p, err := q.publishOp(qID, qPath, ids(n), 1, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("a first quorum:publish naming [N], the current set after U, answered %d %q; want 200 (§6.3: the initial publish matches current_signer_set)", st, code))
	}
	if err := q.sign(p, n); err != nil {
		return fixtureFail(err)
	}
	ok, err := q.valid(p)
	if err != nil {
		return fixtureFail(err)
	}
	if !ok {
		return FailCheck("a first publish signed by N, the current set, does not verify as Q's — a first publish is about none of Q's own events and is judged by current_signer_set, not the quorum entity's set (item 41)")
	}
	ctl, err := q.publishAtt(qID, ids(n), 1, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(ctl, f); err != nil {
		return fixtureFail(err)
	}
	if ok, err := q.valid(ctl); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("control: a first publish signed by F, the set U replaced, verifies as Q's")
	}
	return PassCheck("a first publish signed by the current set verified as Q's; control: signed by the replaced set, not")
}

func qd13PublishSets(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	ka, kb := ks[0], ks[1]
	qID, qPath, err := q.quorum(ids(ka, kb), 2, "")
	if err != nil {
		return fixtureFail(err)
	}
	st, code, _, err := q.publishOp(qID, qPath, ids(kb, ka), 2, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("an initial publish naming [B, A] for Q = [A, B] answered %d %q; want 200 — the same signers as a set; K-of-N counts each once, so order carries nothing (item 41)", st, code))
	}
	st, code, _, err = q.publishOp(qID, qPath, ids(ka), 1, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if st != 400 || code != "invalid_request" {
		return FailCheck(fmt.Sprintf("control: an initial publish naming [A] for Q = [A, B] answered %d %q; want 400 invalid_request — QUORUM §6.6 defines no code for a mismatch, so it carries 400's default (items 38, 41)", st, code))
	}
	return PassCheck("an initial publish naming the current set in another order → 200; a different set → 400 invalid_request")
}

func qd13PublishKeys(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	i1, c1, _, err := q.identity()
	if err != nil {
		return fixtureFail(err)
	}
	i2, c2, _, err := q.identity()
	if err != nil {
		return fixtureFail(err)
	}
	gID, gPath, err := q.quorum([]hash.Hash{i1, i2}, 2, types.SignerResolutionIdentityResolved)
	if err != nil {
		return fixtureFail(err)
	}
	st, code, p1, err := q.publishOp(gID, gPath, ids(c1, c2), 2, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("an initial publish of an identity-resolved G naming its controllers [C1, C2] answered %d %q; want 200 — a publish names keys, the set current_signer_set resolves to (item 41)", st, code))
	}
	if err := q.sign(p1, c1, c2); err != nil {
		return fixtureFail(err)
	}
	p2, err := q.publishAtt(gID, ids(c1, c2), 2, &p1)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(p2, c1, c2); err != nil {
		return fixtureFail(err)
	}
	if ok, err := q.valid(p2); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("a superseding publish signed by C1 and C2, the first publish's keys, does not verify as G's — a publish's signers are keys and no reader resolves them again; resolving a controller asks for the controller of a controller and voids every slot (item 41; item 39's failure)")
	}
	p3, err := q.publishAtt(gID, ids(c1, c2), 2, &p1)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(p3, c1); err != nil {
		return fixtureFail(err)
	}
	if ok, err := q.valid(p3); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("control: a superseding publish signed by C1 alone, one of K = 2 snapshot keys, verifies as G's")
	}
	return PassCheck("a superseding publish signed by the snapshot's two keys verified; control: one key, not")
}

// --- item 42 --------------------------------------------------------------

// mergeBinding is one path → entity a test merge binds.
type mergeBinding struct {
	path string
	ent  entity.Entity
}

// merge sends one tree:merge of a source_envelope binding bs, carrying
// alsoCarried in the source_envelope without binding it, and extras (the
// signatures and the identities that sign them) in the request's included.
func (q *qd11) merge(bs []mergeBinding, alsoCarried []entity.Entity, extras []entity.Entity) error {
	cs := store.NewMemoryContentStore()
	var bindings []tree.Binding
	for _, b := range bs {
		if _, err := cs.Put(b.ent); err != nil {
			return err
		}
		bindings = append(bindings, tree.Binding{Path: b.path, Hash: b.ent.ContentHash})
	}
	root, err := tree.BuildTrie(cs, bindings)
	if err != nil {
		return fmt.Errorf("build trie: %w", err)
	}
	snap, err := types.SnapshotData{Root: root}.ToEntity()
	if err != nil {
		return err
	}
	included := make(map[hash.Hash]entity.Entity)
	tree.CollectTrieEntitiesExcept(cs, root, nil, included)
	for _, e := range alsoCarried {
		included[e.ContentHash] = e
	}
	envEnt, err := entity.Envelope{Root: snap, Included: included}.ToEntity()
	if err != nil {
		return err
	}
	envRaw, err := ecf.Encode(envEnt)
	if err != nil {
		return err
	}
	params, err := types.MergeRequestData{SourceEnvelope: cbor.RawMessage(envRaw), Strategy: "source-wins"}.ToEntity()
	if err != nil {
		return err
	}
	carried := make(map[hash.Hash]entity.Entity, len(extras))
	for _, e := range extras {
		carried[e.ContentHash] = e
	}
	var targets []string
	for _, b := range bs {
		targets = append(targets, b.path)
	}
	env, _, err := q.a.SendExecuteWithIncluded(q.ctx, fmt.Sprintf("entity://%s/system/tree", q.a.RemotePeerID()), "merge", params,
		&types.ResourceTarget{Targets: targets}, carried)
	if err != nil {
		return fmt.Errorf("tree:merge: %w", err)
	}
	st, code, _, err := extractStatusAndCode(env)
	if err != nil {
		return err
	}
	if st != 200 {
		return fmt.Errorf("tree:merge answered %d %q; want 200", st, code)
	}
	return nil
}

// signature is k's signature entity over target.
func signatureBy(k multiSigSigner, target hash.Hash) (entity.Entity, error) {
	return types.SignatureData{Target: target, Signer: k.identity.ContentHash, Signature: k.kp.Sign(target.Bytes())}.ToEntity()
}

func qd13KeeperBinds(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(4)
	if err != nil {
		return fixtureFail(err)
	}
	f, n, x, y := ks[0], ks[1], ks[2], ks[3]

	// The arm: Q and its first update arrive together in one merge.
	qd := types.QuorumData{Signers: ids(f), Threshold: 1, Name: base + "/" + q.tag("q")}
	qEnt, err := qd.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	qID := qEnt.ContentHash
	qPath := "system/quorum/" + hex.EncodeToString(qID.Bytes())
	uAtt, err := qd11UpdateData(qID, ids(n), 1, nil, nil)
	if err != nil {
		return fixtureFail(err)
	}
	uEnt, err := uAtt.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	fSig, err := signatureBy(f, uEnt.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.merge([]mergeBinding{
		{qPath, qEnt},
		{qPath + "/event/" + hex.EncodeToString(uEnt.ContentHash.Bytes()), uEnt},
	}, nil, []entity.Entity{fSig, f.identity}); err != nil {
		return fixtureFail(err)
	}
	if o := q.check(qID, qPath, "one merge bound Q and U, F's signature over U carried", "the keeper selects from what the same write binds, so it keeps F's signature over U whichever binds first, and the synced update takes effect (item 42)",
		qd11Expect{"N's statement", one(n), true},
		qd11Expect{"F's statement", one(f), false}); o != nil {
		return *o
	}

	// The control: U2's predecessor U1 is carried and never bound.
	q2ID, q2Path, err := q.quorum(ids(f), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	u1Att, err := qd11UpdateData(q2ID, ids(x), 1, nil, nil)
	if err != nil {
		return fixtureFail(err)
	}
	u1, err := u1Att.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	u2Att, err := qd11UpdateData(q2ID, ids(y), 1, &u1.ContentHash, nil)
	if err != nil {
		return fixtureFail(err)
	}
	u2, err := u2Att.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	xSig, err := signatureBy(x, u2.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.merge([]mergeBinding{{q2Path + "/event/" + hex.EncodeToString(u2.ContentHash.Bytes()), u2}},
		[]entity.Entity{u1}, []entity.Entity{xSig, x.identity}); err != nil {
		return fixtureFail(err)
	}
	ptr := "/" + string(x.kp.PeerID()) + "/system/signature/" + hashHexBytes(u2.ContentHash)
	if got, _, err := a.TreeGet(ctx, ptr); err == nil {
		return FailCheck(fmt.Sprintf("control: the merge carried U2's predecessor U1 and did not bind it, and X's signature over U2 was kept at %s (bound %s) — selecting from a carried, unbound predecessor lets the caller choose whose signatures are kept (item 42: binds, not carries)", ptr, got.ContentHash))
	} else if !strings.Contains(err.Error(), "status 404") {
		return fixtureFail(fmt.Errorf("read %s: %w", ptr, err))
	}
	return PassCheck("one merge binding Q and its update kept the update's signature: N's statement verified as Q's; control: nothing was kept for an update whose predecessor the merge only carried")
}

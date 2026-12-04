package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Companion DRAFT 14 §4 (items 41, 44, 45, 47). Each fixture is its own:
//
//   - a retired set's chain does not verify (item 41) — the one wire verdict
//     DRAFT 14 changes: DRAFT 13 judged a superseding publish over its
//     predecessor's snapshot whether or not the predecessor verified
//   - a first publish, after an update (item 41), with the control that
//     fails a peer comparing C's fields without C's signatures
//   - what :publish names (item 44)
//   - QUORUM's codes (item 47)
//   - the frame of a composed write (item 45): IDENTITY create_quorum is
//     checked as system/quorum create
//
// Item 46 (a cached anchor is its handle's, set once, moved along its chain)
// needs a contact: a second peer. It is in-process at go
// (ext/identity/contacts_test.go) and not a wire row this round. "Two heads
// determine nothing" has no wire reader of the head except the contacts
// cache, so it is in-process too (ext/quorum/companion_d14_test.go).

const (
	rowQD14RetiredChain = "quorum_retired_sets_publish_chain_does_not_verify"
	rowQD14AfterUpdate  = "quorum_first_publish_after_an_update"
	rowQD14PublishNames = "quorum_publish_names_the_quorum"
	rowQD14Codes        = "quorum_codes_not_found_and_resolver_unavailable"
	rowQD14ComposeFrame = "identity_create_quorum_is_checked_as_quorum_create"
)

func addQuorumD14Rows(r *CheckRunner, ctx context.Context, a *PeerClient, suffix string) {
	r.Declare(rowQD14RetiredChain, "EXTENSION-QUORUM §3.3, §6.3 with the post-0.8.3.30 C extension companion DRAFT 14 item 41 — Q = [F], U to [N] signed by F; F signs a first publish P1 naming [F] and a successor P2 of it naming [X] → neither verifies as Q's (attestation:verify): a publish verifies only when anchored (it names the reader's current set and that set signs it) or when it continues a publish that verifies. Control: on a quorum with no update, the same chain verifies — first-contact trust, pinned. DRAFT 13 judged P2 over P1's snapshot whether or not P1 verified, so a peer still on DRAFT 13 FAILs this row")
	r.Declare(rowQD14AfterUpdate, "EXTENSION-QUORUM §3.3 with the post-0.8.3.30 C extension companion DRAFT 14 item 41 — Q = [F]; P naming [F] signed by F verifies; U to [N] signed by F → P does not; P′ superseding P, naming [N], signed by F and N → verifies. Control: P″ superseding P, naming [N], signed by F only → does not — a peer that compares C's fields without C's signatures FAILs it")
	r.Declare(rowQD14PublishNames, "EXTENSION-QUORUM §6 with the post-0.8.3.30 C extension companion DRAFT 14 item 44 — quorum:publish whose resource names a different quorum than params.quorum_id → 400 invalid_request. Control: the quorum's own path → 200")
	r.Declare(rowQD14Codes, "EXTENSION-QUORUM §5.3.1, §6.2, §6.3, §6.4 with the post-0.8.3.30 C extension companion DRAFT 14 item 47 (its proposed code table) — quorum:update naming an absent quorum → 404 quorum_not_found. A quorum in an unregistered resolution mode: quorum:publish → 400 quorum_resolver_unavailable; quorum:verify → 200 {valid: false, signed_by: [], reason: \"quorum_resolver_unavailable\"}")
	r.Declare(rowQD14ComposeFrame, "ENTITY-CORE-PROTOCOL §6.3 (frame), §6.8 row 1, with the post-0.8.3.30 C extension companion DRAFT 14 item 45 — identity:create_quorum by a caller whose capability grants system/identity create_quorum over system/quorum/* and no system/quorum create → 403 capability_denied, and no quorum is bound. Control: the same plus system/quorum create over system/quorum/* → 200")

	base := "validate/qd14/" + suffix
	r.Run(rowQD14RetiredChain, func() CheckOutcome { return qd14RetiredChain(ctx, a, base+"/retired") })
	r.Run(rowQD14AfterUpdate, func() CheckOutcome { return qd14AfterUpdate(ctx, a, base+"/after") })
	r.Run(rowQD14PublishNames, func() CheckOutcome { return qd14PublishNames(ctx, a, base+"/names") })
	r.Run(rowQD14Codes, func() CheckOutcome { return qd14Codes(ctx, a, base+"/codes") })
	r.Run(rowQD14ComposeFrame, func() CheckOutcome { return qd14ComposeFrame(ctx, a, base+"/frame") })
}

// signedPublish writes a publish through attestation:create and signs it.
func (q *qd11) signedPublish(qID hash.Hash, signers []hash.Hash, supersedes *hash.Hash, by ...multiSigSigner) (hash.Hash, error) {
	p, err := q.publishAtt(qID, signers, 1, supersedes)
	if err != nil {
		return hash.Hash{}, err
	}
	if len(by) > 0 {
		if err := q.sign(p, by...); err != nil {
			return hash.Hash{}, err
		}
	}
	return p, nil
}

func qd14RetiredChain(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(4)
	if err != nil {
		return fixtureFail(err)
	}
	f, n, x, g := ks[0], ks[1], ks[2], ks[3]
	// The control first, on its own quorum with no update: without it a
	// "not valid" below cannot tell the rule from a peer that verifies no
	// publish at all.
	cID, _, err := q.quorum(ids(g), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	// Each is judged before anything supersedes it: attestation:verify
	// answers a superseded statement not_live, whatever signed it.
	c1, err := q.signedPublish(cID, ids(g), nil, g)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := q.valid(c1); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("control: on a quorum with no update, a first publish naming its set and signed by it does not verify, so the row cannot discriminate")
	}
	c2, err := q.signedPublish(cID, ids(x), &c1, g)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := q.valid(c2); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("control: on a quorum with no update, a successor signed by its verifying predecessor's keys does not verify, so the row cannot discriminate")
	}

	qID, _, err := q.quorum(ids(f), 1, "")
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
	p1, err := q.signedPublish(qID, ids(f), nil, f)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := q.valid(p1); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("after U to [N], a first publish naming [F] and signed by F, the retired set, verifies as Q's")
	}
	p2, err := q.signedPublish(qID, ids(x), &p1, f)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := q.valid(p2); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("after U to [N], a successor of the retired set's first publish, naming [X] and signed by F, verifies as Q's — it was judged over a predecessor that does not verify (DRAFT 13's rule; item 41's clause 2 requires the predecessor to verify)")
	}
	return PassCheck("after U, the retired set's first publish and its successor do not verify; control: with no update, both do")
}

func qd14AfterUpdate(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	f, n := ks[0], ks[1]
	qID, _, err := q.quorum(ids(f), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	p, err := q.signedPublish(qID, ids(f), nil, f)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := q.valid(p); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("P, naming [F] and signed by F, does not verify before any update")
	}
	u, err := q.update(qID, ids(n), 1, nil, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if err := q.sign(u, f); err != nil {
		return fixtureFail(err)
	}
	if ok, err := q.valid(p); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("after U to [N], P naming [F] still verifies: it names a set the chain replaced, and no publish it continues verifies")
	}
	pp, err := q.signedPublish(qID, ids(n), &p, f, n)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := q.valid(pp); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("P′ superseding P, naming [N], signed by F and N, does not verify — it names the current set and that set signs it (item 41 clause 1)")
	}
	ppp, err := q.signedPublish(qID, ids(n), &p, f)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := q.valid(ppp); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("control: P″ superseding P, naming [N], signed by F only, verifies — the current set's fields were compared without its signatures, so a retired set can carry its own payload under C's name")
	}
	return PassCheck("after U, P does not verify; P′ naming [N] signed by F and N does; P″ signed by F alone does not")
}

func qd14PublishNames(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	qID, qPath, err := q.quorum(ids(ks[0]), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	_, otherPath, err := q.quorum(ids(ks[1]), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	st, code, _, err := q.publishOp(qID, otherPath, ids(ks[0]), 1, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if st != 400 || code != "invalid_request" {
		return FailCheck(fmt.Sprintf("quorum:publish of Q whose resource names another quorum answered %d %q; want 400 invalid_request — the single effective target is system/quorum/{hex(params.quorum_id)} (item 44)", st, code))
	}
	st, code, _, err = q.publishOp(qID, qPath, ids(ks[0]), 1, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("control: quorum:publish naming the quorum's own path answered %d %q; want 200", st, code))
	}
	return PassCheck("quorum:publish naming another quorum → 400 invalid_request; its own path → 200")
}

func qd14Codes(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	quorumURI := fmt.Sprintf("entity://%s/system/quorum", a.RemotePeerID())

	// :update naming an absent quorum.
	absentData := types.QuorumData{Signers: ids(ks[0]), Threshold: 1, Name: base + "/absent"}
	absentEnt, err := absentData.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	absentPath := "system/quorum/" + hex.EncodeToString(absentEnt.ContentHash.Bytes())
	params, err := types.QuorumUpdateRequestData{QuorumID: absentEnt.ContentHash, NewSigners: ids(ks[0]), NewThreshold: 1}.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	resp, env, _, err := a.SendExecuteRaw(ctx, quorumURI, "update", params, &types.ResourceTarget{Targets: []string{absentPath}})
	if err != nil {
		return fixtureFail(fmt.Errorf("quorum:update: %w", err))
	}
	if _, code, _, _ := extractStatusAndCode(env); resp.Status != 404 || code != "quorum_not_found" {
		return FailCheck(fmt.Sprintf("quorum:update of an absent quorum answered %d %q; want 404 quorum_not_found (QUORUM §6.6, item 47)", resp.Status, code))
	}

	// A quorum in an unregistered mode.
	gID, gPath, err := q.quorum(ids(ks[0]), 1, "validate-unregistered-mode")
	if err != nil {
		return fixtureFail(fmt.Errorf("create a quorum in an unregistered mode: %w", err))
	}
	st, code, _, err := q.publishOp(gID, gPath, ids(ks[0]), 1, nil)
	if err != nil {
		return fixtureFail(err)
	}
	if st != 400 || code != "quorum_resolver_unavailable" {
		return FailCheck(fmt.Sprintf("quorum:publish of a quorum in an unregistered mode answered %d %q; want 400 quorum_resolver_unavailable (§5.3.1's error; QUORUM §6.6, item 47)", st, code))
	}
	vp, err := types.QuorumVerifyRequestData{QuorumID: gID, EntityHash: absentEnt.ContentHash}.ToEntity()
	if err != nil {
		return fixtureFail(err)
	}
	resp, env, _, err = a.SendExecuteRaw(ctx, quorumURI, "verify", vp, nil)
	if err != nil {
		return fixtureFail(fmt.Errorf("quorum:verify: %w", err))
	}
	if resp.Status != 200 {
		_, code, _, _ := extractStatusAndCode(env)
		return FailCheck(fmt.Sprintf("quorum:verify of a quorum in an unregistered mode answered %d %q; want 200 {valid: false, reason: quorum_resolver_unavailable} — a read, as for a fork (item 47)", resp.Status, code))
	}
	var res types.QuorumVerifyResultData
	if _, err := decodeResultData(resp, &res); err != nil {
		return fixtureFail(err)
	}
	if res.Valid || res.SignedBy == nil || len(res.SignedBy) != 0 || res.Reason != types.QuorumVerifyReasonResolverUnavailable {
		return FailCheck(fmt.Sprintf("quorum:verify of a quorum in an unregistered mode = {valid: %v, signed_by: %v, reason: %q}; want {valid: false, signed_by: [], reason: \"quorum_resolver_unavailable\"}", res.Valid, res.SignedBy, res.Reason))
	}
	return PassCheck("absent quorum → 404 quorum_not_found; unregistered mode → publish 400 quorum_resolver_unavailable, verify 200 with the reason")
}

func qd14ComposeFrame(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	abs := "/" + a.RemotePeerID().String() + "/system/quorum/*"
	grant := func(handler, op string) types.GrantEntry {
		return types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{handler}},
			Operations: types.CapabilityScope{Include: []string{op}},
			Resources:  types.CapabilityScope{Include: []string{abs}},
		}
	}
	createQuorum := func(signer hash.Hash, grants ...types.GrantEntry) (uint, string, string, error) {
		d := types.QuorumData{Signers: []hash.Hash{signer}, Threshold: 1, Name: base + "/" + q.tag("q")}
		ent, err := d.ToEntity()
		if err != nil {
			return 0, "", "", err
		}
		path := "system/quorum/" + hex.EncodeToString(ent.ContentHash.Bytes())
		capEnt, capSig, err := a.CreateDispatchCapabilityWithGrants(grants)
		if err != nil {
			return 0, "", "", fmt.Errorf("mint a capability: %w", err)
		}
		params, err := types.IdentityCreateQuorumRequestData{QuorumData: d}.ToEntity()
		if err != nil {
			return 0, "", "", err
		}
		env, _, err := a.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/identity", a.RemotePeerID()), "create_quorum", params,
			&types.ResourceTarget{Targets: []string{path}}, capEnt, capSig, nil)
		if err != nil {
			return 0, "", "", fmt.Errorf("identity:create_quorum: %w", err)
		}
		st, code, _, _ := extractStatusAndCode(env)
		return st, code, path, nil
	}
	invoke := grant("system/identity", "create_quorum")
	// The control first: without it a 403 below cannot tell the frame from a
	// caller that could not reach the handler.
	st, code, _, err := createQuorum(ks[0].identity.ContentHash, invoke, grant("system/quorum", "create"))
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("control: identity:create_quorum presenting system/identity create_quorum and system/quorum create over %s answered %d %q; want 200, so the row cannot discriminate", abs, st, code))
	}
	st, code, path, err := createQuorum(ks[1].identity.ContentHash, invoke)
	if err != nil {
		return fixtureFail(err)
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("identity:create_quorum presenting only system/identity create_quorum over %s answered %d %q; want 403 capability_denied — the quorum lands in system/quorum's namespace and is checked as system/quorum create (item 45)", abs, st, code))
	}
	// "Nothing bound" is a 404 from tree:get, and only that: any other
	// failure to read is not evidence the quorum is absent.
	switch ent, _, err := a.TreeGet(ctx, path); {
	case err == nil && ent.Type == types.TypeQuorum:
		return FailCheck("a refused identity:create_quorum bound the quorum")
	case err == nil:
		return fixtureFail(fmt.Errorf("tree:get %s answered 200 with a %s", path, ent.Type))
	case !strings.Contains(err.Error(), "status 404"):
		return fixtureFail(fmt.Errorf("tree:get %s: %w", path, err))
	}
	return PassCheck("identity:create_quorum without system/quorum create → 403 and nothing bound; with it → 200")
}

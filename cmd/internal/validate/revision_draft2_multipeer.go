package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// rowRevRuleOrderFromBase — REVISION DRAFT 2's two-peer row for FOLLOWING
// Amendment 5 (§15): two peers whose merge base binds a .merge-rule carrying
// keep-both, keep_both_order and keep_both_order_beside, with no per-call
// fields; a collision on the entry → both peers put the side with the later
// declared value at the path, and produce one version hash.
//
// A is the target, B the second peer of the multi-peer pass. A commits the
// base (the record and the entry); B pulls it (a first sync). Each then
// edits the entry and declares it beside, under .d/{entry_hex}/, A with the
// later time. Each follows the other with client-mode fetch (FOLLOWING R-1),
// so each holds the other's pre-merge head at its remote pointer, and each
// merges it. The fixture is redrawn until A's entry is the one the content
// order ranks second (B's is low, FOLLOWING Am. 11 §22.3), so a peer that
// reads no order from the record — or reads it and not beside — puts B's
// entry there, and the two peers split.
const rowRevRuleOrderFromBase = "rev_rule_order_in_the_state_two_peers_one_version"

const revRuleOrderFromBaseDecl = "EXTENSION-REVISION 4.0 §2.2, §2.3a, §5.1, §11.2a, its row REV-RULE-ORDER-IN-THE-STATE (re-targeted from the retired REV-RULE-ORDER-FROM-BASE, same shape): two peers whose state binds a .merge-rule carrying keep-both, keep_both_order and keep_both_order_beside, with no per-call fields, each going in over the other's pre-merge head after following it: both show the side with the later declared value at the path, and both produce one version hash"

func runRevisionMultiPeer(ctx context.Context, clients []*PeerClient) []CheckResult {
	r := NewCheckRunner(catRevision)
	r.Declare(rowRevRuleOrderFromBase, revRuleOrderFromBaseDecl)
	r.Run(rowRevRuleOrderFromBase, func() CheckOutcome {
		if len(clients) < 2 {
			return SkipCheck("needs two peers (-peers a,b)")
		}
		return revRuleOrderFromBase(ctx, clients[0], clients[1])
	})
	r.Declare(rowRevRemotePrefixAsGiven, revRemotePrefixAsGivenDecl)
	r.Run(rowRevRemotePrefixAsGiven, func() CheckOutcome {
		if len(clients) < 2 {
			return SkipCheck("needs two peers (-peers a,b)")
		}
		return revRemotePrefixAsGiven(ctx, clients[0], clients[1])
	})
	return r.Results()
}

func revRuleOrderFromBase(ctx context.Context, a, b *PeerClient) CheckOutcome {
	if err := publishTransportProfile(ctx, a, b); err != nil {
		return FailCheck("publish B's transport at A: " + err.Error())
	}
	if err := publishTransportProfile(ctx, b, a); err != nil {
		return FailCheck("publish A's transport at B: " + err.Error())
	}
	aPID, bPID := string(a.RemotePeerID()), string(b.RemotePeerID())
	d := newD2Run()
	doc := "notes-" + d.id
	decl := func(t uint64) entity.Entity {
		return mustCreateEntity("test/revision-draft2-declaration", map[string]uint64{"modified_at": t})
	}
	rec := mergeRule([]map[string]string{{"pattern": doc, "strategy": "keep-both"}},
		map[string]any{"keep_both_order": "modified_at", "keep_both_order_beside": ".d/"})

	for try := 0; try < 12; try++ {
		nonce := fmt.Sprintf("%s-%d", d.nonce, try)
		file := func(c string) entity.Entity {
			return mustCreateEntity("test/revision-draft2-file", map[string]string{"content": c, "nonce": nonce})
		}
		pfx := revisionTestPrefix(fmt.Sprintf("ordbase%d-", try))
		// The base, at A.
		for p, e := range map[string]entity.Entity{".merge-rule": rec, doc: file("base")} {
			if _, err := a.TreePut(ctx, pfx+p, e); err != nil {
				return FailCheck("A: put " + p + ": " + err.Error())
			}
		}
		if _, err := revCommit(ctx, a, pfx); err != nil {
			return FailCheck("A: " + err.Error())
		}
		// B takes it: a first sync.
		resp, err := revCall(ctx, b, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: aPID, RemotePrefix: pfx})
		if err != nil {
			return FailCheck("B: pull the base from A: " + err.Error())
		}
		if _, err := revMergeResult(resp); err != nil {
			return FailCheck("REV-RULE-ORDER-IN-THE-STATE fixture: B's first pull of the base from A " + err.Error())
		}
		// Each side edits the entry and declares it beside; A's time is later.
		side := func(c *PeerClient, content string, t uint64) (hash.Hash, entity.Entity, error) {
			e := file(content)
			for p, x := range map[string]entity.Entity{doc: e, ".d/" + floorHexOf(e) + "/k": decl(t)} {
				if _, err := c.TreePut(ctx, pfx+p, x); err != nil {
					return hash.Hash{}, e, err
				}
			}
			v, err := revCommit(ctx, c, pfx)
			return v, e, err
		}
		va, entA, err := side(a, "from A", 300)
		if err != nil {
			return FailCheck("A: " + err.Error())
		}
		vb, entB, err := side(b, "from B", 200)
		if err != nil {
			return FailCheck("B: " + err.Error())
		}
		docA, docB := entA.ContentHash, entB.ContentHash
		if !floorLess(entB, entA) {
			continue // A's entry is low: the order and the content order agree; redraw
		}
		// Each follows the other (client-mode fetch), then goes in.
		for _, f := range []struct {
			c      *PeerClient
			remote string
			label  string
		}{{a, bPID, "A follows B"}, {b, aPID, "B follows A"}} {
			resp, err := revCall(ctx, f.c, "fetch", types.RevisionFetchParamsData{Prefix: pfx, Remote: f.remote, RemotePrefix: pfx})
			if err != nil || resp.Status != 200 {
				return FailCheck(fmt.Sprintf("REV-RULE-ORDER-IN-THE-STATE fixture: %s with client-mode fetch: %d %s (%v)", f.label, resp.Status, revisionErrorCode(resp), err))
			}
		}
		ma, aresp, err := mergeHeads(ctx, a, d2Heads{prefix: pfx, remote: vb}, types.RevisionMergeParamsData{})
		if err != nil {
			return FailCheck(fmt.Sprintf("REV-RULE-ORDER-IN-THE-STATE FAIL: A's merge of B's head %v", err))
		}
		mb, bresp, err := mergeHeads(ctx, b, d2Heads{prefix: pfx, remote: va}, types.RevisionMergeParamsData{})
		if err != nil {
			return FailCheck(fmt.Sprintf("REV-RULE-ORDER-IN-THE-STATE FAIL: B's merge of A's head %v", err))
		}
		atA, err1 := boundHash(ctx, a, pfx+doc)
		atB, err2 := boundHash(ctx, b, pfx+doc)
		if err1 != nil || err2 != nil {
			return FailCheck(fmt.Sprintf("read %s: %v %v", doc, err1, err2))
		}
		switch {
		case atA != docA || atB != docA:
			return FailCheck(fmt.Sprintf("REV-RULE-ORDER-IN-THE-STATE FAIL: after each peer merged the other's head (A %d %q, B %d %q), %s binds %s at A and %s at B; want A's entry (%s) at both: the state's record carries keep_both_order modified_at beside .d/, and A declared the later time (300 against 200) while its entry ranks second by content hash (B's entry is %s, low) (Am. 5 section 15; Am. 11 section 22.3)", aresp.Status, ma.Status, bresp.Status, mb.Status, doc, atA, atB, docA, docB))
		case ma.Version.IsZero() || ma.Version != mb.Version:
			return FailCheck(fmt.Sprintf("REV-RULE-ORDER-IN-THE-STATE FAIL: A merged to %s and B to %s; two peers merging one pair of heads under one record make one version", ma.Version, mb.Version))
		}
		return PassCheck(fmt.Sprintf("A and B each merged the other's head under the base's record alone: both put the later-declared entry (A's, high by content hash) at the path, one version %s", ma.Version))
	}
	return FailCheck("REV-RULE-ORDER-IN-THE-STATE fixture: in 12 draws A's entry never ranked second by content hash, so the order could not be told from low")
}

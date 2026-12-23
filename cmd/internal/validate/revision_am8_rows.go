package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// EXTENSION-REVISION 3.19 §11.2a's two single-peer rows that one peer drives
// with no race: a delete against an edit under the default, and a revert
// that rebinds what a version deleted. One peer holds both sides, as a
// follower does once it holds the other's head; every version a merge names
// is kept on a branch (checkoutKeeping), so the peer holds it.
const (
	rowRevDeleteVsEditDefault  = "rev_delete_vs_edit_default_binds_the_edit"
	rowRevRevertRebindsDeleted = "rev_revert_of_a_deletion_rebinds_the_path"

	revDeleteVsEditDefaultDecl  = "EXTENSION-REVISION §5.1 and §11.2a's row REV-DELETE-VS-EDIT-DEFAULT: with no per-call value, no config and no rule record (and again with a rule record whose entries match nothing else), a merge of a side that deleted p (a deletion marker in its trie) with a side that edited it binds the edit and writes no conflict, whichever side is local"
	revRevertRebindsDeletedDecl = "EXTENSION-REVISION §4.4.4 (conditional_bind compares live values) and §11.2a's row REV-REVERT-REBINDS-DELETED: commit p, delete p, commit, revert the deleting version: 200 reverted, and p is bound again to its value before the deletion"
)

func declareRevAm8Rows(r *CheckRunner) {
	r.Declare(rowRevDeleteVsEditDefault, revDeleteVsEditDefaultDecl)
	r.Declare(rowRevRevertRebindsDeleted, revRevertRebindsDeletedDecl)
}

func addRevAm8Rows(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowRevDeleteVsEditDefault, func() CheckOutcome { return revDeleteVsEditDefault(ctx, client) })
	r.Run(rowRevRevertRebindsDeleted, func() CheckOutcome { return revRevertRebindsDeleted(ctx, client) })
}

// revPrefixRun is one prefix's history at the target, driven by puts,
// removes and commits.
type revPrefixRun struct {
	ctx    context.Context
	client *PeerClient
	prefix string
	nonce  string
}

func (p *revPrefixRun) doc(v string) entity.Entity {
	return mustCreateEntity("test/revision-am8-doc", map[string]string{"v": v, "nonce": p.nonce})
}

func (p *revPrefixRun) put(rel string, e entity.Entity) error {
	if _, err := p.client.TreePut(p.ctx, p.prefix+rel, e); err != nil {
		return fmt.Errorf("put %s: %w", rel, err)
	}
	return nil
}

func (p *revPrefixRun) remove(rel string) error {
	st, err := p.client.TreeRemove(p.ctx, p.prefix+rel)
	if err != nil || st/100 != 2 {
		return fmt.Errorf("remove %s answered %d (%v)", rel, st, err)
	}
	return nil
}

func (p *revPrefixRun) commit() (hash.Hash, error) {
	resp, err := revCall(p.ctx, p.client, "commit", types.RevisionCommitParamsData{Prefix: p.prefix})
	if err != nil {
		return hash.Hash{}, err
	}
	var cr types.RevisionCommitResultData
	if _, err := decodeRevisionResult(resp, &cr); err != nil || resp.Status != 200 || cr.Version.IsZero() {
		return hash.Hash{}, fmt.Errorf("commit answered %d %s", resp.Status, revisionErrorCode(resp))
	}
	return cr.Version, nil
}

func (p *revPrefixRun) checkout(v hash.Hash) error {
	resp, err := checkoutKeeping(p.ctx, p.client, types.RevisionCheckoutParamsData{Prefix: p.prefix, Version: v})
	if err != nil || resp.Status != 200 {
		return fmt.Errorf("checkout %s answered %d %s (%v)", v, resp.Status, revisionErrorCode(resp), err)
	}
	return nil
}

// live is the hash bound at rel now. Both rows expect a binding, so a get
// that does not answer one (unbound included) is an error, never a value.
func (p *revPrefixRun) live(rel string) (hash.Hash, error) {
	e, _, err := p.client.TreeGet(p.ctx, p.prefix+rel)
	if err != nil {
		return hash.Hash{}, fmt.Errorf("%s is not bound: %w", rel, err)
	}
	return e.ContentHash, nil
}

func revDeleteVsEditDefault(ctx context.Context, client *PeerClient) CheckOutcome {
	for _, arm := range []struct {
		name         string
		record       bool
		localDeletes bool
	}{
		{"no record, local deletes", false, true},
		{"no record, remote deletes", false, false},
		{"a record matching nothing else, local deletes", true, true},
	} {
		d := newD2Run()
		p := &revPrefixRun{ctx: ctx, client: client, prefix: revisionTestPrefix("del-vs-edit"), nonce: d.nonce}
		edit := p.doc("edit")
		var base, edited, deleted hash.Hash
		err := p.put("f", p.doc("base"))
		if err == nil && arm.record {
			rule := mustCreateEntity(types.TypeRevisionMergeRule, map[string]any{
				"rules": []map[string]string{{"pattern": "nothing-here", "strategy": "source-wins"}},
			})
			err = p.put(".merge-rule", rule)
		}
		if err == nil {
			base, err = p.commit()
		}
		if err == nil {
			err = p.put("f", edit)
		}
		if err == nil {
			edited, err = p.commit()
		}
		if err == nil {
			err = p.checkout(base)
		}
		if err == nil {
			err = p.remove("f")
		}
		if err == nil {
			deleted, err = p.commit()
		}
		if err != nil {
			return FailCheck(arm.name + ": build the history: " + err.Error())
		}
		local, remote := deleted, edited
		if !arm.localDeletes {
			local, remote = edited, deleted
		}
		if err := p.checkout(local); err != nil {
			return FailCheck(arm.name + ": " + err.Error())
		}
		resp, err := revCall(ctx, client, "merge", types.RevisionMergeParamsData{Prefix: p.prefix, RemoteVersion: remote})
		if err != nil {
			return FailCheck(arm.name + ": merge: " + err.Error())
		}
		var mr types.RevisionMergeResultData
		if _, err := decodeRevisionResult(resp, &mr); err != nil || resp.Status != 200 {
			return FailCheck(fmt.Sprintf("%s: merge answered %d %s, want 200 merged", arm.name, resp.Status, revisionErrorCode(resp)))
		}
		if mr.Status != "merged" || len(mr.Conflicts) != 0 {
			return FailCheck(fmt.Sprintf("%s: merge answered %q with conflicts %v, want merged and none (§5.1: the default for a delete against an edit is preserve-on-conflict)", arm.name, mr.Status, mr.Conflicts))
		}
		got, err := p.live("f")
		if err != nil {
			return FailCheck(arm.name + ": read f: " + err.Error())
		}
		if got != edit.ContentHash {
			return FailCheck(fmt.Sprintf("%s: f is bound to %s after the merge, want the edit %s", arm.name, got, edit.ContentHash))
		}
	}
	return PassCheck("delete against edit, no value anywhere: merged, the edit bound, no conflict (both sides; and with a rule record that matches nothing else)")
}

func revRevertRebindsDeleted(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newD2Run()
	p := &revPrefixRun{ctx: ctx, client: client, prefix: revisionTestPrefix("revert-del"), nonce: d.nonce}
	pv := p.doc("p")
	err := p.put("keep", p.doc("keep"))
	if err == nil {
		err = p.put("p", pv)
	}
	if err == nil {
		_, err = p.commit()
	}
	if err == nil {
		err = p.remove("p")
	}
	var deletion hash.Hash
	if err == nil {
		deletion, err = p.commit()
	}
	if err != nil {
		return FailCheck("build the history: " + err.Error())
	}
	resp, err := revCall(ctx, client, "revert", types.RevisionRevertParamsData{Prefix: p.prefix, Version: deletion})
	if err != nil {
		return FailCheck("revert: " + err.Error())
	}
	var rr types.RevisionRevertResultData
	if _, err := decodeRevisionResult(resp, &rr); err != nil || resp.Status != 200 || rr.Status != "reverted" {
		return FailCheck(fmt.Sprintf("revert of the deleting version answered %d %q %s, want 200 reverted", resp.Status, rr.Status, revisionErrorCode(resp)))
	}
	got, err := p.live("p")
	if err != nil {
		return FailCheck("read p: " + err.Error())
	}
	if got != pv.ContentHash {
		return FailCheck(fmt.Sprintf("p after reverting its deletion is bound to %s, want %s (conditional_bind compares live values: a deleted path's live value is unbound)", got, pv.ContentHash))
	}
	return PassCheck("the revert of a deletion bound p again")
}

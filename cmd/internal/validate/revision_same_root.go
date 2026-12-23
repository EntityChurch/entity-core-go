package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// FOLLOWING Amendment 10 (§21), as EXTENSION-REVISION 4.0 restates it
// (§11.2a: REV-SAME-ROOT-ONE-CROSS-LINK and -STALE, derived: true, merged):
// two diverged heads with one root go to X, the derived version of the
// writing versions under them (§3.6). One peer holds every version here: the target commits
// each content version itself and merges one into another, which is the
// merge a follower makes once it holds the other's head. The validator
// computes X from the commit answers' roots and parents, so a peer's X is
// checked against the rule, not against another peer's answer.
//
// Lineage is checked over the wire by asking the merge itself: a version
// under head answers `already_ahead`. That is red under max(local, remote),
// which leaves the lower head's content versions out of head's ancestry.
const (
	rowRevSameRootOneCrossLink = "rev_same_root_one_cross_link_and_every_lineage_kept"
	rowRevSameRootStale        = "rev_same_root_a_stale_cross_link_is_replaced"

	revSameRootAmendment = "PROPOSAL-FOLLOWING-IS-FETCH-GOING-IN-IS-MERGE-AND-TWO-PEERS-MERGING-ONE-PAIR-OF-HEADS-MAKE-ONE-VERSION Amendment 10 (section 21.3)"

	revSameRootOneCrossLinkDecl = "EXTENSION-REVISION 4.0 §3.6, §11.2a (restated from " + revSameRootAmendment + "), its rows REV-SAME-ROOT-ONE-CROSS-LINK and REV-SAME-ROOT-KEEPS-LINEAGE: writing heads a and b with one root, neither descending, merged either way: 200 merged naming {root, sorted[a, b], derived: true}, one hash whichever side merges; head is there; a and b both under it; the next merge is in sync"
	revSameRootStaleDecl        = "EXTENSION-REVISION 4.0 §3.6, §11.2a (restated from " + revSameRootAmendment + "), its row REV-SAME-ROOT-STALE: a head that is the derived version of a and b0, b0 an ancestor of b, merged with b: 200 merged, head is {root, sorted[a, b], derived: true}, no parent names b0 or the stale cross-link, and a, b0 and b are all under head"
)

func declareRevSameRootRows(r *CheckRunner) {
	r.Declare(rowRevSameRootOneCrossLink, revSameRootOneCrossLinkDecl)
	r.Declare(rowRevSameRootStale, revSameRootStaleDecl)
}

func addRevSameRootRows(ctx context.Context, client *PeerClient, r *CheckRunner) {
	var fx *sameRootFixture
	r.Run(rowRevSameRootOneCrossLink, func() CheckOutcome {
		f, out := buildSameRootFixture(ctx, client)
		if f == nil {
			return out
		}
		fx = f
		return revSameRootOneCrossLink(ctx, client, f)
	})
	r.Run(rowRevSameRootStale, func() CheckOutcome {
		if fx == nil {
			f, out := buildSameRootFixture(ctx, client)
			if f == nil {
				return out
			}
			fx = f
		}
		return revSameRootStale(ctx, client, fx)
	})
}

// sameRootFixture is one prefix's history at the target: base (f=0); a (f=1
// on base); b00 (f=7 on base); b0 (f=1 on b00); b1 (f=9 on b0); b (f=1 on
// b1). a, b0 and b are content versions with one root, f=1's; b descends
// from b0.
type sameRootFixture struct {
	prefix             string
	root               hash.Hash
	base, a, b0, b1, b hash.Hash
	commitRoot         map[hash.Hash]hash.Hash
}

func buildSameRootFixture(ctx context.Context, client *PeerClient) (*sameRootFixture, CheckOutcome) {
	d := newD2Run()
	f := &sameRootFixture{prefix: revisionTestPrefix("same-root"), commitRoot: map[hash.Hash]hash.Hash{}}
	doc := func(v string) entity.Entity {
		return mustCreateEntity("test/revision-same-root-doc", map[string]string{"f": v, "nonce": d.nonce})
	}
	commit := func(v string) (hash.Hash, error) {
		if _, err := client.TreePut(ctx, f.prefix+"f", doc(v)); err != nil {
			return hash.Hash{}, fmt.Errorf("put f=%s: %w", v, err)
		}
		resp, err := revCall(ctx, client, "commit", types.RevisionCommitParamsData{Prefix: f.prefix})
		if err != nil {
			return hash.Hash{}, err
		}
		var cr types.RevisionCommitResultData
		if _, err := decodeRevisionResult(resp, &cr); err != nil || resp.Status != 200 || cr.Version.IsZero() {
			return hash.Hash{}, fmt.Errorf("commit f=%s answered %d %s", v, resp.Status, revisionErrorCode(resp))
		}
		f.commitRoot[cr.Version] = cr.Root
		return cr.Version, nil
	}
	checkout := func(v hash.Hash) error {
		resp, err := checkoutKeeping(ctx, client, types.RevisionCheckoutParamsData{Prefix: f.prefix, Version: v})
		if err != nil || resp.Status != 200 {
			return fmt.Errorf("checkout %s answered %d %s (%v)", v, resp.Status, revisionErrorCode(resp), err)
		}
		return nil
	}
	var err error
	step := func(fn func() error) {
		if err == nil {
			err = fn()
		}
	}
	var b00 hash.Hash
	step(func() (e error) { f.base, e = commit("0"); return })
	step(func() (e error) { f.a, e = commit("1"); return })
	step(func() error { return checkout(f.base) })
	step(func() (e error) { b00, e = commit("7"); return })
	step(func() (e error) { f.b0, e = commit("1"); return })
	step(func() (e error) { f.b1, e = commit("9"); return })
	step(func() (e error) { f.b, e = commit("1"); return })
	if err != nil {
		return nil, FailCheck("build the history: " + err.Error())
	}
	_ = b00
	f.root = f.commitRoot[f.a]
	if f.commitRoot[f.b0] != f.root || f.commitRoot[f.b] != f.root {
		return nil, FailCheck(fmt.Sprintf("setup: the three f=1 versions do not share one root (a %s, b0 %s, b %s): the peer's trie is not a function of its bindings",
			f.root, f.commitRoot[f.b0], f.commitRoot[f.b]))
	}
	if f.a == f.b0 || f.b0 == f.b {
		return nil, FailCheck("setup: two of the f=1 versions are one version; their parents differ, so their hashes must")
	}
	return f, PassCheck("")
}

// crossLink is {root, sorted(parents), derived: true}'s hash: the X a peer
// must name (4.0 §3.6 step 3).
func crossLink(root hash.Hash, parents ...hash.Hash) (hash.Hash, error) {
	e, err := types.RevisionEntryData{Root: root, Parents: tree.SortedParents(parents), Derived: true}.ToEntity()
	if err != nil {
		return hash.Hash{}, err
	}
	return e.ContentHash, nil
}

// mergeAt checks out head, merges remote, and returns the answer.
func (f *sameRootFixture) mergeAt(ctx context.Context, client *PeerClient, head, remote hash.Hash) (types.RevisionMergeResultData, error) {
	if head != (hash.Hash{}) {
		resp, err := checkoutKeeping(ctx, client, types.RevisionCheckoutParamsData{Prefix: f.prefix, Version: head})
		if err != nil || resp.Status != 200 {
			return types.RevisionMergeResultData{}, fmt.Errorf("checkout %s answered %d %s (%v)", head, resp.Status, revisionErrorCode(resp), err)
		}
	}
	return f.merge(ctx, client, remote)
}

func (f *sameRootFixture) merge(ctx context.Context, client *PeerClient, remote hash.Hash) (types.RevisionMergeResultData, error) {
	resp, err := revCall(ctx, client, "merge", types.RevisionMergeParamsData{Prefix: f.prefix, RemoteVersion: remote})
	if err != nil {
		return types.RevisionMergeResultData{}, err
	}
	var mr types.RevisionMergeResultData
	if _, err := decodeRevisionResult(resp, &mr); err != nil || resp.Status != 200 {
		return mr, fmt.Errorf("merge %s answered %d %s", remote, resp.Status, revisionErrorCode(resp))
	}
	return mr, nil
}

func (f *sameRootFixture) head(ctx context.Context, client *PeerClient) (hash.Hash, error) {
	resp, err := client.RevisionExecute(ctx, "status", types.RevisionStatusParamsData{Prefix: f.prefix})
	if err != nil || resp.Status != 200 {
		return hash.Hash{}, fmt.Errorf("status answered %d %s (%v)", resp.Status, revisionErrorCode(resp), err)
	}
	var sr types.RevisionStatusData
	if _, err := decodeRevisionResult(resp, &sr); err != nil {
		return hash.Hash{}, err
	}
	return sr.Head, nil
}

// under checks each version is under head: its merge answers already_ahead.
func (f *sameRootFixture) under(ctx context.Context, client *PeerClient, versions map[string]hash.Hash) error {
	for name, v := range versions {
		mr, err := f.merge(ctx, client, v)
		if err != nil {
			return fmt.Errorf("merge %s back: %w", name, err)
		}
		if mr.Status != "already_ahead" {
			return fmt.Errorf("%s is not under head: its merge answered %q, want already_ahead (a lineage was dropped)", name, mr.Status)
		}
	}
	return nil
}

func revSameRootOneCrossLink(ctx context.Context, client *PeerClient, f *sameRootFixture) CheckOutcome {
	want, err := crossLink(f.root, f.a, f.b0)
	if err != nil {
		return FailCheck("compute X: " + err.Error())
	}
	for _, side := range []struct {
		name         string
		head, remote hash.Hash
	}{{"a merging b0", f.a, f.b0}, {"b0 merging a", f.b0, f.a}} {
		mr, err := f.mergeAt(ctx, client, side.head, side.remote)
		if err != nil {
			return FailCheck(side.name + ": " + err.Error())
		}
		if mr.Status != "merged" || mr.Version != want {
			return FailCheck(fmt.Sprintf("%s: %q naming %s; want merged naming {root, sorted[a, b0], derived: true} = %s", side.name, mr.Status, mr.Version, want))
		}
		if h, err := f.head(ctx, client); err != nil {
			return FailCheck(side.name + ": " + err.Error())
		} else if h != want {
			return FailCheck(fmt.Sprintf("%s: head %s, want X %s", side.name, h, want))
		}
		if err := f.under(ctx, client, map[string]hash.Hash{"a": f.a, "b0": f.b0}); err != nil {
			return FailCheck(side.name + ": " + err.Error())
		}
	}
	if mr, err := f.merge(ctx, client, want); err != nil || mr.Status != "already_in_sync" {
		return FailCheck(fmt.Sprintf("merging X into X answered %q (%v), want already_in_sync", mr.Status, err))
	}
	return PassCheck("a and b0 (one root, diverged) merged either way go to {root, sorted[a, b0]}, one hash, with both under head; the next merge is in sync (REV-SAME-ROOT-ONE-CROSS-LINK, -KEEPS-LINEAGE)")
}

func revSameRootStale(ctx context.Context, client *PeerClient, f *sameRootFixture) CheckOutcome {
	stale, err := crossLink(f.root, f.a, f.b0)
	if err != nil {
		return FailCheck("compute the stale cross-link: " + err.Error())
	}
	// The stale cross-link must be held: build it the way a peer does, by
	// the first row's merge. Re-run here so this row stands alone.
	if mr, err := f.mergeAt(ctx, client, f.a, f.b0); err != nil || mr.Version != stale {
		return FailCheck(fmt.Sprintf("setup: a merging b0 gave %q naming %s (%v); want the cross-link %s first", mr.Status, mr.Version, err, stale))
	}
	want, err := crossLink(f.root, f.a, f.b)
	if err != nil {
		return FailCheck("compute X: " + err.Error())
	}
	mr, err := f.mergeAt(ctx, client, stale, f.b)
	if err != nil {
		return FailCheck("the stale cross-link merging b: " + err.Error())
	}
	if mr.Status != "merged" || mr.Version != want {
		storm, _ := crossLink(f.root, stale, f.b)
		why := ""
		if mr.Version == storm {
			why = " — that is {X0, b}, a cross-link of the two heads: the mint that storms"
		}
		return FailCheck(fmt.Sprintf("%q naming %s; want merged naming {root, sorted[a, b], derived: true} = %s%s", mr.Status, mr.Version, want, why))
	}
	if h, err := f.head(ctx, client); err != nil {
		return FailCheck(err.Error())
	} else if h != want {
		return FailCheck(fmt.Sprintf("head %s, want %s", h, want))
	}
	if err := f.under(ctx, client, map[string]hash.Hash{"a": f.a, "b0": f.b0, "b": f.b}); err != nil {
		return FailCheck(err.Error())
	}
	return PassCheck("a head {root, [a, b0]} merging b (b0 an ancestor of b) goes to {root, sorted[a, b]}, never {X0, b}; a, b0 and b are under it (REV-SAME-ROOT-STALE)")
}

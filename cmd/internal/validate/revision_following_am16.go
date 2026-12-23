package validate

// FOLLOWING Amendment 16's rows (§28.4; arch -17-d A-17d-1): `since` names
// what the caller holds, so it excludes by ancestry (§28.1); a version asked
// for in `frontier` is served even when it is behind `since` (§28.2); and
// checkout leaves a live write as it is (§28.3).
//
// Teeth at go (ext/revision, each red under its own tag and no other):
// mut_sinceatorbehind (REV-SINCE-BEHIND), mut_frontierskip
// (REV-FRONTIER-BEHIND-SINCE), mut_checkoutbind
// (REV-CHECKOUT-LEAVES-A-LIVE-WRITE).

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowRevSinceBehind          = "rev_since_behind_is_by_ancestry"
	rowRevFrontierBehindSince  = "rev_frontier_behind_since_is_served"
	rowRevCheckoutLeavesALive  = "rev_checkout_leaves_a_live_write"
	revAm16                    = "PROPOSAL-FOLLOWING-IS-FETCH-GOING-IN-IS-MERGE-AND-TWO-PEERS-MERGING-ONE-PAIR-OF-HEADS-MAKE-ONE-VERSION Amendment 16"
	revSinceBehindDecl         = "EXTENSION-REVISION 4.0 §4.4.6, §11.2a (restated; from " + revAm16 + " section 28.1), its row REV-SINCE-BEHIND: the responder's head W is a commit on the cross-link X = {A, B}; the caller holds M, a commit on X2 = {A, B, C}, and fetches with since [M]: X is returned with W, and no ancestor of M is. A frontier page at X under the same since returns X"
	revFrontierBehindSinceDecl = "EXTENSION-REVISION 4.0 §4.4.6, §11.2a (from " + revAm16 + " section 28.2), its row REV-FRONTIER-BEHIND-SINCE: a caller fetches with since [M] and frontier [Q], Q a strict ancestor of M: Q is returned, and no ancestor of Q is"
	revCheckoutLeavesALiveDecl = "EXTENSION-REVISION §4.4.12, §4.4.4 invariant (2), as amended by " + revAm16 + " (sections 28.3, 28.4), its row REV-CHECKOUT-LEAVES-A-LIVE-WRITE: the committed head binds e1 at p, the target binds e2, and an uncommitted put has bound e3: after checkout the live tree binds e3 at p, and the next version records it. Control: a path with no live write is the target's"
)

func declareRevAm16Rows(r *CheckRunner) {
	r.Declare(rowRevSinceBehind, revSinceBehindDecl)
	r.Declare(rowRevFrontierBehindSince, revFrontierBehindSinceDecl)
	r.Declare(rowRevCheckoutLeavesALive, revCheckoutLeavesALiveDecl)
}

func addRevAm16Rows(ctx context.Context, client *PeerClient, r *CheckRunner) {
	var fx *sinceBehindFixture
	var fxOut CheckOutcome
	built := false
	fixture := func() (*sinceBehindFixture, CheckOutcome) {
		if !built {
			built = true
			fx, fxOut = buildSinceBehind(ctx, client)
		}
		return fx, fxOut
	}
	r.Run(rowRevSinceBehind, func() CheckOutcome {
		f, out := fixture()
		if f == nil {
			return out
		}
		return revSinceBehind(ctx, client, f)
	})
	r.Run(rowRevFrontierBehindSince, func() CheckOutcome {
		f, out := fixture()
		if f == nil {
			return out
		}
		return revFrontierBehindSince(ctx, client, f)
	})
	r.Run(rowRevCheckoutLeavesALive, func() CheckOutcome { return revCheckoutLeavesALive(ctx, client) })
}

// sinceBehindFixture is §28.4's history at the target: base; A, B and C,
// content versions with one root, each by its own history from base (b1
// under B, c1 under C); X = {A, B} and X2 = {A, B, C}; the head W, a commit
// on X; and M, a commit on X2, which the target holds under its remote
// pointer, so it is a version of the prefix's history and a `since` member
// the target can place (§3: remote pointers are references of the history).
type sinceBehindFixture struct {
	prefix                             string
	base, A, B, C, b1, c1, X, X2, W, M hash.Hash
	names                              map[hash.Hash]string
}

func buildSinceBehind(ctx context.Context, client *PeerClient) (*sinceBehindFixture, CheckOutcome) {
	d := newScriptedDAG()
	sr := d.remote(nil)
	var f *sinceBehindFixture
	out := remoteSession(client, sr, func(remote string) CheckOutcome {
		z, a, b := d.leaf("z"), d.leaf("a"), d.leaf("b")
		one := map[string]entity.Entity{"z": z, "a": a, "b": b}
		with := func(k string) map[string]entity.Entity {
			m := map[string]entity.Entity{k: d.leaf(k)}
			for p, e := range one {
				m[p] = e
			}
			return m
		}
		x := &sinceBehindFixture{prefix: revisionTestPrefix("since-behind")}
		var err error
		step := func(dst *hash.Hash, files map[string]entity.Entity, parents ...hash.Hash) {
			if err == nil {
				*dst, err = d.version(files, parents...)
			}
		}
		step(&x.base, map[string]entity.Entity{"z": z})
		step(&x.A, one, x.base)
		step(&x.b1, map[string]entity.Entity{"z": z, "b": b}, x.base)
		step(&x.B, one, x.b1)
		step(&x.c1, map[string]entity.Entity{"z": z, "a": a}, x.base)
		step(&x.C, one, x.c1)
		step(&x.X, one, x.A, x.B)
		step(&x.X2, one, x.A, x.B, x.C)
		step(&x.W, with("w"), x.X)
		step(&x.M, with("m"), x.X2)
		if err != nil {
			return FailCheck("REV-SINCE-BEHIND fixture: " + err.Error())
		}
		x.names = map[hash.Hash]string{x.base: "base", x.A: "A", x.B: "B", x.C: "C", x.b1: "b1", x.c1: "c1", x.X: "X", x.X2: "X2", x.W: "W", x.M: "M"}
		// The target takes W (a first sync: a fast-forward), then fetches M.
		d.head = x.W
		d.refresh(sr)
		resp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: x.prefix, Remote: remote})
		if err != nil {
			return FailCheck("REV-SINCE-BEHIND fixture: pull W: " + err.Error())
		}
		if len(sr.Asked()) == 0 {
			return notReached("REV-SINCE-BEHIND", resp)
		}
		if _, err := revMergeResult(resp); err != nil {
			return FailCheck("REV-SINCE-BEHIND fixture: the first pull (a first sync to W, over the cross-link X) " + err.Error())
		}
		if h, err := revHead(ctx, client, x.prefix); err != nil || h != x.W {
			return FailCheck(fmt.Sprintf("REV-SINCE-BEHIND fixture: after the first pull the head is %s (%v), want W %s", h, err, x.W))
		}
		d.head = x.M
		d.refresh(sr)
		resp, err = revCall(ctx, client, "fetch", types.RevisionFetchParamsData{Prefix: x.prefix, Remote: remote})
		if err != nil {
			return FailCheck("REV-SINCE-BEHIND fixture: fetch M: " + err.Error())
		}
		if resp.Status != 200 {
			return FailCheck(fmt.Sprintf("REV-SINCE-BEHIND fixture: the client-mode fetch of M answered %d %s", resp.Status, revisionErrorCode(resp)))
		}
		if ptr, ok, err := revRemotePointer(ctx, client, x.prefix, remote); err != nil || !ok || ptr != x.M {
			return FailCheck(fmt.Sprintf("REV-SINCE-BEHIND fixture: after fetching M the remote pointer is %s (held %v, %v), want M %s", ptr, ok, err, x.M))
		}
		f = x
		return PassCheck("")
	})
	if f == nil {
		return nil, out
	}
	return f, out
}

func (f *sinceBehindFixture) named(vs []hash.Hash) string {
	var out []string
	for _, v := range vs {
		if n, ok := f.names[v]; ok {
			out = append(out, n)
		} else {
			out = append(out, v.String())
		}
	}
	return fmt.Sprint(out)
}

// fetch is the target's fetch as a responder.
func (f *sinceBehindFixture) fetch(ctx context.Context, client *PeerClient, since, frontier []hash.Hash) ([]hash.Hash, string) {
	resp, err := revCall(ctx, client, "fetch", types.RevisionFetchParamsData{Prefix: f.prefix, Since: types.SinceList(since), Frontier: frontier})
	if err != nil {
		return nil, err.Error()
	}
	if resp.Status != 200 {
		return nil, fmt.Sprintf("answered %d %s", resp.Status, revisionErrorCode(resp))
	}
	var fr types.RevisionFetchResultData
	if _, err := decodeRevisionResult(resp, &fr); err != nil {
		return nil, "decode: " + err.Error()
	}
	return fr.Versions, ""
}

func revSinceBehind(ctx context.Context, client *PeerClient, f *sinceBehindFixture) CheckOutcome {
	const row = "REV-SINCE-BEHIND"
	got, bad := f.fetch(ctx, client, []hash.Hash{f.M}, nil)
	if bad != "" {
		return FailCheck(fmt.Sprintf("%s FAIL: fetch since [M] %s; want 200", row, bad))
	}
	if !sameHashSet(got, []hash.Hash{f.W, f.X}) {
		return FailCheck(fmt.Sprintf("%s FAIL: the head W is a commit on X = {A, B}; fetch since [M], M a commit on X2 = {A, B, C}, returned %s; want W and X: X is no ancestor of M, so the caller does not hold it, and every ancestor of M is behind since (FOLLOWING section 28.1). X withheld is since read by at or behind", row, f.named(got)))
	}
	got, bad = f.fetch(ctx, client, []hash.Hash{f.M}, []hash.Hash{f.X})
	if bad != "" {
		return FailCheck(fmt.Sprintf("%s FAIL: fetch since [M] frontier [X] %s; want 200", row, bad))
	}
	if !sameHashSet(got, []hash.Hash{f.X}) {
		return FailCheck(fmt.Sprintf("%s FAIL: fetch since [M] frontier [X] returned %s; want X alone (A and B are behind M)", row, f.named(got)))
	}
	return PassCheck("fetch since [M] returns W and the cross-link X = {A, B} under it, and no ancestor of M; a frontier page at X under the same since returns X")
}

func revFrontierBehindSince(ctx context.Context, client *PeerClient, f *sinceBehindFixture) CheckOutcome {
	const row = "REV-FRONTIER-BEHIND-SINCE"
	got, bad := f.fetch(ctx, client, []hash.Hash{f.M}, []hash.Hash{f.X2})
	if bad != "" {
		return FailCheck(fmt.Sprintf("%s FAIL: fetch since [M] frontier [X2] %s; want 200: X2 is a version of the prefix's history", row, bad))
	}
	if !sameHashSet(got, []hash.Hash{f.X2}) {
		return FailCheck(fmt.Sprintf("%s FAIL: fetch since [M] frontier [X2], X2 M's parent, returned %s; want X2 alone: a version listed in frontier is returned even when it is behind since, and the walk from it stops at since (FOLLOWING section 28.2)", row, f.named(got)))
	}
	return PassCheck("fetch since [M] frontier [X2], X2 a strict ancestor of M, returns X2 and no ancestor of it")
}

func revCheckoutLeavesALive(ctx context.Context, client *PeerClient) CheckOutcome {
	const row = "REV-CHECKOUT-LEAVES-A-LIVE-WRITE"
	pfx := revisionTestPrefix("checkout-live")
	d := newD2Run()
	doc := func(v string) entity.Entity {
		return mustCreateEntity("test/revision-checkout-live-doc", map[string]string{"v": v, "nonce": d.nonce})
	}
	e1, e2, e3, q1, q2 := doc("e1"), doc("e2"), doc("e3"), doc("q1"), doc("q2")
	put := func(path string, e entity.Entity) error {
		if _, err := client.TreePut(ctx, pfx+path, e); err != nil {
			return fmt.Errorf("put %s: %w", path, err)
		}
		return nil
	}
	at := func(path string) (hash.Hash, error) {
		e, _, err := client.TreeGet(ctx, pfx+path)
		if err != nil {
			return hash.Hash{}, err
		}
		return e.ContentHash, nil
	}
	checkout := func(v hash.Hash) error {
		resp, err := checkoutKeeping(ctx, client, types.RevisionCheckoutParamsData{Prefix: pfx, Version: v})
		if err != nil {
			return err
		}
		if resp.Status != 200 {
			return fmt.Errorf("answered %d %s", resp.Status, revisionErrorCode(resp))
		}
		return nil
	}
	if err := put("p", e2); err != nil {
		return FailCheck(row + " fixture: " + err.Error())
	}
	if err := put("q", q2); err != nil {
		return FailCheck(row + " fixture: " + err.Error())
	}
	target, err := revCommit(ctx, client, pfx)
	if err != nil {
		return FailCheck(row + " fixture: " + err.Error())
	}
	if err := put("p", e1); err != nil {
		return FailCheck(row + " fixture: " + err.Error())
	}
	if err := put("q", q1); err != nil {
		return FailCheck(row + " fixture: " + err.Error())
	}
	if _, err := revCommit(ctx, client, pfx); err != nil {
		return FailCheck(row + " fixture: " + err.Error())
	}
	if err := put("p", e3); err != nil {
		return FailCheck(row + " fixture: " + err.Error())
	}
	if err := checkout(target); err != nil {
		return FailCheck(fmt.Sprintf("%s FAIL: checkout with an uncommitted change at p %v; checkout MUST NOT refuse because the tree holds uncommitted changes (FOLLOWING section 28.3)", row, err))
	}
	if got, err := at("p"); err != nil || got != e3.ContentHash {
		return FailCheck(fmt.Sprintf("%s FAIL: the head binds e1 at p, the target e2, and an uncommitted put bound e3; after checkout p is %s (%v), want e3 %s (e2 is %s): a path whose live value is not the committed head's is a live write, and checkout leaves it as it is (FOLLOWING section 28.3)", row, got, err, e3.ContentHash, e2.ContentHash))
	}
	if got, err := at("q"); err != nil || got != q2.ContentHash {
		return FailCheck(fmt.Sprintf("%s control FAIL: q, with no live write, is %s (%v) after checkout; want the target's q2 %s", row, got, err, q2.ContentHash))
	}
	next, err := revCommit(ctx, client, pfx)
	if err != nil {
		return FailCheck(fmt.Sprintf("%s FAIL: the commit after checkout: %v; want the next version, recording e3", row, err))
	}
	// The next version records e3: away to the target (no live write now,
	// so p is e2), and back to it.
	if err := checkout(target); err != nil {
		return FailCheck(fmt.Sprintf("%s fixture: checkout of the target again: %v", row, err))
	}
	if got, err := at("p"); err != nil || got != e2.ContentHash {
		return FailCheck(fmt.Sprintf("%s control FAIL: with no live write, checkout of the target binds p to %s (%v); want e2 %s", row, got, err, e2.ContentHash))
	}
	if err := checkout(next); err != nil {
		return FailCheck(fmt.Sprintf("%s fixture: checkout of the next version: %v", row, err))
	}
	if got, err := at("p"); err != nil || got != e3.ContentHash {
		return FailCheck(fmt.Sprintf("%s FAIL: the version committed after checkout binds p to %s (%v); want the live write e3 %s: the next version records it", row, got, err, e3.ContentHash))
	}
	return PassCheck("the head binds e1 at p, the target e2, and an uncommitted put e3: after checkout p is e3 and a path with no live write is the target's; the next version records e3")
}

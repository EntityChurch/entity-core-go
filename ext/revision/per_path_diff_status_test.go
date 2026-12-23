package revision

// A-67 §15.3 (arch -22-a §2 G-21b-9, -L Amendment 3 item 6 and Amendment 5
// item 2) at diff and status: within an admitted history they answer per
// path — a path the caller cannot `get` does not appear in added, removed,
// changed or unchanged — and the history-readability refusal covers every
// operation that reads a history's references or walks from them.

import (
	"bytes"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// privateDiffRig is a local history of data/ with two versions whose change
// set spans data/private/ (excluded from noPrivateCap's `get`) and the rest.
type privateDiffRig struct {
	h                                   *Handler
	hctx                                *handler.HandlerContext
	v0, v1                              hash.Hash
	privOld, privNew, privAdd, privGone hash.Hash
	privSame                            hash.Hash
}

func newPrivateDiffRig(t *testing.T) *privateDiffRig {
	t.Helper()
	r := &privateDiffRig{h: NewHandler(), hctx: newTestContext()}
	r.privOld = storeEntity(t, r.hctx, "data/private/changed", "test/document", map[string]string{"c": "private old"})
	r.privGone = storeEntity(t, r.hctx, "data/private/gone", "test/document", map[string]string{"c": "private gone"})
	r.privSame = storeEntity(t, r.hctx, "data/private/same", "test/document", map[string]string{"c": "private same"})
	storeEntity(t, r.hctx, "data/pub/changed", "test/document", map[string]string{"c": "pub old"})
	storeEntity(t, r.hctx, "data/pub/gone", "test/document", map[string]string{"c": "pub gone"})
	storeEntity(t, r.hctx, "data/pub/same", "test/document", map[string]string{"c": "pub same"})
	r.v0 = r.commit(t)
	r.privNew = storeEntity(t, r.hctx, "data/private/changed", "test/document", map[string]string{"c": "private new"})
	r.privAdd = storeEntity(t, r.hctx, "data/private/added", "test/document", map[string]string{"c": "private added"})
	r.hctx.LocationIndex.Remove("data/private/gone")
	storeEntity(t, r.hctx, "data/pub/changed", "test/document", map[string]string{"c": "pub new"})
	storeEntity(t, r.hctx, "data/pub/added", "test/document", map[string]string{"c": "pub added"})
	r.hctx.LocationIndex.Remove("data/pub/gone")
	r.v1 = r.commit(t)
	return r
}

func (r *privateDiffRig) commit(t *testing.T) hash.Hash {
	t.Helper()
	resp := r.do(t, entity.Entity{}, "commit", types.RevisionCommitParamsData{Prefix: "data/"})
	if resp.Status != 200 {
		t.Fatalf("commit: %d", resp.Status)
	}
	res, err := types.RevisionCommitResultDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	return res.Version
}

func (r *privateDiffRig) do(t *testing.T, cap entity.Entity, op string, params any) *handler.Response {
	t.Helper()
	r.hctx.CallerCapability = cap
	defer func() { r.hctx.CallerCapability = entity.Entity{} }()
	resp, err := r.h.Handle(t.Context(), makeRequest(t, r.hctx, op, params))
	if err != nil {
		t.Fatalf("%s: %v", op, err)
	}
	return resp
}

func (r *privateDiffRig) diff(t *testing.T, cap entity.Entity, base, target hash.Hash) (types.DiffData, *handler.Response) {
	t.Helper()
	resp := r.do(t, cap, "diff", types.RevisionDiffParamsData{Prefix: "data/", Base: base, Target: target})
	if resp.Status != 200 {
		t.Fatalf("diff: %d %s", resp.Status, errCode(t, resp))
	}
	d, err := types.DiffDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	return d, resp
}

func privateKeys(d types.DiffData) []string {
	var out []string
	for k := range d.Added {
		if strings.Contains(k, "private/") {
			out = append(out, "added:"+k)
		}
	}
	for k := range d.Removed {
		if strings.Contains(k, "private/") {
			out = append(out, "removed:"+k)
		}
	}
	for k := range d.Changed {
		if strings.Contains(k, "private/") {
			out = append(out, "changed:"+k)
		}
	}
	return out
}

// TestDiff_AnswersPerPath — a caller whose `get` includes data/* and
// excludes data/private/* sees no path, and no hash, under data/private/ in
// added, removed or changed, and unchanged counts only what it may read. The
// full-prefix reader sees the whole diff (control).
func TestDiff_AnswersPerPath(t *testing.T) {
	r := newPrivateDiffRig(t)

	full, _ := r.diff(t, fullDataCap(t), r.v0, r.v1)
	// private/gone is a deletion marker in v1's trie, so it is "changed".
	if len(privateKeys(full)) != 3 || full.Unchanged != 2 {
		t.Fatalf("control: full reader's diff: private entries %v, unchanged %d; want 3 and 2", privateKeys(full), full.Unchanged)
	}

	d, resp := r.diff(t, noPrivateCap(t), r.v0, r.v1)
	if pk := privateKeys(d); len(pk) != 0 {
		t.Errorf("diff disclosed paths the caller may not get: %v", pk)
	}
	// Every readable entry of the full diff is still answered.
	for k := range full.Added {
		if _, ok := d.Added[k]; !ok && !strings.Contains(k, "private/") {
			t.Errorf("diff withheld readable added path %s", k)
		}
	}
	for k := range full.Removed {
		if _, ok := d.Removed[k]; !ok && !strings.Contains(k, "private/") {
			t.Errorf("diff withheld readable removed path %s", k)
		}
	}
	for k := range full.Changed {
		if _, ok := d.Changed[k]; !ok && !strings.Contains(k, "private/") {
			t.Errorf("diff withheld readable changed path %s", k)
		}
	}
	if len(d.Added)+len(d.Removed)+len(d.Changed) == 0 {
		t.Error("control: the readable diff is empty")
	}
	if d.Unchanged != 1 {
		t.Errorf("unchanged = %d, want 1 (data/pub/same only; data/private/same is not the caller's to count)", d.Unchanged)
	}
	for _, h := range []hash.Hash{r.privOld, r.privNew, r.privAdd, r.privGone, r.privSame} {
		if bytes.Contains(resp.Result.Data, h.Bytes()) {
			t.Error("diff carried the hash of an entity bound under data/private/")
		}
	}
}

// TestDiff_AnEmptiedReadableSetIs200 — a diff whose every change is under a
// path the caller may not get answers 200 with what it may read: nothing
// changed, no withheld count (A-67 §15.8).
func TestDiff_AnEmptiedReadableSetIs200(t *testing.T) {
	r := newPrivateDiffRig(t)
	storeEntity(t, r.hctx, "data/private/changed", "test/document", map[string]string{"c": "private newer"})
	v2 := r.commit(t)
	d, _ := r.diff(t, noPrivateCap(t), r.v1, v2)
	if len(d.Added)+len(d.Removed)+len(d.Changed) != 0 {
		t.Errorf("diff of a private-only change: %+v, want nothing", d)
	}
	full, _ := r.diff(t, fullDataCap(t), r.v1, v2)
	if len(full.Changed) != 1 {
		t.Fatalf("control: full reader sees %d changed, want 1", len(full.Changed))
	}
}

// TestStatus_AnswersPerPath — status's pending count, its keep-both paths and
// its conflict count are per path: what is under data/private/ is not the
// caller's to see. 4.0 §2.5: the conflicts are the live tree's records under
// data/.conflicts/, counted where the caller may read the path they name.
func TestStatus_AnswersPerPath(t *testing.T) {
	r := newPrivateDiffRig(t)
	// Uncommitted: one private edit, one public edit.
	storeEntity(t, r.hctx, "data/private/changed", "test/document", map[string]string{"c": "private pending"})
	storeEntity(t, r.hctx, "data/pub/pending", "test/document", map[string]string{"c": "pub pending"})
	// A keep-both sidecar and a conflict on each side.
	storeEntity(t, r.hctx, "data/private/k.keep-both-abcd", "test/document", map[string]string{"c": "private sidecar"})
	storeEntity(t, r.hctx, "data/pub/k.keep-both-abcd", "test/document", map[string]string{"c": "pub sidecar"})
	storeEntity(t, r.hctx, "data/"+conflictsDir+"private/changed", "test/document", map[string]string{"c": "private conflict"})
	storeEntity(t, r.hctx, "data/"+conflictsDir+"pub/changed", "test/document", map[string]string{"c": "pub conflict"})

	status := func(cap entity.Entity) types.RevisionStatusData {
		resp := r.do(t, cap, "status", types.RevisionStatusParamsData{Prefix: "data/"})
		if resp.Status != 200 {
			t.Fatalf("status: %d %s", resp.Status, errCode(t, resp))
		}
		s, err := types.RevisionStatusDataFromEntity(resp.Result)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	full := status(fullDataCap(t))
	// Pending, to the full reader: private/changed, pub/pending, the two
	// sidecars, the two deletion markers v1's trie binds (pub/gone,
	// private/gone) that the live index does not, and the two records head
	// does not bind.
	if full.Pending != 8 || len(full.KeepBothPaths) != 2 || full.Conflicts != 2 {
		t.Fatalf("control: full reader's status: pending %d, keep-both %v, conflicts %d; want 8, 2, 2", full.Pending, full.KeepBothPaths, full.Conflicts)
	}
	s := status(noPrivateCap(t))
	if s.Pending != 5 {
		t.Errorf("pending = %d, want 5 (pub/pending, its sidecar, pub/gone and the two records, which sit under data/.conflicts/; data/private/ is not the caller's to count)", s.Pending)
	}
	for _, p := range s.KeepBothPaths {
		if strings.Contains(p, "private/") {
			t.Errorf("status disclosed a keep-both path the caller may not get: %s", p)
		}
	}
	if len(s.KeepBothPaths) != 1 {
		t.Errorf("keep-both paths = %v, want the readable one only", s.KeepBothPaths)
	}
	if s.Conflicts != 1 {
		t.Errorf("conflicts = %d, want 1 (the readable one only)", s.Conflicts)
	}
}

// TestHistoryRefusal_EveryReferenceReaderNeedsGetOnThePrefix — A-67 §15.3:
// the refusal covers diff, find-ancestor, status and branch and tag list too,
// 403 capability_denied by the capability alone; a reader of the prefix is
// served.
func TestHistoryRefusal_EveryReferenceReaderNeedsGetOnThePrefix(t *testing.T) {
	for _, tc := range []struct {
		op     string
		params func(r *revRig) any
	}{
		{"diff", func(r *revRig) any {
			return types.RevisionDiffParamsData{Prefix: "test/", Base: r.vMine, Target: r.vMine}
		}},
		{"find-ancestor", func(r *revRig) any {
			return types.RevisionAncestorParamsData{Prefix: "test/", VersionA: r.vMine, VersionB: r.vMine}
		}},
		{"status", func(*revRig) any { return types.RevisionStatusParamsData{Prefix: "test/"} }},
		{"branch", func(*revRig) any { return types.RevisionBranchParamsData{Prefix: "test/", Action: "list"} }},
		{"tag", func(*revRig) any { return types.RevisionTagParamsData{Prefix: "test/", Action: "list"} }},
	} {
		r := newRevRig(t) // REVISION operations on test/*, no get
		resp := r.do(t, tc.op, tc.params(r))
		if resp.Status != 403 || errCode(t, resp) != "capability_denied" {
			t.Errorf("%s without get on test/: %d %s, want 403 capability_denied", tc.op, resp.Status, errCode(t, resp))
		}
		r.hctx.CallerCapability = readerCap(t)
		if resp := r.do(t, tc.op, tc.params(r)); resp.Status != 200 {
			t.Errorf("%s by a reader of test/: %d %s, want 200", tc.op, resp.Status, errCode(t, resp))
		}
	}
}

package revision

// A-67 DRAFT 3 / core -L Amendment 2 at EXTENSION-REVISION, built: a version
// hash the caller names is admitted only if supplied in the operation, or
// reachable from a reference of the named prefix's history (head, branches,
// tags, remote-tracking references) while the principal may read that prefix
// (admitVersion, admit.go). The rig is §7's: prefix other/ is versioned and
// holds other/secret; the caller's capability reaches system/revision on
// test/* only. Each row names a version (or entity) of other/ while operating
// on test/ and compares the answer with the same request naming a hash the
// peer does not hold: identical, and nothing of other/ bound or disclosed.
// The rows still open stay in hole_a67_test.go under -tags holes.

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

type revRig struct {
	h       *Handler
	hctx    *handler.HandlerContext
	secret  hash.Hash // bound at other/secret
	vOther1 hash.Hash // other/'s first version
	vOther  hash.Hash // other/'s head (child of vOther1)
	rootOth hash.Hash // vOther's trie root
	vMine   hash.Hash // test/'s head
	absent  hash.Hash // never stored
	absent2 hash.Hash
}

func newRevRig(t *testing.T) *revRig {
	t.Helper()
	r := &revRig{h: NewHandler(), hctx: newTestContext()}
	commit := func(prefix string) hash.Hash {
		resp, err := r.h.Handle(context.Background(), makeRequest(t, r.hctx, "commit", types.RevisionCommitParamsData{Prefix: prefix}))
		if err != nil || resp.Status != 200 {
			t.Fatalf("commit %s: %v / %+v", prefix, err, resp)
		}
		res, err := types.RevisionCommitResultDataFromEntity(resp.Result)
		if err != nil {
			t.Fatal(err)
		}
		return res.Version
	}
	storeEntity(t, r.hctx, "other/first", "test/document", map[string]string{"c": "first"})
	r.vOther1 = commit("other/")
	r.secret = storeEntity(t, r.hctx, "other/secret", "test/document", map[string]string{"c": "secret, never sent to the caller"})
	r.vOther = commit("other/")
	if v, ok := loadVersion(r.hctx, r.vOther); ok {
		r.rootOth = v.Root
	}
	storeEntity(t, r.hctx, "test/mine", "test/document", map[string]string{"c": "the caller's own"})
	r.vMine = commit("test/")
	for i, p := range []*hash.Hash{&r.absent, &r.absent2} {
		e, _ := entity.NewEntity("test/document", cbor.RawMessage{0x61, byte('a' + i)})
		*p = e.ContentHash
	}

	capEnt, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"test/*"}},
	}}, CreatedAt: 1000}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	r.hctx.CallerCapability = capEnt

	// Control: the caller may not read other/'s history.
	if resp := r.do(t, "log", types.RevisionLogParamsData{Prefix: "other/"}); resp.Status != 403 {
		t.Fatalf("control: log on other/ must be 403 to a test/*-only caller, got %d", resp.Status)
	}
	// -L Amendment 5 item 2: the history is readable only with `get` on the
	// prefix itself. This caller holds REVISION's operations and no `get`, so
	// even test/'s log is refused; a reader of test/ is served.
	if resp := r.do(t, "log", types.RevisionLogParamsData{Prefix: "test/"}); resp.Status != 403 {
		t.Fatalf("control: log on test/ must be 403 to a caller without get on test/, got %d", resp.Status)
	}
	r.hctx.CallerCapability = readerCap(t)
	if resp := r.do(t, "log", types.RevisionLogParamsData{Prefix: "test/"}); resp.Status != 200 {
		t.Fatalf("control: log on test/ must be 200 to a reader of test/, got %d", resp.Status)
	}
	r.hctx.CallerCapability = capEnt
	return r
}

func (r *revRig) do(t *testing.T, op string, params any) *handler.Response {
	t.Helper()
	resp, err := r.h.Handle(context.Background(), makeRequest(t, r.hctx, op, params))
	if err != nil {
		t.Fatalf("%s: %v", op, err)
	}
	return resp
}

func carries(resp *handler.Response, h hash.Hash) bool {
	if _, ok := resp.Included[h]; ok {
		return true
	}
	return bytes.Contains(resp.Result.Data, h.Bytes())
}

// revShape is status, code, message (with the named hash normalized), whether
// the response echoes the named hash, and how many entities it carries.
func revShape(resp *handler.Response, named hash.Hash) string {
	code, msg := "", ""
	if resp.Result.Type == types.TypeError {
		if ed, err := types.ErrorDataFromEntity(resp.Result); err == nil {
			code, msg = ed.Code, strings.ReplaceAll(ed.Message, named.String(), "<H>")
		}
	}
	return fmt.Sprintf("%d|%s|%s|echo=%v|included=%d", resp.Status, code, msg, carries(resp, named), len(resp.Included))
}

// same asserts held and notHeld answer identically, and that held discloses
// nothing of other/ beyond what the request itself named.
func (r *revRig) same(t *testing.T, held *handler.Response, heldName hash.Hash, notHeld *handler.Response, notHeldName hash.Hash) {
	t.Helper()
	if a, b := revShape(held, heldName), revShape(notHeld, notHeldName); a != b {
		t.Errorf("held-but-unreadable answers %q, not-held answers %q: they must be identical", a, b)
	}
	for name, h := range map[string]hash.Hash{"other/secret": r.secret, "other/'s trie root": r.rootOth, "other/'s head": r.vOther, "other/'s first version": r.vOther1} {
		if h != heldName && carries(held, h) {
			t.Errorf("the response discloses %s to a caller who may not read other/", name)
		}
	}
}

func (r *revRig) notBound(t *testing.T, path string) {
	t.Helper()
	if got, ok := r.hctx.LocationIndex.Get(path); ok && got == r.secret {
		t.Errorf("other/secret's entity is now bound at %s, where the caller can read it", path)
	}
}

// TestHoleA67_RevisionCheckoutForeignVersion — §4.4.12 checkout (A-67 §1 row
// "REVISION … checkout"). The hole: the version is admitted because it is
// held (Store.Has + loadVersion) and its trie is bound under the caller's
// prefix, importing other/secret into test/. The fix: a version is admitted
// only if it is in this prefix's DAG and the caller may read the prefix's
// history (or was supplied); otherwise 404 as for a version not held.
func TestHoleA67_RevisionCheckoutForeignVersion(t *testing.T) {
	r := newRevRig(t)
	notHeld := r.do(t, "checkout", types.RevisionCheckoutParamsData{Prefix: "test/", Version: r.absent})
	held := r.do(t, "checkout", types.RevisionCheckoutParamsData{Prefix: "test/", Version: r.vOther})
	r.notBound(t, "test/secret")
	r.same(t, held, r.vOther, notHeld, r.absent)
}

// TestHoleA67_RevisionFindAncestorForeignVersions — §4.4.10 find-ancestor
// (A-67 §12.2 G-20a-3, kept by §13.1: a required prefix). The hole: no prefix
// and no path check; any caller learned the common ancestor of any two held
// versions. Built: both versions are admitted in the named prefix's history;
// two versions of other/ named on test/ — by a principal that reads test/ —
// answer exactly as two versions not held. Control: test/'s own head answers.
func TestHoleA67_RevisionFindAncestorForeignVersions(t *testing.T) {
	r := newRevRig(t)
	r.hctx.CallerCapability = readerCap(t)
	own := r.do(t, "find-ancestor", types.RevisionAncestorParamsData{Prefix: "test/", VersionA: r.vMine, VersionB: r.vMine})
	if own.Status != 200 || !carries(own, r.vMine) {
		t.Fatalf("control: find-ancestor of test/'s own head with itself: %d, carries=%v", own.Status, carries(own, r.vMine))
	}
	notHeld := r.do(t, "find-ancestor", types.RevisionAncestorParamsData{Prefix: "test/", VersionA: r.absent, VersionB: r.absent2})
	held := r.do(t, "find-ancestor", types.RevisionAncestorParamsData{Prefix: "test/", VersionA: r.vOther1, VersionB: r.vOther})
	if carries(held, r.vOther1) {
		t.Error("find-ancestor answered the common ancestor of two versions of a history the caller may not read")
	}
	if a, b := revShape(held, r.vOther1), revShape(notHeld, r.absent); a != b {
		t.Errorf("held versions answer %q, versions not held answer %q: they must be identical", a, b)
	}
}

// TestA67_FindAncestorRequiresPrefix — §13.3: find-ancestor with no prefix
// gets the answer a missing required field gets.
func TestA67_FindAncestorRequiresPrefix(t *testing.T) {
	r := newRevRig(t)
	r.hctx.CallerCapability = readerCap(t)
	resp := r.do(t, "find-ancestor", types.RevisionAncestorParamsData{VersionA: r.vMine, VersionB: r.vMine})
	if resp.Status != 400 || errCode(t, resp) != "invalid_params" {
		t.Errorf("find-ancestor without prefix: %d %s, want 400 invalid_params", resp.Status, errCode(t, resp))
	}
	if carries(resp, r.vMine) {
		t.Error("find-ancestor without prefix answered an ancestor")
	}
}

// TestHoleA67_RevisionMergeForeignVersion — §4.4.4 merge by remote_version (A-67
// §1). The hole: remote_version is loaded from the store and fast-forwarded or
// merged into test/, binding other/'s leaves. The fix: admitted as checkout's
// version is; otherwise 404 as for a version not held, nothing bound.
func TestHoleA67_RevisionMergeForeignVersion(t *testing.T) {
	r := newRevRig(t)
	notHeld := r.do(t, "merge", types.RevisionMergeParamsData{Prefix: "test/", RemoteVersion: r.absent})
	held := r.do(t, "merge", types.RevisionMergeParamsData{Prefix: "test/", RemoteVersion: r.vOther})
	r.notBound(t, "test/secret")
	r.same(t, held, r.vOther, notHeld, r.absent)
}

// TestHoleA67_RevisionCherryPickForeignVersion — §4.4.15 cherry-pick (A-67 §1;
// the parent ladder of §3). The hole: the version is loaded by hash and its
// change applied to test/. The fix: the version is admitted first, and an
// inadmissible one answers 404 as not held, before any parent-ladder answer.
func TestHoleA67_RevisionCherryPickForeignVersion(t *testing.T) {
	r := newRevRig(t)
	notHeld := r.do(t, "cherry-pick", types.RevisionCherryPickParamsData{Prefix: "test/", Version: r.absent})
	held := r.do(t, "cherry-pick", types.RevisionCherryPickParamsData{Prefix: "test/", Version: r.vOther})
	r.notBound(t, "test/secret")
	r.same(t, held, r.vOther, notHeld, r.absent)
}

// TestHoleA67_RevisionRevertForeignVersion — §4.4.16 revert (A-67 §1; §3 the
// parent ladder). As cherry-pick: a held foreign version must answer as one
// not held, not walk its parents (whose shape the ladder would disclose).
func TestHoleA67_RevisionRevertForeignVersion(t *testing.T) {
	r := newRevRig(t)
	notHeld := r.do(t, "revert", types.RevisionRevertParamsData{Prefix: "test/", Version: r.absent})
	held := r.do(t, "revert", types.RevisionRevertParamsData{Prefix: "test/", Version: r.vOther})
	r.notBound(t, "test/secret")
	r.same(t, held, r.vOther, notHeld, r.absent)
}

// TestHoleA67_RevisionBranchFromForeignVersion — §4.4.11 branch create `from`
// (A-67 §2, pointer writes with no check). The hole: Store.Has(from) is the
// only check, so test/'s branch points at other/'s version and a later
// checkout of it imports other/. The fix: `from` admitted only in test/'s DAG
// with history readable; otherwise 404 as not held, no pointer written.
func TestHoleA67_RevisionBranchFromForeignVersion(t *testing.T) {
	r := newRevRig(t)
	notHeld := r.do(t, "branch", types.RevisionBranchParamsData{Prefix: "test/", Action: "create", Name: "b0", From: r.absent})
	held := r.do(t, "branch", types.RevisionBranchParamsData{Prefix: "test/", Action: "create", Name: "b0", From: r.vOther})
	r.same(t, held, r.vOther, notHeld, r.absent)
	if got, ok := r.hctx.LocationIndex.Get(branchPathFor(r, "b0")); ok && got == r.vOther {
		t.Error("test/'s branch b0 now points at other/'s version")
	}
}

// TestHoleA67_RevisionTagForeignVersion — §4.4.13 tag create `version` (A-67
// §2). As branch: 404 as not held, no pointer written.
func TestHoleA67_RevisionTagForeignVersion(t *testing.T) {
	r := newRevRig(t)
	notHeld := r.do(t, "tag", types.RevisionTagParamsData{Prefix: "test/", Action: "create", Name: "t0", Version: r.absent})
	held := r.do(t, "tag", types.RevisionTagParamsData{Prefix: "test/", Action: "create", Name: "t0", Version: r.vOther})
	r.same(t, held, r.vOther, notHeld, r.absent)
}

// TestHoleA67_RevisionDiffForeignVersion — §4.4.14 diff (A-67 §3). The hole:
// both versions are loaded by hash and their tries diffed, so test/'s caller
// receives other/'s paths and leaf hashes (H(secret)). The fix: each version
// admitted as in §1; otherwise the not-found answer, identical.
func TestHoleA67_RevisionDiffForeignVersion(t *testing.T) {
	r := newRevRig(t)
	notHeld := r.do(t, "diff", types.RevisionDiffParamsData{Prefix: "test/", Base: r.vMine, Target: r.absent})
	held := r.do(t, "diff", types.RevisionDiffParamsData{Prefix: "test/", Base: r.vMine, Target: r.vOther})
	r.same(t, held, r.vOther, notHeld, r.absent)
}

// TestHoleA67_RevisionLogStartAtForeignVersion — §4.4.2 log `start_at` (A-67
// §3). The hole: the walk starts at start_at with no membership test, so a
// caller with log on test/ walks other/'s history and receives its version
// entries. The fix: start_at admitted only in test/'s DAG; otherwise answered
// as a start_at not held.
func TestHoleA67_RevisionLogStartAtForeignVersion(t *testing.T) {
	r := newRevRig(t)
	notHeld := r.do(t, "log", types.RevisionLogParamsData{Prefix: "test/", StartAt: r.absent})
	held := r.do(t, "log", types.RevisionLogParamsData{Prefix: "test/", StartAt: r.vOther})
	r.same(t, held, r.vOther, notHeld, r.absent)
}

// TestHoleA67_RevisionResolveForeignHash — §4.4.5 resolve (A-67 §1 row
// "resolve"). The hole: Store.Has(resolved) then bind at the conflict path, so
// a caller with resolve on test/ binds H(secret) at test/doc and reads it. The
// fix: resolved is admitted only if bound at the conflict's original or
// conflict path and the caller may get it (or supplied); otherwise 404
// resolved_not_found, as for a hash not held; nothing bound.
func TestHoleA67_RevisionResolveForeignHash(t *testing.T) {
	r := newRevRig(t)
	plantRecord(t, r, "doc", storeEntity(t, r.hctx, "test/doc", "test/document", map[string]string{"c": "shown"}))
	notHeld := r.do(t, "resolve", types.RevisionResolveParamsData{Prefix: "test/", Path: "doc", Resolved: &r.absent})
	if notHeld.Status != 404 {
		t.Fatalf("rig: resolve naming a hash not held must be 404, got %d", notHeld.Status)
	}
	held := r.do(t, "resolve", types.RevisionResolveParamsData{Prefix: "test/", Path: "doc", Resolved: &r.secret})
	r.notBound(t, "test/doc")
	r.same(t, held, r.secret, notHeld, r.absent)
}

// plantRecord binds, in test/'s live tree, a 4.0 record at .conflicts/{p}
// showing shown against one other write (§2.2), as a merge would transcribe.
func plantRecord(t *testing.T, r *revRig, p string, shown hash.Hash) {
	t.Helper()
	other := storeEntity(t, r.hctx, "test/elsewhere", "test/document", map[string]string{"c": "the other write"})
	rec, err := FrontierConflict{Path: p, Shown: shown, Frontier: []FrontierMember{
		{Version: r.vMine, Entity: shown}, {Version: r.vOther1, Entity: other},
	}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.hctx.Store.Put(rec); err != nil {
		t.Fatal(err)
	}
	if err := r.hctx.LocationIndex.Set("test/"+conflictsDir+p, rec.ContentHash); err != nil {
		t.Fatal(err)
	}
}

func branchPathFor(r *revRig, name string) string {
	return "system/revision/" + testPH(r.hctx, "test/") + "/branches/" + name
}

// --- The helper's own teeth: each arm of admitVersion / admitResolved is
// driven so that removing it turns a test red.

// readerCap is the rig caller's capability plus `system/tree` `get` on test/*,
// so the principal may read test/'s history.
func readerCap(t *testing.T) entity.Entity {
	t.Helper()
	capEnt, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"test/*"}},
	}, {
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
		Resources:  types.CapabilityScope{Include: []string{"test/*"}},
	}}, CreatedAt: 1001}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return capEnt
}

func (r *revRig) commit(t *testing.T, prefix string) hash.Hash {
	t.Helper()
	resp := r.do(t, "commit", types.RevisionCommitParamsData{Prefix: prefix})
	if resp.Status != 200 {
		t.Fatalf("commit %s: %d", prefix, resp.Status)
	}
	res, err := types.RevisionCommitResultDataFromEntity(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	return res.Version
}

func tagStatus(t *testing.T, r *revRig, name string, v hash.Hash) uint {
	t.Helper()
	return r.do(t, "tag", types.RevisionTagParamsData{Prefix: "test/", Action: "create", Name: name, Version: v}).Status
}

// TestA67_ReadableHistoryAdmitsItsOwnVersion — the readable arm: a principal
// that may `get` test/ names a version of test/'s history and is answered.
func TestA67_ReadableHistoryAdmitsItsOwnVersion(t *testing.T) {
	r := newRevRig(t)
	r.hctx.CallerCapability = readerCap(t)
	if got := tagStatus(t, r, "mine", r.vMine); got != 200 {
		t.Fatalf("tag of test/'s own head by a reader of test/: %d, want 200", got)
	}
}

// TestA67_UnreadableHistoryAdmitsNothing — the principal may run revision
// operations on test/ but not `get` it: even test/'s own head is answered as
// a version not held. Removing historyReadable turns this red.
func TestA67_UnreadableHistoryAdmitsNothing(t *testing.T) {
	r := newRevRig(t)
	notHeld := r.do(t, "tag", types.RevisionTagParamsData{Prefix: "test/", Action: "create", Name: "x", Version: r.absent})
	own := r.do(t, "tag", types.RevisionTagParamsData{Prefix: "test/", Action: "create", Name: "y", Version: r.vMine})
	if a, b := revShape(own, r.vMine), revShape(notHeld, r.absent); a != b {
		t.Errorf("own version without get on test/ answers %q, not held answers %q: must be identical", a, b)
	}
}

// TestA67_TagAndBranchAreAnchors — a version reachable only from a tag (or a
// branch) of test/ is in test/'s history; head alone is not the anchor.
func TestA67_TagAndBranchAreAnchors(t *testing.T) {
	for _, ref := range []string{"tags", "branches"} {
		t.Run(ref, func(t *testing.T) {
			r := newRevRig(t)
			r.hctx.CallerCapability = readerCap(t)
			ph := testPH(r.hctx, "test/")
			// Orphan vMine: head moves to a fresh root with no parent.
			r.hctx.LocationIndex.Remove(headPath(ph))
			storeEntity(t, r.hctx, "test/later", "test/document", map[string]string{"c": "later"})
			r.commit(t, "test/")
			if got := tagStatus(t, r, "unanchored", r.vMine); got != 404 {
				t.Fatalf("control: a version no reference reaches answers %d, want 404", got)
			}
			if err := r.hctx.LocationIndex.Set("system/revision/"+ph+"/"+ref+"/keep", r.vMine); err != nil {
				t.Fatal(err)
			}
			if got := tagStatus(t, r, "anchored", r.vMine); got != 200 {
				t.Fatalf("a version reached from %s/keep answers %d, want 200", ref, got)
			}
		})
	}
}

// TestA67_RemoteTrackingRefIsAnAnchor — remotes/* is an anchor (core -L
// Amendment 3 item 1; A-67 §13.1): a version reachable only from a
// remote-tracking reference is in the prefix's history. The reference here is
// a direct write, which is the administrative road (Amendment 3 item 3): it
// reaches what the handler's own write would.
func TestA67_RemoteTrackingRefIsAnAnchor(t *testing.T) {
	r := newRevRig(t)
	r.hctx.CallerCapability = readerCap(t)
	ph := testPH(r.hctx, "test/")
	r.hctx.LocationIndex.Remove(headPath(ph))
	storeEntity(t, r.hctx, "test/later", "test/document", map[string]string{"c": "later"})
	r.commit(t, "test/")
	if got := tagStatus(t, r, "unanchored", r.vMine); got != 404 {
		t.Fatalf("control: a version no reference reaches answers %d, want 404", got)
	}
	if err := r.hctx.LocationIndex.Set(remotePath(ph, testRemote), r.vMine); err != nil {
		t.Fatal(err)
	}
	if got := tagStatus(t, r, "anchored", r.vMine); got != 200 {
		t.Fatalf("a version reached from remotes/origin answers %d, want 200", got)
	}
}

// TestA67_WalkIsBounded — the walk loads at most admitWalkLimit versions and
// fails closed past it.
func TestA67_WalkIsBounded(t *testing.T) {
	r := newRevRig(t)
	r.hctx.CallerCapability = readerCap(t)
	storeEntity(t, r.hctx, "test/two", "test/document", map[string]string{"c": "2"})
	r.commit(t, "test/")
	storeEntity(t, r.hctx, "test/three", "test/document", map[string]string{"c": "3"})
	r.commit(t, "test/")
	defer func(n int) { admitWalkLimit = n }(admitWalkLimit)
	admitWalkLimit = 1
	if got := tagStatus(t, r, "deep", r.vMine); got != 404 {
		t.Errorf("a version two parents from every reference, walk bound 1: %d, want 404", got)
	}
	admitWalkLimit = 3
	if got := tagStatus(t, r, "deep", r.vMine); got != 200 {
		t.Errorf("the same version, walk bound 3: %d, want 200", got)
	}
}

// TestA67_ResolveNeedsGetOnTheBoundPath — resolved is bound at the original
// path, and is admitted only when the principal may `get` it. 4.0: the
// conflict is the record the live tree binds at .conflicts/doc (§4.4.5), not
// the retired peer-local store.
func TestA67_ResolveNeedsGetOnTheBoundPath(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reader bool
		want   uint
	}{{"without get", false, 404}, {"with get", true, 200}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRevRig(t)
			if tc.reader {
				r.hctx.CallerCapability = readerCap(t)
			}
			written := storeEntity(t, r.hctx, "test/doc", "test/document", map[string]string{"c": "the resolution"})
			plantRecord(t, r, "doc", written)
			resp := r.do(t, "resolve", types.RevisionResolveParamsData{Prefix: "test/", Path: "doc", Resolved: &written})
			if resp.Status != tc.want {
				t.Errorf("resolve by the hash bound at test/doc, %s: %d, want %d", tc.name, resp.Status, tc.want)
			}
		})
	}
}

// TestA67_DiffAdmitsEachVersion — diff admits base and target separately.
// The rig caller cannot read test/, so its diff row refuses at base whatever
// target is; here the principal reads test/, base is its own head, and the
// foreign version is named once as target and once as base.
func TestA67_DiffAdmitsEachVersion(t *testing.T) {
	r := newRevRig(t)
	r.hctx.CallerCapability = readerCap(t)
	if resp := r.do(t, "diff", types.RevisionDiffParamsData{Prefix: "test/", Base: r.vMine, Target: r.vMine}); resp.Status != 200 {
		t.Fatalf("control: diff of test/'s own head with itself: %d, want 200", resp.Status)
	}
	for _, tc := range []struct {
		name          string
		held, notHeld types.RevisionDiffParamsData
	}{
		{"target", types.RevisionDiffParamsData{Prefix: "test/", Base: r.vMine, Target: r.vOther}, types.RevisionDiffParamsData{Prefix: "test/", Base: r.vMine, Target: r.absent}},
		{"base", types.RevisionDiffParamsData{Prefix: "test/", Base: r.vOther, Target: r.vMine}, types.RevisionDiffParamsData{Prefix: "test/", Base: r.absent, Target: r.vMine}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r.same(t, r.do(t, "diff", tc.held), r.vOther, r.do(t, "diff", tc.notHeld), r.absent)
		})
	}
}

// TestHoleA67_RevisionFetchEntitiesCallerNamedSnapshot — §4.4.7 fetch-entities
// (A-67 §0's model, §11 Amendment 1 item 2). The hole: membership is checked
// against the caller's own `snapshot`, and the snapshot's own hash counts as
// a member before it is loaded, so snapshot=H(secret), hashes=[H(secret)]
// serves any held entity of any type. Built (A-67 §12.3, rootAdmitted): the
// snapshot must be the root of a version reachable from a reference of this
// prefix's history; otherwise 404 snapshot_not_found, as for a snapshot not
// held (A-67 §14.1, one answer for not held).
func TestHoleA67_RevisionFetchEntitiesCallerNamedSnapshot(t *testing.T) {
	r := newRevRig(t)
	notHeld := r.do(t, "fetch-entities", types.RevisionFetchEntitiesParamsData{Prefix: "test/", Snapshot: r.absent, Hashes: []hash.Hash{r.absent}})
	decode := func(resp *handler.Response) (types.RevisionFetchEntitiesResultData, map[hash.Hash]entity.Entity) {
		t.Helper()
		if resp.Status != 200 {
			return types.RevisionFetchEntitiesResultData{}, nil
		}
		root, inc := unwrapEnvelope(t, resp)
		var d types.RevisionFetchEntitiesResultData
		if err := ecf.Decode(root.Data, &d); err != nil {
			t.Fatal(err)
		}
		return d, inc
	}
	nh, nhInc := decode(notHeld)
	for _, tc := range []struct {
		name     string
		snapshot hash.Hash
	}{
		{"snapshot is the entity itself", r.secret},
		{"snapshot is other/'s trie root", r.rootOth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := r.do(t, "fetch-entities", types.RevisionFetchEntitiesParamsData{Prefix: "test/", Snapshot: tc.snapshot, Hashes: []hash.Hash{r.secret}})
			d, inc := decode(resp)
			if _, served := inc[r.secret]; served {
				t.Error("fetch-entities on test/ served other/secret's bytes")
			}
			if resp.Status != notHeld.Status || len(d.Found) != len(nh.Found) || len(d.Missing) != len(nh.Missing) || len(inc) != len(nhInc) {
				t.Errorf("held-but-unreadable answers status=%d found=%d missing=%d included=%d; not held answers status=%d found=%d missing=%d included=%d: they must be identical",
					resp.Status, len(d.Found), len(d.Missing), len(inc), notHeld.Status, len(nh.Found), len(nh.Missing), len(nhInc))
			}
		})
	}
}

// TestHoleA67_RevisionFetchDiffForeignBase — §4.4.19 fetch-diff `base` (A-67 §3:
// base_not_a_version retired). The hole: a three-valued oracle over the store
// (404 base_not_found / 400 base_not_a_version / 200), and a foreign version
// as base shapes the closure. Built: base admitted only in this prefix's
// history, or as supplied; otherwise 404 base_not_found for all three,
// identical.
func TestHoleA67_RevisionFetchDiffForeignBase(t *testing.T) {
	r := newRevRig(t)
	notHeld := r.do(t, "fetch-diff", types.RevisionFetchDiffParamsData{Prefix: "test/", Base: r.absent})
	t.Run("a version of other/", func(t *testing.T) {
		held := r.do(t, "fetch-diff", types.RevisionFetchDiffParamsData{Prefix: "test/", Base: r.vOther})
		if a, b := revShape(held, r.vOther), revShape(notHeld, r.absent); a != b {
			t.Errorf("held-but-unreadable answers %q, not-held answers %q: they must be identical", a, b)
		}
	})
	t.Run("an entity that is not a version", func(t *testing.T) {
		held := r.do(t, "fetch-diff", types.RevisionFetchDiffParamsData{Prefix: "test/", Base: r.secret})
		if a, b := revShape(held, r.secret), revShape(notHeld, r.absent); a != b {
			t.Errorf("held non-version answers %q, not-held answers %q: they must be identical", a, b)
		}
	})
}

// TestA67_FetchEntitiesServesItsOwnHistory — control for the row above: a
// principal that reads test/ names test/'s own head root and is served.
func TestA67_FetchEntitiesServesItsOwnHistory(t *testing.T) {
	r := newRevRig(t)
	r.hctx.CallerCapability = readerCap(t)
	v, ok := loadVersion(r.hctx, r.vMine)
	if !ok {
		t.Fatal("test/'s head not held")
	}
	mine, _ := r.hctx.LocationIndex.Get("test/mine")
	resp := r.do(t, "fetch-entities", types.RevisionFetchEntitiesParamsData{Prefix: "test/", Snapshot: v.Root, Hashes: []hash.Hash{mine}})
	if resp.Status != 200 {
		t.Fatalf("fetch-entities of test/'s own head: %d", resp.Status)
	}
	if _, inc := unwrapEnvelope(t, resp); inc[mine].ContentHash != mine {
		t.Error("fetch-entities did not serve a leaf of test/'s own head")
	}
	// And other/'s root on test/, by the same reader, answers as not held:
	// 404 snapshot_not_found (A-67 §14.1, one answer for not held).
	resp = r.do(t, "fetch-entities", types.RevisionFetchEntitiesParamsData{Prefix: "test/", Snapshot: r.rootOth, Hashes: []hash.Hash{r.secret}})
	if resp.Status != 404 || errCode(t, resp) != "snapshot_not_found" {
		t.Errorf("fetch-entities on test/ of other/'s root: %d %s, want 404 snapshot_not_found", resp.Status, errCode(t, resp))
	}
}

// TestA67_FetchDiffBaseIsAdmitted — fetch-diff's base by a principal that
// reads test/: test/'s own head is admitted (200); other/'s version and a
// held non-version answer as a base not held; a base the caller SUPPLIES is
// admitted, and its trie is read only from what it carried.
func TestA67_FetchDiffBaseIsAdmitted(t *testing.T) {
	r := newRevRig(t)
	r.hctx.CallerCapability = readerCap(t)
	if resp := r.do(t, "fetch-diff", types.RevisionFetchDiffParamsData{Prefix: "test/", Base: r.vMine}); resp.Status != 200 {
		t.Fatalf("fetch-diff with test/'s own head as base: %d", resp.Status)
	}
	notHeld := r.do(t, "fetch-diff", types.RevisionFetchDiffParamsData{Prefix: "test/", Base: r.absent})
	for name, base := range map[string]hash.Hash{"other/'s version": r.vOther, "a held non-version": r.secret} {
		held := r.do(t, "fetch-diff", types.RevisionFetchDiffParamsData{Prefix: "test/", Base: base})
		if a, b := revShape(held, base), revShape(notHeld, r.absent); a != b {
			t.Errorf("%s as base answers %q, not held answers %q: must be identical", name, a, b)
		}
	}
	// Supplied: a version entry no reference reaches, naming test/'s head
	// root, carried without its trie. Admitted; and because the skip set is
	// read only from what was carried, the answer is the full closure — the
	// zero-base answer. Read from the store, the held head trie would empty
	// the closure, an oracle over what this peer holds.
	mineV, _ := loadVersion(r.hctx, r.vMine)
	vEnt, err := types.RevisionEntryData{Root: mineV.Root, Parents: []hash.Hash{r.absent}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	r.hctx.Included = map[hash.Hash]entity.Entity{vEnt.ContentHash: vEnt}
	sup := r.do(t, "fetch-diff", types.RevisionFetchDiffParamsData{Prefix: "test/", Base: vEnt.ContentHash})
	r.hctx.Included = map[hash.Hash]entity.Entity{}
	full := r.do(t, "fetch-diff", types.RevisionFetchDiffParamsData{Prefix: "test/"})
	if sup.Status != 200 {
		t.Fatalf("fetch-diff with a supplied base: %d", sup.Status)
	}
	_, supInc := unwrapEnvelope(t, sup)
	_, fullInc := unwrapEnvelope(t, full)
	if len(supInc) != len(fullInc) {
		t.Errorf("a supplied base whose trie was not carried shaped the closure: %d entities, full closure %d", len(supInc), len(fullInc))
	}
}

//go:build holes

package revision

// RED tests for A-67 / core -L at EXTENSION-REVISION (entity-system-architecture
// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// DRAFT 2 §1-§3 and §7; core entity-core-protocol
// PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING L1-L3,
// Amendment 1). They assert the required behaviour and FAIL today; they run
// only under `-tags holes`.
//
// The rig is §7's: prefix other/ is versioned and holds other/secret; the
// caller's capability reaches system/revision on test/* only, so it may not
// read other/'s history (control: log on other/ is 403). Every road names a
// version (or entity) of other/ while operating on test/, and is compared with
// the same request naming a hash the peer does not hold: the answers must be
// identical and nothing of other/ may be bound, pointed at, or disclosed.
//
// The rig (newRevRig) and the rows already built — checkout, merge,
// cherry-pick, revert, branch, tag, diff, log start_at, resolve — are in
// a67_admit_test.go, untagged. What stays here waits on arch: find-ancestor's
// required prefix (a consumer breaks), and fetch-entities / fetch-diff, whose
// admission turns on remote-tracking reference semantics not yet ruled.

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHoleA67_RevisionFindAncestorForeignVersions — §4.4.10 find-ancestor
// (A-67 §3: "find-ancestor gains a required prefix"). The hole: no prefix and
// no path check at all; any caller learns the common ancestor of any two held
// versions. The fix: the two versions are admitted in a named prefix's DAG
// with history readable; until then, held versions of a history the caller
// may not read must answer as two hashes not held.
func TestHoleA67_RevisionFindAncestorForeignVersions(t *testing.T) {
	r := newRevRig(t)
	notHeld := r.do(t, "find-ancestor", types.RevisionAncestorParamsData{VersionA: r.absent, VersionB: r.absent2})
	held := r.do(t, "find-ancestor", types.RevisionAncestorParamsData{VersionA: r.vOther1, VersionB: r.vOther})
	if carries(held, r.vOther1) && !carries(notHeld, r.absent) {
		t.Error("find-ancestor answered the common ancestor of two versions of a history the caller may not read")
	}
	if held.Status != notHeld.Status {
		t.Errorf("held versions answer %d, versions not held answer %d: they must be identical", held.Status, notHeld.Status)
	}
}

// TestHoleA67_RevisionFetchEntitiesCallerNamedSnapshot — §4.4.7 fetch-entities
// (A-67 §0's model, §11 Amendment 1 item 2). The hole: membership is checked
// against the caller's own `snapshot`, and the snapshot's own hash counts as
// a member before it is loaded, so snapshot=H(secret), hashes=[H(secret)]
// serves any held entity of any type. The fix: the snapshot must be a version
// root in this prefix's DAG; otherwise every hash answers missing, as for a
// snapshot not held.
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
// as base shapes the closure. The fix: base admitted only in this prefix's
// DAG; otherwise 404 base_not_found for all three, identical.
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

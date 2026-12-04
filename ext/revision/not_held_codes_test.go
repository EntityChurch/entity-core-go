package revision

// A-67 DRAFT 3 Amendment 2 §14.1, "REVISION: one answer for 'not held', per
// object" (entity-system-architecture
// PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ;
// arch -21-r §5): a version not held, or held and inadmissible, is
// `404 version_not_found` at every site that names one; a snapshot at
// fetch-entities is `404 snapshot_not_found`; a base at fetch-diff is
// `404 base_not_found`. go answered three of these 200: find-ancestor (null),
// log's start_at (no versions), fetch-entities (every hash missing).

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

func TestNotHeld_OneCodePerObject(t *testing.T) {
	for _, tc := range []struct {
		site   string
		op     string
		params func(r *revRig, v hash.Hash) any
		code   string
	}{
		{"merge", "merge", func(r *revRig, v hash.Hash) any {
			return types.RevisionMergeParamsData{Prefix: "test/", RemoteVersion: v}
		}, "version_not_found"},
		{"checkout by version", "checkout", func(r *revRig, v hash.Hash) any {
			return types.RevisionCheckoutParamsData{Prefix: "test/", Version: v}
		}, "version_not_found"},
		{"cherry-pick", "cherry-pick", func(r *revRig, v hash.Hash) any {
			return types.RevisionCherryPickParamsData{Prefix: "test/", Version: v}
		}, "version_not_found"},
		{"revert", "revert", func(r *revRig, v hash.Hash) any {
			return types.RevisionRevertParamsData{Prefix: "test/", Version: v}
		}, "version_not_found"},
		{"diff", "diff", func(r *revRig, v hash.Hash) any {
			return types.RevisionDiffParamsData{Prefix: "test/", Base: r.vMine, Target: v}
		}, "version_not_found"},
		{"log start_at", "log", func(r *revRig, v hash.Hash) any {
			return types.RevisionLogParamsData{Prefix: "test/", StartAt: v}
		}, "version_not_found"},
		{"find-ancestor", "find-ancestor", func(r *revRig, v hash.Hash) any {
			return types.RevisionAncestorParamsData{Prefix: "test/", VersionA: r.vMine, VersionB: v}
		}, "version_not_found"},
		{"branch from", "branch", func(r *revRig, v hash.Hash) any {
			return types.RevisionBranchParamsData{Prefix: "test/", Action: "create", Name: "b0", From: v}
		}, "version_not_found"},
		{"tag version", "tag", func(r *revRig, v hash.Hash) any {
			return types.RevisionTagParamsData{Prefix: "test/", Action: "create", Name: "t0", Version: v}
		}, "version_not_found"},
		{"fetch-entities snapshot", "fetch-entities", func(r *revRig, v hash.Hash) any {
			return types.RevisionFetchEntitiesParamsData{Prefix: "test/", Snapshot: v, Hashes: []hash.Hash{r.secret}}
		}, "snapshot_not_found"},
		{"fetch-diff base", "fetch-diff", func(r *revRig, v hash.Hash) any {
			return types.RevisionFetchDiffParamsData{Prefix: "test/", Base: v}
		}, "base_not_found"},
	} {
		t.Run(tc.site, func(t *testing.T) {
			r := newRevRig(t)
			r.hctx.CallerCapability = readerCap(t)
			named := map[string]hash.Hash{"not held": r.absent, "held, inadmissible": r.vOther}
			if tc.op == "fetch-entities" {
				named["held, inadmissible"] = r.rootOth
			}
			for kind, v := range named {
				resp := r.do(t, tc.op, tc.params(r, v))
				if resp.Status != 404 || errCode(t, resp) != tc.code {
					t.Errorf("%s at %s: %d %s, want 404 %s", kind, tc.site, resp.Status, errCode(t, resp), tc.code)
				}
			}
		})
	}
}

// TestFindAncestor_NullOnlyForTwoAdmittedVersions — `null` is the answer for
// two ADMITTED versions with no common ancestor, and only for them. Two
// unrelated roots of test/'s history (its head, and a parentless version a
// remote-tracking reference keeps) answer 200 with no ancestor; the same
// request naming an inadmissible version is 404 (TestNotHeld_OneCodePerObject).
func TestFindAncestor_NullOnlyForTwoAdmittedVersions(t *testing.T) {
	r := newRevRig(t)
	r.hctx.CallerCapability = readerCap(t)
	orphan := evilVersion(t, r.absent2) // parentless, so unrelated to test/'s head
	if _, err := r.hctx.Store.Put(orphan); err != nil {
		t.Fatal(err)
	}
	ph := testPH(r.hctx, "test/")
	if err := r.hctx.LocationIndex.Set(remotePath(ph, "elsewhere"), orphan.ContentHash); err != nil {
		t.Fatal(err)
	}
	resp := r.do(t, "find-ancestor", types.RevisionAncestorParamsData{Prefix: "test/", VersionA: r.vMine, VersionB: orphan.ContentHash})
	if resp.Status != 200 {
		t.Fatalf("find-ancestor of two admitted, unrelated versions: %d %s, want 200", resp.Status, errCode(t, resp))
	}
	var res types.RevisionAncestorResultData
	if err := ecf.Decode(resp.Result.Data, &res); err != nil {
		t.Fatal(err)
	}
	if !res.Ancestor.IsZero() {
		t.Errorf("two unrelated versions answered ancestor %v, want null", res.Ancestor)
	}
}

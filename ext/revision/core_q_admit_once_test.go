package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ADMIT-ONCE-PER-OPERATION (core -Q DRAFT 1 §4): a pull's transfer admits
// R1's shared subtree as readable here, through the remote-tracking
// reference, and so does not fetch it; then, before the merge, a concurrent
// operation moves that reference to a version that does not reach it. The
// merge completes and answers the version. Red under mut_admitrecheck (the
// merge re-asks against the references as they now stand: 404
// version_not_found to the pull's own head). Control: a pull started after
// the move does not admit the subtree as readable; it fetches it. And the
// rule carries no authority forward (-Q §1): a principal whose capability
// no longer covers the prefix when the merge runs is refused, admitted
// entities or not.
func TestCoreQ_AdmitOncePerOperation(t *testing.T) {
	for _, arm := range []string{"moved during the pull", "control: moved before the pull", "capability gone before the merge"} {
		moveBefore, capGone := arm == "control: moved before the pull", arm == "capability gone before the merge"
		t.Run(arm, func(t *testing.T) {
			p := newRevPair(t)
			p.local.CallerCapability = dataReaderCap(t)
			leaf := storeEntity(t, p.remote, "data/sub/a", "test/document", map[string]string{"k": "a"})
			storeEntity(t, p.remote, "data/sub/b", "test/document", map[string]string{"k": "b"})
			p.commitRemote(t)
			if r := p.pull(t, nil); r.Status != 200 {
				t.Fatalf("rig: first pull %d %s", r.Status, errCode(t, r))
			}
			// The local head stops reaching data/sub: only remotes/{peer} does.
			p.local.LocationIndex.Remove("data/sub/a")
			p.local.LocationIndex.Remove("data/sub/b")
			cr := p.do(t, p.h, p.local, "commit", types.RevisionCommitParamsData{Prefix: "data/"})
			if cr.Status != 200 {
				t.Fatalf("rig: local commit %d %s", cr.Status, errCode(t, cr))
			}
			l1, _ := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/")))
			storeEntity(t, p.remote, "data/top", "test/document", map[string]string{"k": "t"})
			r1 := p.commitRemote(t)

			ref := remotePath(testPH(p.local, "data/"), p.remoteID())
			move := func(hctx *handler.HandlerContext) {
				if err := hctx.LocationIndex.Set(ref, l1); err != nil {
					t.Fatal(err)
				}
			}
			if moveBefore {
				move(p.local)
			} else {
				pullBeforeMergeHook = move
				if capGone {
					pullBeforeMergeHook = func(hctx *handler.HandlerContext) {
						move(hctx)
						hctx.CallerCapability = otherPrefixCap(t)
					}
				}
				defer func() { pullBeforeMergeHook = nil }()
			}
			var asked []hash.Hash
			p.wrap = func(o string, params entity.Entity, resp *handler.Response) *handler.Response {
				if o == "fetch-entities" {
					fe, _ := types.RevisionFetchEntitiesParamsDataFromEntity(params)
					asked = append(asked, fe.Hashes...)
				}
				return resp
			}
			resp := p.pull(t, nil)
			fetched := false
			for _, h := range asked {
				fetched = fetched || h == leaf
			}
			if moveBefore {
				if !fetched {
					t.Error("control: a pull started after the move skipped data/sub/a as readable; it is reached by no reference")
				}
				return
			}
			if capGone {
				if resp.Status == 200 {
					t.Error("a merge run under a capability that no longer covers data/ answered 200: admission carried authority forward")
				} else if resp.Status != 403 {
					t.Errorf("a merge under a capability that no longer covers data/ answered %d %s; want 403, refused by the capability", resp.Status, errCode(t, resp))
				}
				if h, _ := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/"))); h != l1 {
					t.Error("the refused merge moved the local head")
				}
				return
			}
			if fetched {
				t.Fatal("rig: the transfer fetched data/sub/a; the row needs it admitted as readable, not received")
			}
			if resp.Status != 200 {
				t.Fatalf("the pull's merge refused what its own transfer admitted: %d %s; want 200 (core -Q: admission is decided once per operation)", resp.Status, errCode(t, resp))
			}
			if got, ok := p.local.LocationIndex.Get("data/top"); !ok || got.IsZero() {
				t.Errorf("the merge did not bind R1's data/top (R1 %s)", r1)
			}
		})
	}
}

// otherPrefixCap is dataReaderCap over other/ instead of data/.
func otherPrefixCap(t *testing.T) entity.Entity {
	t.Helper()
	capEnt, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"other/*"}},
	}, {
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get", "put"}},
		Resources:  types.CapabilityScope{Include: []string{"other/*"}},
	}}, CreatedAt: 1003}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return capEnt
}

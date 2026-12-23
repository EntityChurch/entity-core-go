package revision

// H-13 (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-
// DELETE-NAMES-ITS-PREFIX §3f.5 [MUST]; core -C Amendment 1): a revision
// operation that serves no principal and is not the peer's own act has no
// authority for its binding writes. It refuses 403 capability_denied before
// its first write, and binds nothing. Driven at every REVISION operation
// that writes, against a prefix with history, conflicts and a version to
// take, so a refusal that came late would have something to write.

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

func TestH13_AnOperationThatServesNobodyBindsNothing(t *testing.T) {
	hctx := newTestContext()
	h := NewHandler()
	storeEntity(t, hctx, "test/doc", "test/document", map[string]string{"c": "base"})
	v0 := commitPrefix(t, h, hctx, "test/")
	storeEntity(t, hctx, "test/doc", "test/document", map[string]string{"c": "one"})
	v1 := commitPrefix(t, h, hctx, "test/")
	// A version to take: a sibling of v1.
	side := storeTestEntity(t, hctx.Store, "test/document", map[string]string{"c": "side"})
	vS := versionOf(t, hctx.Store, map[string]hash.Hash{"doc": side}, v0)

	resolved := side
	ops := []struct {
		op     string
		params any
	}{
		{"commit", types.RevisionCommitParamsData{Prefix: "test/"}},
		{"merge", types.RevisionMergeParamsData{Prefix: "test/", RemoteVersion: vS}},
		{"cherry-pick", types.RevisionCherryPickParamsData{Prefix: "test/", Version: v1}},
		{"revert", types.RevisionRevertParamsData{Prefix: "test/", Version: v1}},
		{"checkout", types.RevisionCheckoutParamsData{Prefix: "test/", Version: v0}},
		{"branch", types.RevisionBranchParamsData{Prefix: "test/", Action: "create", Name: "b"}},
		{"tag", types.RevisionTagParamsData{Prefix: "test/", Action: "create", Name: "t"}},
		{"resolve", types.RevisionResolveParamsData{Prefix: "test/", Path: "doc", Resolved: &resolved}},
		{"push", types.RevisionPushParamsData{Prefix: "test/", Remote: testRemote}},
		{"pull", types.RevisionPullParamsData{Prefix: "test/", Remote: string(hctx.LocalPeerID)}},
		{"config", types.RevisionConfigParamsData{Name: "c", Action: "set", Config: &types.RevisionConfigData{Prefix: "test/"}}},
		{"merge-config", types.RevisionMergeConfigParamsData{Scope: "path", Name: "doc", Action: "set",
			Config: &types.RevisionMergeConfigData{Pattern: "doc", Strategy: "source-wins"}}},
	}
	for _, tc := range ops {
		t.Run(tc.op, func(t *testing.T) {
			nobody := *hctx
			nobody.Origin = handler.OriginRequest
			nobody.CallerCapability = entity.Entity{}
			nobody.Execute = func(context.Context, string, string, entity.Entity, ...handler.ExecuteOption) (*handler.Response, error) {
				t.Errorf("%s dispatched outbound with no principal", tc.op)
				return &handler.Response{Status: 500}, nil
			}
			if !nobody.NoAuthority() {
				t.Fatal("rig: the context must serve no principal")
			}
			before := snapshotIndex(hctx)
			resp, err := h.Handle(context.Background(), makeRequest(t, &nobody, tc.op, tc.params))
			if err != nil {
				t.Fatal(err)
			}
			if code := errorCode(resp); resp.Status != 403 || code != "capability_denied" {
				t.Errorf("%s with no principal answered %d %q, want 403 capability_denied", tc.op, resp.Status, code)
			}
			if after := snapshotIndex(hctx); !sameIndex(before, after) {
				t.Errorf("%s with no principal wrote: %d bindings before, %d after", tc.op, len(before), len(after))
			}
		})
	}
}

func snapshotIndex(hctx *handler.HandlerContext) map[string]hash.Hash {
	out := map[string]hash.Hash{}
	for _, e := range hctx.LocationIndex.List("") {
		out[e.Path] = e.Hash
	}
	return out
}

func sameIndex(a, b map[string]hash.Hash) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func errorCode(resp *handler.Response) string {
	if resp == nil || resp.Result.Type != types.TypeError {
		return ""
	}
	d, err := types.ErrorDataFromEntity(resp.Result)
	if err != nil {
		return ""
	}
	return d.Code
}

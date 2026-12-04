package tree

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestGetWithNoResourceIsCheckedOnItsPrefix is the amendment's D-10 (F151,
// PROPOSAL-POST-0.8.3.28 DRAFT 3): a get with no resource is checked on the
// subject it ranges over — the root, for the empty target — as dispatch would
// have checked it named. Under a cap narrowed to one subtree the absent case
// is 403 capability_denied, not a 200 listing with count 0; under a cap that
// covers the root it is the root listing, unchanged (CORE-RESOURCE-TWO-
// EMPTIES-1 arm (a)). Mutation: skip CheckCallerPathBounded when path is ""
// → the narrowed row reads 200.
func TestGetWithNoResourceIsCheckedOnItsPrefix(t *testing.T) {
	h, cs, li, pid, identity := filterHarness(t)
	e := makeEntity(t, "test/doc", "d10")
	cs.Put(e)
	li.Set("local/files/a.txt", e.ContentHash)

	get := func(include []string) (uint, string) {
		getEntity, _ := types.GetRequestData{}.ToEntity()
		resp, err := h.Handle(context.Background(), &handler.Request{
			Path: "system/tree", Operation: "get", Params: getEntity,
			Context: &handler.HandlerContext{
				Origin:      handler.OriginPeer,
				LocalPeerID: pid, Store: cs, LocationIndex: li, HandlerPattern: "system/tree",
				CallerCapability: capWithExclude(identity, include, nil),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status == 200 {
			return 200, ""
		}
		var ed types.ErrorData
		_ = ecf.Decode(resp.Result.Data, &ed)
		return resp.Status, ed.Code
	}
	if st, code := get([]string{"*"}); st != 200 {
		t.Fatalf("control, a cap covering the root: got (%d, %q), want 200 the root listing", st, code)
	}
	if st, code := get([]string{"local/files/*"}); st != 403 || code != "capability_denied" {
		t.Fatalf("a cap narrowed to local/files/*, no resource: got (%d, %q), want 403 capability_denied — the absent case is checked on the root", st, code)
	}
}

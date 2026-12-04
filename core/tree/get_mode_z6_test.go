package tree

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// -41-A Z6: a present `mode` is judged by its definition, never read as the
// default. "" read as "entity" here, and any other value got the
// unregistered invalid_mode. Absent stays the default.
func TestGetModeOutsideItsSetIsInvalidParams(t *testing.T) {
	h, cs, li, pid := setup(t)
	e := makeEntity(t, "test/doc", "content")
	cs.Put(e)
	li.Set("local/test", e.ContentHash)

	get := func(params map[string]any) *handler.Response {
		t.Helper()
		pe := makeEntity(t, types.TypeTreeGetRequest, params)
		req := makeRequest(cs, li, pid, "system/tree", "get", pe, &types.ResourceTarget{Targets: []string{"local/test"}})
		resp, err := h.Handle(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	for _, mode := range []string{"", "bogus", "Entity"} {
		resp := get(map[string]any{"mode": mode})
		if resp.Status != 400 || errorCode(t, resp) != "invalid_params" {
			t.Errorf("mode %q: got %d %q, want 400 invalid_params", mode, resp.Status, errorCode(t, resp))
		}
	}
	// Absent is the default, and the defined values still answer.
	for _, params := range []map[string]any{{}, {"mode": "entity"}, {"mode": "hash"}} {
		if resp := get(params); resp.Status != 200 {
			t.Errorf("params %v: got %d, want 200", params, resp.Status)
		}
	}
	// A listing judges the same field.
	pe := makeEntity(t, types.TypeTreeGetRequest, map[string]any{"mode": ""})
	req := makeRequest(cs, li, pid, "system/tree", "get", pe, &types.ResourceTarget{Targets: []string{"local/"}})
	if resp, _ := h.Handle(context.Background(), req); resp.Status != 400 {
		t.Errorf("listing with mode \"\": got %d, want 400", resp.Status)
	}
}

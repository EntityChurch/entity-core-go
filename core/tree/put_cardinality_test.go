package tree

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPut_ResourceCardinality: tree:put writes at a path derived from the
// resource, so §3.3's cardinality rule binds it (CORE-RESOURCE-EFFECTIVE-1 d,
// e). Until K-27a-2 put took effective[0]: two targets wrote the first, and a
// pattern target bound a literal pattern key, both 200. Nothing is bound on a
// refusal. The control writes one concrete path.
func TestPut_ResourceCardinality(t *testing.T) {
	for _, c := range []struct {
		name    string
		res     *types.ResourceTarget
		status  uint
		code    string
		unbound []string
	}{
		{"two targets", &types.ResourceTarget{Targets: []string{"local/files/a", "local/files/b"}}, 400, "ambiguous_resource", []string{"local/files/a", "local/files/b"}},
		{"a pattern target", &types.ResourceTarget{Targets: []string{"local/files/*"}}, 400, "malformed_resource", []string{"local/files/*"}},
		{"a lone target excluded", &types.ResourceTarget{Targets: []string{"local/files/a"}, Exclude: []string{"local/files/a"}}, 400, "path_required", []string{"local/files/a"}},
		{"two targets, one excluded: the other", &types.ResourceTarget{Targets: []string{"local/files/a", "local/files/b"}, Exclude: []string{"local/files/a"}}, 200, "", []string{"local/files/a"}},
		{"control: one concrete target", &types.ResourceTarget{Targets: []string{"local/files/a"}}, 200, "", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, cs, li, pid := setup(t)
			raw, err := ecf.Encode(makeEntity(t, "test/doc", map[string]string{"v": "1"}))
			if err != nil {
				t.Fatal(err)
			}
			reqEnt, err := types.PutRequestData{Entity: raw}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Handle(context.Background(), makeRequest(cs, li, pid, "system/tree", "put", reqEnt, c.res))
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != c.status {
				t.Fatalf("put → %d, want %d", resp.Status, c.status)
			}
			if c.code != "" {
				ed, derr := types.ErrorDataFromEntity(resp.Result)
				if derr != nil {
					t.Fatalf("decode error entity: %v", derr)
				}
				if ed.Code != c.code {
					t.Errorf("put → code %q, want %q", ed.Code, c.code)
				}
			}
			for _, p := range c.unbound {
				if _, ok := li.Get(p); ok {
					t.Errorf("%s is bound after the put", p)
				}
			}
		})
	}
}

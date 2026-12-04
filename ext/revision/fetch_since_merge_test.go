package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPull_NeitherReadsNorForwardsACallerFrontier — KEPT §3g.2 (arch -22-a
// G-21b-4): pull-params carries every fetch-params field except `frontier`,
// the cursor pull drives itself. A caller that sends one anyway: its first
// fetch page carries no frontier, and the pull reaches the remote head as
// one without it does.
func TestPull_NeitherReadsNorForwardsACallerFrontier(t *testing.T) {
	p := newRevPair(t)
	head, all := mergeHistory(t, p)
	var pages []types.RevisionFetchParamsData
	p.wrap = func(op string, params entity.Entity, resp *handler.Response) *handler.Response {
		if op == "fetch" {
			var fp types.RevisionFetchParamsData
			if err := ecf.Decode(params.Data, &fp); err == nil {
				pages = append(pages, fp)
			}
		}
		return resp
	}
	resp := p.do(t, p.h, p.local, "pull", map[string]any{
		"prefix": "data/", "remote": p.remoteID(), "frontier": []hash.Hash{all[0]},
	})
	if resp.Status != 200 {
		t.Fatalf("pull carrying a frontier: %d %s", resp.Status, errCode(t, resp))
	}
	if len(pages) == 0 || len(pages[0].Frontier) != 0 {
		t.Fatalf("pull forwarded a caller's frontier on its first page: %+v", pages)
	}
	if got, _ := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/"))); got != head {
		t.Errorf("pull carrying a frontier reached %v, want the remote head", got)
	}
}

// TestFetch_SinceExcludesEveryAncestorOfSince — REV-FETCH-SINCE-MERGE (KEPT
// §3g.1; arch -22-a G-21b-3): *behind `since`* is `since` and every version
// reachable from it through any parent. In mergeHistory with since = a, the
// walk from m2 reaches c2 through m's other parent b; c2 and c1 are a's
// ancestors, versions the caller said it holds, and none is returned. The
// walk skipped `since` alone and returned both. has_more is exact under that
// reading: a depth that returns every version not behind `since` has nothing
// more, one fewer has.
func TestFetch_SinceExcludesEveryAncestorOfSince(t *testing.T) {
	p := newRevPair(t)
	_, all := mergeHistory(t, p)
	c1, c2, a, b, m, a2, b2, m2 := all[0], all[1], all[2], all[3], all[4], all[5], all[6], all[7]
	fr, _ := fetchResultOf(t, p.do(t, p.remoteH, p.remote, "fetch", types.RevisionFetchParamsData{Prefix: "data/", Since: a}))
	got := map[hash.Hash]bool{}
	for _, v := range fr.Versions {
		got[v] = true
	}
	for name, v := range map[string]hash.Hash{"since itself": a, "since's parent c2": c2, "since's ancestor c1": c1} {
		if got[v] {
			t.Errorf("fetch since a returned %s, which is behind since", name)
		}
	}
	for _, v := range []hash.Hash{m2, a2, b2, m, b} {
		if !got[v] {
			t.Errorf("fetch since a omitted %v, which is not behind since", v)
		}
	}
	if len(fr.Versions) != 5 {
		t.Errorf("fetch since a returned %d versions, want 5", len(fr.Versions))
	}
	for _, c := range []struct {
		depth uint64
		want  bool
	}{{5, false}, {4, true}} {
		d := c.depth
		fr, _ := fetchResultOf(t, p.do(t, p.remoteH, p.remote, "fetch", types.RevisionFetchParamsData{Prefix: "data/", Since: a, Depth: &d}))
		if fr.HasMore == nil || *fr.HasMore != c.want {
			t.Errorf("depth %d since a: has_more %v, want %v", c.depth, fr.HasMore, c.want)
		}
	}
}

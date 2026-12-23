package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// fetchPage is one responder-side fetch at the remote.
func fetchPage(t *testing.T, p *revPair, frontier []hash.Hash) types.RevisionFetchResultData {
	t.Helper()
	resp := p.do(t, p.remoteH, p.remote, "fetch", types.RevisionFetchParamsData{Prefix: "data/", Frontier: frontier})
	if resp.Status != 200 {
		t.Fatalf("fetch: %d %s", resp.Status, errCode(t, resp))
	}
	fr, _ := fetchResultOf(t, resp)
	return fr
}

// pageAll fetches page by page, each next page started at the frontier: the
// parents of what came back that did not come back. It reports every
// version received and how many times each was.
func pageAll(t *testing.T, p *revPair) (pages int, got map[hash.Hash]int, firstMore bool) {
	t.Helper()
	got = make(map[hash.Hash]int)
	var frontier []hash.Hash
	for pages = 1; pages < 100; pages++ {
		fr := fetchPage(t, p, frontier)
		if pages == 1 {
			firstMore = fr.HasMore != nil && *fr.HasMore
		}
		for _, v := range fr.Versions {
			got[v]++
		}
		if fr.HasMore == nil || !*fr.HasMore {
			return pages, got, firstMore
		}
		frontier = frontier[:0]
		seen := make(map[hash.Hash]bool)
		for v := range got {
			ver, ok := loadVersion(p.remote, v)
			if !ok {
				t.Fatalf("a returned version is not held: %v", v)
			}
			for _, par := range ver.Parents {
				if got[par] == 0 && !seen[par] {
					seen[par] = true
					frontier = append(frontier, par)
				}
			}
		}
		if len(frontier) == 0 {
			t.Fatal("has_more with nothing left to ask for")
		}
	}
	t.Fatal("paging did not end")
	return
}

// REV-FETCH-BUDGET-1 (EXTENSION-REVISION 3.18 §11.2a; §4.4.6's frame
// budget): a history larger than one frame, fetched with no depth: the first
// page fits, has_more is true, and repeating with frontier returns the rest
// with nothing twice. The history has merges, where a breadth-first cut
// returns an ancestor before a descendant it did not return, so a frontier
// page answers it again. Mutations: drop the budget cut → one page, red;
// walk breadth-first → a version twice, red.
func TestREV_FETCH_BUDGET_1(t *testing.T) {
	p := newRevPair(t)
	_, all := mergeHistory(t, p)
	// The whole budget is the envelope reserve: room for one version a page.
	p.remote.ConnectionState = budgetConn{64 * 1024}
	pages, got, firstMore := pageAll(t, p)
	if pages < 2 || !firstMore {
		t.Errorf("REV-FETCH-BUDGET-1: %d page(s), first has_more %v; want a cut with has_more", pages, firstMore)
	}
	for _, v := range all {
		if got[v] != 1 {
			t.Errorf("REV-FETCH-BUDGET-1: version %v returned %d times, want once", v, got[v])
		}
	}
	// Control: an unbounded frame answers the history in one page.
	p.remote.ConnectionState = nil
	if pages, _, more := pageAll(t, p); pages != 1 || more {
		t.Errorf("control: %d pages (has_more %v) at the default budget, want one", pages, more)
	}
}

// §4.4.6: a prefix that has a history and no head (a follower that fetched
// and never went in) is served: the frontier is checked against the history,
// the walk runs, and the answer carries no head. Mutation: answer a headless
// prefix empty whatever the frontier (go until 3.18) → red.
func TestFetch_AHeadlessPrefixWithAHistoryIsServedFromItsFrontier(t *testing.T) {
	p := newRevPair(t)
	head, all := mergeHistory(t, p)
	ph := testPH(p.remote, "data/")
	// The history stays reachable from a remote pointer; head goes.
	if err := p.remote.LocationIndex.Set(remotePath(ph, "someone"), head); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.remote.LocationIndex.Remove(headPath(ph)); err != nil {
		t.Fatal(err)
	}
	fr := fetchPage(t, p, []hash.Hash{head})
	if !fr.Head.IsZero() {
		t.Errorf("a headless prefix answered head %v", fr.Head)
	}
	if len(fr.Versions) != len(all) {
		t.Errorf("a headless prefix served %d versions from its frontier, want %d", len(fr.Versions), len(all))
	}
}

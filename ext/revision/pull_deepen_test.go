package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// shallowFollower builds FOLLOWING R-3's shallow case on a pair: both hold
// c1; the follower commits its own version; the remote commits three more;
// and, when shallow, the follower fetches the remote at depth 1, so it holds
// the remote's newest (r3) and not its parent (r2). It returns r3 and r2.
func shallowFollower(t *testing.T, shallow bool) (p *revPair, r2, r3 hash.Hash) {
	t.Helper()
	p = newRevPair(t)
	storeEntity(t, p.remote, "data/x", "test/document", map[string]string{"k": "1"})
	p.commitRemote(t)
	if resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()}); resp.Status != 200 {
		t.Fatalf("first pull: %d %s", resp.Status, errCode(t, resp))
	}
	storeEntity(t, p.local, "data/mine", "test/document", map[string]string{"k": "mine"})
	commitPrefix(t, p.h, p.local, "data/")
	storeEntity(t, p.remote, "data/y", "test/document", map[string]string{"k": "2"})
	p.commitRemote(t)
	storeEntity(t, p.remote, "data/z", "test/document", map[string]string{"k": "3"})
	r2 = p.commitRemote(t)
	storeEntity(t, p.remote, "data/w", "test/document", map[string]string{"k": "4"})
	r3 = p.commitRemote(t)
	if shallow {
		one := uint64(1)
		resp := p.do(t, p.h, p.local, "fetch", types.RevisionFetchParamsData{
			Prefix: "data/", RemotePrefix: "/" + p.remoteID() + "/data/", Remote: p.remoteID(), Depth: &one,
		})
		if resp.Status != 200 {
			t.Fatalf("depth-1 fetch: %d %s", resp.Status, errCode(t, resp))
		}
		if p.local.Store.Has(r2) {
			t.Fatal("fixture: a depth-1 fetch must not bring r2")
		}
	}
	return p, r2, r3
}

// REV-SHALLOW-REFUSES (FOLLOWING R-3 §3.3) with §13.2's deepen: a follower
// that fetched to depth 1 merges a diverged head. A bare merge answers 409
// shallow_history naming r3; pull deepens with a frontier page of r3's
// unheld parent and no since, and gives the version an unbounded peer gives.
// The pointer stays at the head the first page named.
func TestPull_DeepensWhereABareMergeRefuses(t *testing.T) {
	p, r2, r3 := shallowFollower(t, true)
	resp := p.do(t, p.h, p.local, "merge", types.RevisionMergeParamsData{Prefix: "data/", RemoteVersion: r3})
	if v, ok := shallowVersion(resp); !ok || v != r3 {
		t.Fatalf("bare merge: %d %s; want 409 shallow_history naming r3", resp.Status, errCode(t, resp))
	}

	var deepen []types.RevisionFetchParamsData
	p.wrap = func(op string, params entity.Entity, resp *handler.Response) *handler.Response {
		if op == "fetch" {
			if fp, err := types.RevisionFetchParamsDataFromEntity(params); err == nil && len(fp.Frontier) > 0 {
				deepen = append(deepen, fp)
			}
		}
		return resp
	}
	resp = p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	if resp.Status != 200 {
		t.Fatalf("pull: %d %s; want 200 after a deepen", resp.Status, errCode(t, resp))
	}
	got, _ := types.RevisionMergeResultDataFromEntity(resp.Result)
	if len(deepen) == 0 || len(deepen[0].Frontier) != 1 || deepen[0].Frontier[0] != r2 || !deepen[0].Since.IsZero() || deepen[0].Depth != nil {
		t.Fatalf("deepen pages %+v; want a frontier of r2 alone, no since, no depth", deepen)
	}
	if ptr, _ := p.remoteRef(t); ptr != r3 {
		t.Errorf("pointer %s after the deepen; want r3, the head the first page named", ptr)
	}

	// Control: an unbounded follower pulls the same heads to the same version.
	q, _, _ := shallowFollower(t, false)
	resp = q.do(t, q.h, q.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: q.remoteID()})
	want, _ := types.RevisionMergeResultDataFromEntity(resp.Result)
	if resp.Status != 200 || want.Version.IsZero() || got.Version != want.Version {
		t.Fatalf("deepened pull made %s (%s); an unbounded pull made %s (%s)", got.Version, got.Status, want.Version, want.Status)
	}
}

// REV-SHALLOW-DEEPEN-2, second half: a remote that serves the deepen page
// without the boundary's parents → 502 incomplete_walk, missing_hash r2,
// declared_by r3. One deepen per boundary. The pointer stands.
func TestPull_ADeepenTheRemoteDoesNotServeIsAnIncompleteWalk(t *testing.T) {
	p, r2, r3 := shallowFollower(t, true)
	asked := 0
	p.wrap = func(op string, params entity.Entity, resp *handler.Response) *handler.Response {
		fp, err := types.RevisionFetchParamsDataFromEntity(params)
		if op != "fetch" || err != nil || len(fp.Frontier) == 0 {
			return resp
		}
		asked++
		hasMore := false
		root, _ := types.RevisionFetchResultData{Head: r3, HasMore: &hasMore}.ToEntity()
		env, _ := entity.Envelope{Root: root, Included: map[hash.Hash]entity.Entity{}}.ToEntity()
		return &handler.Response{Status: 200, Result: env}
	}
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 502 || ed.Code != "incomplete_walk" || ed.MissingHash != r2 || ed.DeclaredBy != r3 {
		t.Fatalf("pull: %d %+v; want 502 incomplete_walk missing r2 declared by r3", resp.Status, ed)
	}
	if asked != 1 {
		t.Errorf("asked the remote %d times for the same boundary; want one deepen", asked)
	}
	if ptr, _ := p.remoteRef(t); ptr != r3 {
		t.Errorf("pointer %s; the fetch half's pointer stands (FOLLOWING §11.3)", ptr)
	}
}

// REV-PULL-DEEPEN-404 (KEPT §3p.2): the remote answers the deepen's frontier,
// a parent its own version declared, with 404 version_not_found → 502
// incomplete_walk naming that parent and its declarer, never remote_refused.
func TestPull_ADeclaredFrontierAnswered404IsAnIncompleteWalk(t *testing.T) {
	p, r2, r3 := shallowFollower(t, true)
	p.wrap = func(op string, params entity.Entity, resp *handler.Response) *handler.Response {
		fp, err := types.RevisionFetchParamsDataFromEntity(params)
		if op != "fetch" || err != nil || len(fp.Frontier) == 0 {
			return resp
		}
		r, _ := handler.NewErrorResponse(404, "version_not_found", "not here")
		return r
	}
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 502 || ed.Code != "incomplete_walk" || ed.MissingHash != r2 || ed.DeclaredBy != r3 {
		t.Fatalf("pull: %d %+v; want 502 incomplete_walk missing r2 declared by r3", resp.Status, ed)
	}
}

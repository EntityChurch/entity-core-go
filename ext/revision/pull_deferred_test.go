package revision

import (
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The caller half of PROPOSAL-A-RESPONSE-THAT-STOPS-AT-THE-FRAME-BUDGET-DEFERS-
// THE-REST-AND-MISSING-STAYS-TERMINAL DRAFT 2 (§7 step 1) at pull's
// fetch-entities loop: it re-asks for `deferred` (D-4) and does not re-ask for
// `too_large` (D-5). go's fetch-entities does not defer yet (step 2), so the
// remote's answer is rewritten the way a DRAFT 2 responder would answer.

// rewriteFetchEntities rewrites a fetch-entities answer with f, which may move
// hashes out of found (and out of included) into the result's other lists.
func rewriteFetchEntities(t *testing.T, resp *handler.Response,
	f func(r *types.RevisionFetchEntitiesResultData, inc map[hash.Hash]entity.Entity)) *handler.Response {
	t.Helper()
	var env entity.Envelope
	if err := ecf.Decode(resp.Result.Data, &env); err != nil {
		t.Fatalf("decode fetch-entities envelope: %v", err)
	}
	r, err := types.RevisionFetchEntitiesResultDataFromEntity(env.Root)
	if err != nil {
		t.Fatalf("decode fetch-entities-result: %v", err)
	}
	f(&r, env.Included)
	root, _ := r.ToEntity()
	out, _ := entity.Envelope{Root: root, Included: env.Included}.ToEntity()
	return &handler.Response{Status: 200, Result: out}
}

func asked(t *testing.T, params entity.Entity) []hash.Hash {
	t.Helper()
	var p types.RevisionFetchEntitiesParamsData
	if err := ecf.Decode(params.Data, &p); err != nil {
		t.Fatalf("decode fetch-entities params: %v", err)
	}
	return p.Hashes
}

func seedThree(t *testing.T, p *revPair) (leaf hash.Hash) {
	storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"k": "1"})
	leaf = storeEntity(t, p.remote, "data/b", "test/document", map[string]string{"k": "2"})
	storeEntity(t, p.remote, "data/c", "test/document", map[string]string{"k": "3"})
	p.commitRemote(t)
	return leaf
}

// TestPull_ReasksDeferred: a remote that serves one entity per round and
// defers the rest completes the pull. This is what makes step 2 safe at go's
// pull.
func TestPull_ReasksDeferred(t *testing.T) {
	p := newRevPair(t)
	seedThree(t, p)
	rounds := 0
	p.wrap = func(op string, _ entity.Entity, resp *handler.Response) *handler.Response {
		if op != "fetch-entities" || resp.Status != 200 {
			return resp
		}
		rounds++
		return rewriteFetchEntities(t, resp, func(r *types.RevisionFetchEntitiesResultData, inc map[hash.Hash]entity.Entity) {
			if len(r.Found) <= 1 {
				return
			}
			for _, h := range r.Found[1:] {
				delete(inc, h)
				r.Deferred = append(r.Deferred, h)
			}
			r.Found = r.Found[:1]
		})
	}
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	if resp.Status != 200 {
		t.Fatalf("pull over a deferring remote: %d %s, want 200", resp.Status, errCode(t, resp))
	}
	if rounds < 2 {
		t.Fatalf("the remote deferred nothing (%d round): the test drove no re-ask", rounds)
	}
	if _, ok := p.remoteRef(t); !ok {
		t.Error("the pull wrote no remote reference")
	}
}

// TestPull_TooLargeStopsAndSaysWhy: an entity the remote lists in too_large
// ends the pull with 502 entity_too_large, is asked for once, and nothing is
// referenced.
//
// Mutation witness: drop the too_large check in transferTrie and the next
// round asks for the entity alone, gets nothing, and answers 502
// incomplete_fetch ("chain will retry"): the code and askedBig assertions red.
func TestPull_TooLargeStopsAndSaysWhy(t *testing.T) {
	p := newRevPair(t)
	big := seedThree(t, p)
	askedBig := 0
	p.wrap = func(op string, params entity.Entity, resp *handler.Response) *handler.Response {
		if op != "fetch-entities" || resp.Status != 200 {
			return resp
		}
		for _, h := range asked(t, params) {
			if h == big {
				askedBig++
			}
		}
		return rewriteFetchEntities(t, resp, func(r *types.RevisionFetchEntitiesResultData, inc map[hash.Hash]entity.Entity) {
			kept := r.Found[:0]
			for _, h := range r.Found {
				if h == big {
					delete(inc, h)
					r.Missing = append(r.Missing, h)
					r.TooLarge = append(r.TooLarge, h)
					continue
				}
				kept = append(kept, h)
			}
			r.Found = kept
		})
	}
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	if resp.Status != 502 || errCode(t, resp) != "entity_too_large" {
		t.Fatalf("pull with a too_large leaf: %d %s, want 502 %s", resp.Status, errCode(t, resp), "entity_too_large")
	}
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if !strings.Contains(ed.Message, "too large to fetch over this connection") {
		t.Errorf("the error must say why: %q", ed.Message)
	}
	if askedBig != 1 {
		t.Errorf("a too_large hash must not be asked for again on the connection: asked %d times", askedBig)
	}
	if _, ok := p.remoteRef(t); ok {
		t.Error("a reference was written onto a trie that is not here")
	}
}

type budgetConn struct{ b uint64 }

func (c budgetConn) EffectiveFrameBudget() uint64 { return c.b }

// bigDoc stores a document whose encoding is about n bytes.
func bigDoc(t *testing.T, p *revPair, path string, n int, seed byte) hash.Hash {
	t.Helper()
	body := make([]byte, n)
	for i := range body {
		body[i] = seed + byte(i*31+i/251)
	}
	return storeEntity(t, p.remote, path, "test/document", map[string][]byte{"b": body})
}

// TestFetchEntities_RespectsTheFrameBudget is step 2 at go's responder, end to
// end through pull (DEFER-FETCH-ENTITIES in-process): the remote's
// fetch-entities is bounded by its connection's budget, defers what does not
// fit (never missing), and the pull completes by re-asking.
//
// Mutation witness: make handleFetchEntities ignore the budget and the
// response carries every entity in one round — the deferred and round-count
// assertions red.
func TestFetchEntities_RespectsTheFrameBudget(t *testing.T) {
	p := newRevPair(t)
	for i := 0; i < 6; i++ {
		bigDoc(t, p, "data/d"+string(rune('a'+i)), 20000, byte(i))
	}
	p.commitRemote(t)
	// Room for about two documents beyond the envelope reserve.
	p.remote.ConnectionState = budgetConn{64*1024 + 80*64 + 45000}

	rounds, deferredSeen := 0, 0
	p.wrap = func(op string, _ entity.Entity, resp *handler.Response) *handler.Response {
		if op != "fetch-entities" || resp.Status != 200 {
			return resp
		}
		rounds++
		var env entity.Envelope
		if err := ecf.Decode(resp.Result.Data, &env); err != nil {
			t.Fatal(err)
		}
		r, err := types.RevisionFetchEntitiesResultDataFromEntity(env.Root)
		if err != nil {
			t.Fatal(err)
		}
		deferredSeen += len(r.Deferred)
		if len(r.TooLarge) != 0 {
			t.Errorf("nothing here is too large; got %d", len(r.TooLarge))
		}
		for _, h := range r.Deferred {
			for _, m := range r.Missing {
				if h == m {
					t.Error("a hash is in both deferred and missing")
				}
			}
		}
		return resp
	}
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	if resp.Status != 200 {
		t.Fatalf("pull over a bounded remote: %d %s, want 200", resp.Status, errCode(t, resp))
	}
	if deferredSeen == 0 || rounds < 3 {
		t.Fatalf("the remote must defer at its budget: %d deferred over %d rounds", deferredSeen, rounds)
	}
	if _, ok := p.remoteRef(t); !ok {
		t.Error("the pull wrote no remote reference")
	}
}

// TestFetchEntities_AnEntityAloneOverTheBudgetIsTooLarge: DEFER-TOO-LARGE and
// DEFER-PROGRESS in-process at go's responder. An entity larger than the whole
// budget is missing and too_large, the rest of the round still arrives, and
// the pull answers 502 entity_too_large without asking for it again.
func TestFetchEntities_AnEntityAloneOverTheBudgetIsTooLarge(t *testing.T) {
	p := newRevPair(t)
	bigDoc(t, p, "data/a", 200, 1)
	huge := bigDoc(t, p, "data/b", 120000, 2)
	bigDoc(t, p, "data/c", 200, 3)
	p.commitRemote(t)
	p.remote.ConnectionState = budgetConn{64*1024 + 80*64 + 50000}

	askedHuge, sawTooLarge := 0, false
	p.wrap = func(op string, params entity.Entity, resp *handler.Response) *handler.Response {
		if op != "fetch-entities" || resp.Status != 200 {
			return resp
		}
		for _, h := range asked(t, params) {
			if h == huge {
				askedHuge++
			}
		}
		var env entity.Envelope
		_ = ecf.Decode(resp.Result.Data, &env)
		r, _ := types.RevisionFetchEntitiesResultDataFromEntity(env.Root)
		for _, h := range r.TooLarge {
			if h == huge {
				sawTooLarge = true
				if len(r.Found) == 0 {
					t.Error("a round whose oversized entity is too_large must still make progress on the rest (D-2)")
				}
			}
		}
		return resp
	}
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	if !sawTooLarge {
		t.Fatal("the remote did not list the oversized entity in too_large")
	}
	if resp.Status != 502 || errCode(t, resp) != "entity_too_large" {
		t.Fatalf("pull: %d %s, want 502 %s", resp.Status, errCode(t, resp), "entity_too_large")
	}
	if askedHuge != 1 {
		t.Errorf("asked for the too_large entity %d times, want 1", askedHuge)
	}
}

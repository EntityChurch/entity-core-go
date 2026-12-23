package query

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core -P DRAFT 4 §5 (P-4…P-6, P-8) and companion DRAFT 3 §1.5 (Q-P-1…9):
// QUERY's authorizing entry is the first passing entry that admits the scope,
// the types and the count asked; when none does, the first that admits the
// scope and any named type; its terms apply whole. Mutations: authorize by
// the first passing entry (first-wins) → Q-P-1 and Q-P-2 red; merge the
// passing entries' terms → Q-P-3 answers secrets beyond 1, red; drop the
// fallback → Q-P-6 refused, red.

func (env *testEnv) findPassing(t *testing.T, expr types.QueryExpressionData, passing ...types.GrantEntry) (types.QueryResultData, uint, string) {
	t.Helper()
	paramEnt, err := expr.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	hctx := &handler.HandlerContext{Origin: handler.OriginPeer, Store: env.cs, LocationIndex: env.rawLI, LocalPeerID: env.peerID, PassingGrants: passing}
	if len(passing) > 0 {
		hctx.MatchingGrant = &passing[0]
	}
	resp, err := env.handler.Handle(context.Background(), &handler.Request{Operation: "find", Params: paramEnt, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		e, _ := types.ErrorDataFromEntity(resp.Result)
		return types.QueryResultData{}, resp.Status, e.Code
	}
	root, _ := unwrapEnvelope(t, resp)
	var result types.QueryResultData
	if err := ecf.Decode(root.Data, &result); err != nil {
		t.Fatal(err)
	}
	return result, 200, ""
}

func qEntry(t *testing.T, maxResults uint64, typeScope []string, contentStore bool) types.GrantEntry {
	g := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/query"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"find"}},
	}
	var c types.QueryConstraintsData
	if maxResults > 0 {
		c.MaxResults = &maxResults
	}
	if typeScope != nil {
		c.TypeScope = &types.CapabilityScope{Include: typeScope}
	}
	if c.MaxResults != nil || c.TypeScope != nil {
		g.Constraints = encodeCBOR(t, c)
	}
	if contentStore {
		g.Allowances = encodeCBOR(t, types.QueryAllowancesData{Scope: "content_store", ContentStoreTypes: &types.CapabilityScope{Include: []string{"*"}}})
	}
	return g
}

func u64(n uint64) *uint64 { return &n }

func seedTypes(t *testing.T, env *testEnv, secrets, users int) {
	for i := 0; i < secrets; i++ {
		env.put(t, "app/secrets/s"+itoa(i), makeEntity(t, "app/secret", userData{Name: "s" + itoa(i)}))
	}
	for i := 0; i < users; i++ {
		env.put(t, "app/users/u"+itoa(i), makeEntity(t, "app/user", userData{Name: "u" + itoa(i)}))
	}
}

func itoa(i int) string {
	const d = "0123456789"
	if i < 10 {
		return d[i : i+1]
	}
	return itoa(i/10) + d[i%10:i%10+1]
}

func onlyType(r types.QueryResultData, typ string) bool {
	for _, m := range r.Matches {
		if m.Type != typ {
			return false
		}
	}
	return true
}

// Q-P-1 / P-5: a query naming no type asks every type; an entry narrowing
// types does not hide one that admits them.
func TestQP1_ANamelessQueryReachesTheEntryThatAdmitsEveryType(t *testing.T) {
	env := newTestEnv(t)
	seedTypes(t, env, 3, 3)
	expr := types.QueryExpressionData{PathPrefix: "app/"}
	r, st, _ := env.findPassing(t, expr, qEntry(t, 0, []string{"app/user"}, false), qEntry(t, 0, nil, false))
	if st != 200 || r.Total != 6 {
		t.Errorf("Q-P-1: answered %d with %d results, want 200 with 6 (every type)", st, r.Total)
	}
	r, st, _ = env.findPassing(t, expr, qEntry(t, 0, []string{"app/user"}, false))
	if st != 200 || r.Total != 3 || !onlyType(r, "app/user") {
		t.Errorf("Q-P-1 control: answered %d with %d results, want app/user only (3)", st, r.Total)
	}
}

// Q-P-2 / P-6: a narrowing term reaches the entry that admits as asked, and
// the answer is bounded at the ask, never at the larger entry's value.
func TestQP2_ALimitReachesTheEntryThatAdmitsIt(t *testing.T) {
	env := newTestEnv(t)
	seedTypes(t, env, 0, 60)
	expr := types.QueryExpressionData{TypeFilter: "app/user", Limit: u64(50)}
	r, st, _ := env.findPassing(t, expr, qEntry(t, 10, nil, false), qEntry(t, 1000, nil, false))
	if st != 200 || len(r.Matches) != 50 {
		t.Errorf("Q-P-2: answered %d with %d matches, want 50", st, len(r.Matches))
	}
	r, _, _ = env.findPassing(t, expr, qEntry(t, 10, nil, false))
	if len(r.Matches) != 10 {
		t.Errorf("Q-P-2 control: %d matches, want 10", len(r.Matches))
	}
}

// Q-P-3 / P-4: the authorizing entry's terms apply whole; never one entry's
// type_scope with another's max_results.
func TestQP3_TheAuthorizingEntrysTermsApplyWhole(t *testing.T) {
	env := newTestEnv(t)
	seedTypes(t, env, 5, 5)
	expr := types.QueryExpressionData{TypeFilter: "app/secret", Limit: u64(500)}
	r, st, _ := env.findPassing(t, expr, qEntry(t, 1, []string{"app/secret"}, false), qEntry(t, 1000, []string{"app/user"}, false))
	if st != 200 || len(r.Matches) != 1 || !onlyType(r, "app/secret") {
		t.Errorf("Q-P-3: answered %d with %d matches, want 1 app/secret", st, len(r.Matches))
	}
}

// Q-P-4: content_store is admitted by the entry that carries it, in either
// order; a query naming no scope against it alone is a tree query (§1.6).
func TestQP4_AContentStoreQueryReachesTheEntryThatAllowsIt(t *testing.T) {
	env := newTestEnv(t)
	seedTypes(t, env, 0, 2)
	cs := qEntry(t, 0, nil, true) // DRAFT 3: allowances {scope, content_store_types: ["*"]}, no type_scope
	plain := qEntry(t, 0, nil, false)
	expr := types.QueryExpressionData{TypeFilter: "app/user", Scope: "content_store"}
	for name, passing := range map[string][]types.GrantEntry{"plain first": {plain, cs}, "reversed": {cs, plain}} {
		if _, st, code := env.findPassing(t, expr, passing...); st != 200 {
			t.Errorf("Q-P-4 (%s): answered %d %s, want 200", name, st, code)
		}
	}
	if _, st, code := env.findPassing(t, types.QueryExpressionData{TypeFilter: "app/user"}, cs); st != 200 {
		t.Errorf("Q-P-4: a query naming no scope against the content_store entry alone answered %d %s, want 200 (tree)", st, code)
	}
}

// Q-P-5: content_store with no entry allowing it is 403 scope_not_authorized;
// a scope that is neither is 400 invalid_scope.
func TestQP5_AScopeNoEntryAllowsIsRefused(t *testing.T) {
	env := newTestEnv(t)
	plain := qEntry(t, 0, nil, false)
	if _, st, code := env.findPassing(t, types.QueryExpressionData{TypeFilter: "app/user", Scope: "content_store"}, plain); st != 403 || code != "scope_not_authorized" {
		t.Errorf("Q-P-5: answered %d %s, want 403 scope_not_authorized", st, code)
	}
	if _, st, code := env.findPassing(t, types.QueryExpressionData{TypeFilter: "app/user", Scope: "disk"}, plain); st != 400 || code != "invalid_scope" {
		t.Errorf("Q-P-5: scope disk answered %d %s, want 400 invalid_scope", st, code)
	}
}

// Q-P-6 / P-8: when no entry admits as asked, order decides which entry
// narrows. Both answers are the rule working.
func TestQP6_OrderDecidesWhichEntryNarrowsOnlyWhenNoneAdmits(t *testing.T) {
	env := newTestEnv(t)
	seedTypes(t, env, 5, 5)
	secret := qEntry(t, 1, []string{"app/secret"}, false)
	user := qEntry(t, 1000, []string{"app/user"}, false)
	expr := types.QueryExpressionData{PathPrefix: "app/", Limit: u64(500)}
	r, st, _ := env.findPassing(t, expr, secret, user)
	if st != 200 || len(r.Matches) != 1 || !onlyType(r, "app/secret") {
		t.Errorf("Q-P-6: answered %d with %d matches, want 1 app/secret", st, len(r.Matches))
	}
	r, st, _ = env.findPassing(t, expr, user, secret)
	if st != 200 || len(r.Matches) != 5 || !onlyType(r, "app/user") {
		t.Errorf("Q-P-6 reversed: answered %d with %d matches, want 5 app/user", st, len(r.Matches))
	}
}

// csEntry is a content-store entry: allowances.scope content_store, its
// content_store_types if non-nil, and a type_scope constraint if non-nil.
func csEntry(t *testing.T, contentStoreTypes, typeScope []string) types.GrantEntry {
	g := qEntry(t, 0, typeScope, false)
	a := types.QueryAllowancesData{Scope: "content_store"}
	if contentStoreTypes != nil {
		a.ContentStoreTypes = &types.CapabilityScope{Include: contentStoreTypes}
	}
	g.Allowances = encodeCBOR(t, a)
	return g
}

// Q-P-7 (core -P DRAFT 4 §1a, B-566): a delegate that ADDS a type_scope to
// its holder's content-store entry reaches nothing the holder is refused.
// Both are refused content_store_requires_types. Mutation: admit the content
// store on type_scope's presence (landed QUERY 1.12 step 2) → the delegate
// is admitted, red.
func TestQP7_ADelegateAddingATypeScopeDoesNotReachTheContentStore(t *testing.T) {
	env := newTestEnv(t)
	seedTypes(t, env, 0, 2)
	expr := types.QueryExpressionData{TypeFilter: "app/user", Scope: "content_store"}
	for name, g := range map[string]types.GrantEntry{
		"holder":   csEntry(t, nil, nil),
		"delegate": csEntry(t, nil, []string{"*"}),
	} {
		if _, st, code := env.findPassing(t, expr, g); st != 403 || code != "content_store_requires_types" {
			t.Errorf("Q-P-7 (%s): answered %d %s, want 403 content_store_requires_types", name, st, code)
		}
	}
}

// Q-P-8 (core -P DRAFT 4 §1a): a max_results above MAX_QUERY_LIMIT reads as
// it, in what the entry admits and in what it answers. Mutation: admit on
// the present value → [{secret, 1e6}, {user}] picks the first for a
// 50,000 ask, so the reversed order answers secrets; red.
func TestQP8_AMaxResultsAboveTheCeilingReadsAsTheCeiling(t *testing.T) {
	env := newTestEnv(t)
	seedTypes(t, env, 3, 3)
	big := qEntry(t, 1000000, []string{"app/secret"}, false)
	user := qEntry(t, 0, []string{"app/user"}, false)
	if !(qEntryAdmitsCount(t, big, 50000) == false && qEntryAdmitsCount(t, big, MaxQueryLimit)) {
		t.Errorf("Q-P-8: an entry with max_results 1,000,000 admits a count of 50,000, or refuses MAX_QUERY_LIMIT")
	}
	// Neither entry admits 50,000; the first admitting all else narrows,
	// whichever it is, and never above MAX_QUERY_LIMIT.
	expr := types.QueryExpressionData{PathPrefix: "app/", Limit: u64(50000)}
	r, st, _ := env.findPassing(t, expr, big, user)
	if st != 200 || r.Total != 3 || !onlyType(r, "app/secret") {
		t.Errorf("Q-P-8: answered %d, %d results, want the first entry narrowing (3 app/secret)", st, r.Total)
	}
	r, st, _ = env.findPassing(t, expr, user, big)
	if st != 200 || r.Total != 3 || !onlyType(r, "app/user") {
		t.Errorf("Q-P-8 reversed: answered %d, %d results, want app/user narrowing (3): an entry whose max_results is above the ceiling admitted 50,000", st, r.Total)
	}
}

func qEntryAdmitsCount(t *testing.T, g types.GrantEntry, n int) bool {
	q, err := readQueryEntry(g)
	if err != nil {
		t.Fatal(err)
	}
	return q.admitsCount(n)
}

// Q-P-9: a named glob type_filter that type_scope covers only in part is
// refused, never filtered; naming none is admitted and filtered. And count
// asks no count: max_results neither admits nor narrows it.
func TestQP9_APartlyCoveredGlobIsRefusedAndCountAsksNoCount(t *testing.T) {
	env := newTestEnv(t)
	seedTypes(t, env, 2, 3)
	g := qEntry(t, 0, nil, false)
	g.Constraints = encodeCBOR(t, types.QueryConstraintsData{TypeScope: &types.CapabilityScope{Include: []string{"app/*"}, Exclude: []string{"app/secret"}}})
	if _, st, code := env.findPassing(t, types.QueryExpressionData{TypeFilter: "app/*"}, g); st != 403 || code != "type_not_authorized" {
		t.Errorf("Q-P-9: a named app/* partly excluded answered %d %s, want 403 type_not_authorized", st, code)
	}
	r, st, _ := env.findPassing(t, types.QueryExpressionData{PathPrefix: "app/"}, g)
	if st != 200 || r.Total != 3 || !onlyType(r, "app/user") {
		t.Errorf("Q-P-9: naming no type_filter answered %d with %d results, want 3 app/user", st, r.Total)
	}
	one := qEntry(t, 1, nil, false)
	one.Operations = types.CapabilityScope{Include: []string{"count"}}
	if n, st := env.countPassing(t, types.QueryExpressionData{TypeFilter: "app/user", Limit: u64(5)}, one); st != 200 || n != 3 {
		t.Errorf("Q-P-9: count under max_results 1 answered %d with %d, want 3", st, n)
	}
}

// Q-P-10 (companion DRAFT 3 Amendment 1, ruled as go built it): for a
// content-store query, allowances.content_store_types admits or refuses a
// named type_filter as type_scope does. If it only filtered pathless
// results, a query that named its types would be answered by whichever
// entry came first. Mutation: drop the content_store_types condition from
// admitsTypes → the first order answers without the pathless app/secret,
// the reversed with it; red.
func TestQP10_ContentStoreTypesAdmitsANamedFilterAsTypeScopeDoes(t *testing.T) {
	env := newTestEnv(t)
	pathless := makeEntity(t, "app/secret", userData{Name: "unbound"})
	ph, err := env.cs.Put(pathless)
	if err != nil {
		t.Fatal(err)
	}
	env.handler.typeIdx = withPathless{env.handler.typeIdx, "app/secret", ph}
	userOnly := csEntry(t, []string{"app/user"}, nil)
	every := csEntry(t, []string{"*"}, nil)
	expr := types.QueryExpressionData{TypeFilter: "app/secret", Scope: "content_store"}
	for name, passing := range map[string][]types.GrantEntry{"user-only first": {userOnly, every}, "every first": {every, userOnly}} {
		r, st, code := env.findPassing(t, expr, passing...)
		if st != 200 || r.Total != 1 {
			t.Errorf("(%s): answered %d %s with %d results, want 200 with the pathless app/secret", name, st, code, r.Total)
		}
	}
	if _, st, code := env.findPassing(t, expr, userOnly); st != 403 || code != "type_not_authorized" {
		t.Errorf("control: content_store_types [app/user] alone answered %d %s to a named app/secret, want 403 type_not_authorized", st, code)
	}
	// A named glob it covers only in part is refused too, as Q-P-9 refuses
	// one type_scope covers in part.
	if _, st, code := env.findPassing(t, types.QueryExpressionData{TypeFilter: "app/*", Scope: "content_store"}, userOnly); st != 403 || code != "type_not_authorized" {
		t.Errorf("a named app/* under content_store_types [app/user] answered %d %s, want 403 type_not_authorized", st, code)
	}
}

func (env *testEnv) countPassing(t *testing.T, expr types.QueryExpressionData, passing ...types.GrantEntry) (uint64, uint) {
	t.Helper()
	paramEnt, err := expr.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	hctx := &handler.HandlerContext{Origin: handler.OriginPeer, Store: env.cs, LocationIndex: env.rawLI, LocalPeerID: env.peerID, PassingGrants: passing}
	resp, err := env.handler.Handle(context.Background(), &handler.Request{Operation: "count", Params: paramEnt, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		return 0, resp.Status
	}
	var n uint64
	if err := ecf.Decode(resp.Result.Data, &n); err != nil {
		t.Fatal(err)
	}
	return n, 200
}

// withPathless is a type index that also holds one entity with no path, as
// a content-store index would (QUERY §8). go's own index is fed by the tree
// only, so this is the one way a pathless result reaches step 6a here.
type withPathless struct {
	store.TypeIndex
	typ string
	h   hash.Hash
}

func (w withPathless) Lookup(typeName string) []store.TypeIndexEntry {
	out := w.TypeIndex.Lookup(typeName)
	if typeName == w.typ {
		out = append(out, store.TypeIndexEntry{Hash: w.h})
	}
	return out
}

// P-11 (core -P DRAFT 4 Am. 1, §1a's last sentence; companion §1.2): an
// allowances value QUERY cannot read is absent for that key, and the
// entry's other terms stand. Under {scope: content_store,
// content_store_types: {include: ["*"], frobnicate: 1}}, a content-store
// find is refused content_store_requires_types and a find naming no scope
// is admitted. Control: the same unknown field in constraints.type_scope
// makes the entry unreadable, and both finds are refused. Mutation: read an
// unreadable content_store_types as the whole entry unreadable (go's
// reading until Am. 1) → the scopeless find is refused; red.
func TestP11_AnUnreadableAllowanceIsAbsentForItsKey(t *testing.T) {
	env := newTestEnv(t)
	seedTypes(t, env, 0, 2)
	odd := map[string]any{"include": []string{"*"}, "frobnicate": 1}
	g := qEntry(t, 0, nil, false)
	g.Allowances = encodeCBOR(t, map[string]any{"scope": "content_store", "content_store_types": odd})
	if _, st, code := env.findPassing(t, types.QueryExpressionData{TypeFilter: "app/user", Scope: "content_store"}, g); st != 403 || code != "content_store_requires_types" {
		t.Errorf("P-11: a content-store find answered %d %s, want 403 content_store_requires_types", st, code)
	}
	if r, st, code := env.findPassing(t, types.QueryExpressionData{TypeFilter: "app/user"}, g); st != 200 || r.Total != 2 {
		t.Errorf("P-11: a find naming no scope answered %d %s with %d results, want 200 with 2 (the entry's other terms stand)", st, code, r.Total)
	}
	// A value that is not an id-scope at all is absent too.
	g.Allowances = encodeCBOR(t, map[string]any{"scope": "content_store", "content_store_types": "app/*"})
	if _, st, code := env.findPassing(t, types.QueryExpressionData{TypeFilter: "app/user", Scope: "content_store"}, g); st != 403 || code != "content_store_requires_types" {
		t.Errorf("P-11 (not an id-scope): a content-store find answered %d %s, want 403 content_store_requires_types", st, code)
	}
	if _, st, code := env.findPassing(t, types.QueryExpressionData{TypeFilter: "app/user"}, g); st != 200 {
		t.Errorf("P-11 (not an id-scope): a find naming no scope answered %d %s, want 200", st, code)
	}
	// Both arms through core's passing filter, where an unreadable
	// constraint is judged (S-13): an allowance is never judged there, so
	// the entry above reaches QUERY.
	if len(env.corePassing(t, g)) != 1 {
		t.Error("P-11: core dropped an entry whose only unreadable term is an allowance")
	}
	ctl := qEntry(t, 0, nil, false)
	ctl.Constraints = encodeCBOR(t, map[string]any{"type_scope": odd})
	ctl.Allowances = encodeCBOR(t, types.QueryAllowancesData{Scope: "content_store", ContentStoreTypes: &types.CapabilityScope{Include: []string{"*"}}})
	if len(env.corePassing(t, ctl)) != 0 {
		t.Error("P-11 control: an entry with an unreadable type_scope passed core's check, want it unreadable for QUERY (both finds refused)")
	}
}

// corePassing is the entries of grants core's check_permission passes to
// QUERY for a find over app/, with QUERY's declared keys and its
// ConstraintValueUnderstood, as dispatch runs it.
func (env *testEnv) corePassing(t *testing.T, grants ...types.GrantEntry) []types.GrantEntry {
	t.Helper()
	req := types.ExecuteData{Operation: "find", Resource: &types.ResourceTarget{Targets: []string{"/" + string(env.peerID) + "/app/"}}}
	tok := types.CapabilityTokenData{Grants: grants}
	return capability.ScopePassingGrantsForHandler(req, tok, handlerPattern, env.peerID, env.peerID, env.handler.ConstraintKeys(), env.handler.ConstraintValueUnderstood)
}

// Q-P-11 (companion Am. 2; rust A-P-1): a limit above MAX_QUERY_LIMIT is
// asked at it, as every entry's max_results is read (§1a), so the entry
// with no max_results is reached in either order. Mutation: drop the clamp
// on asked.count → no entry admits 50,000 and the ten-result entry first
// answers 10; red.
func TestQP11_ALimitAboveTheCeilingReachesTheEntryThatAdmitsTheCeiling(t *testing.T) {
	env := newTestEnv(t)
	seedTypes(t, env, 0, 60)
	expr := types.QueryExpressionData{TypeFilter: "app/user", Limit: u64(50000)}
	small, plain := qEntry(t, 10, nil, false), qEntry(t, 0, nil, false)
	for name, p := range map[string][]types.GrantEntry{"small first": {small, plain}, "reversed": {plain, small}} {
		if r, st, _ := env.findPassing(t, expr, p...); st != 200 || len(r.Matches) != 60 {
			t.Errorf("Q-P-11 (%s): answered %d with %d matches, want 60", name, st, len(r.Matches))
		}
	}
	if r, _, _ := env.findPassing(t, expr, small); len(r.Matches) != 10 {
		t.Errorf("Q-P-11 control: %d matches, want 10", len(r.Matches))
	}
}

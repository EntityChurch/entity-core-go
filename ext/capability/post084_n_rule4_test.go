package capability

import (
	"context"
	"testing"

	corecap "go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// nFixture is a peer and a presented chain built below its root: the root
// this peer issued to A, and links A and B delegate, so the presented leaf is
// a DELEGATED link (a for-every-X MUST driven at a non-cheapest X), its
// ancestors arriving in the request's `included`.
type nFixture struct {
	t        *testing.T
	h        *Handler
	kp       crypto.Keypair
	cs       store.ContentStore
	li       store.LocationIndex
	identity entity.Entity
	a, b, c  entity.Entity // identities: A holds the root, B and C below
	now      uint64
}

func newNFixture(t *testing.T) *nFixture {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	f := &nFixture{t: t, kp: kp, identity: identity, now: corecap.FreshnessNow()}
	for _, p := range []*entity.Entity{&f.a, &f.b, &f.c} {
		k, _ := crypto.Generate()
		*p, _ = k.IdentityEntity()
	}
	f.cs = store.NewMemoryContentStore()
	for _, e := range []entity.Entity{identity, f.a, f.b, f.c} {
		if _, err := f.cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	f.li = store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	f.h = NewHandler()
	f.h.SetupAuthority(kp, identity)
	return f
}

// wide covers what the rows ask for, in this peer's namespace.
func (f *nFixture) wide() []types.GrantEntry {
	return []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + string(f.kp.PeerID()) + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}
}

func (f *nFixture) link(granter, grantee entity.Entity, parent *entity.Entity, cav *types.DelegationCaveats, expires *uint64) entity.Entity {
	f.t.Helper()
	d := types.CapabilityTokenData{Grants: f.wide(), Granter: types.SingleSigGranter(granter.ContentHash),
		Grantee: grantee.ContentHash, CreatedAt: f.now - 1000, ExpiresAt: expires, DelegationCaveats: cav, Nonce: corecap.NewNonce()}
	if parent != nil {
		p := parent.ContentHash
		d.Parent = &p
	}
	e, err := d.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	return e
}

// chain2 is root(this peer → A) → leaf(A → B, cav): the presented leaf is
// one delegation below the root.
func (f *nFixture) chain2(cav *types.DelegationCaveats, leafExpires *uint64) (leaf entity.Entity, included map[hash.Hash]entity.Entity) {
	root := f.link(f.identity, f.a, nil, nil, nil)
	leaf = f.link(f.a, f.b, &root, cav, leafExpires)
	return leaf, map[hash.Hash]entity.Entity{root.ContentHash: root}
}

// chain3 is root(this peer → A) → mid(A → B, cav) → leaf(B → C).
func (f *nFixture) chain3(cav *types.DelegationCaveats) (leaf entity.Entity, included map[hash.Hash]entity.Entity) {
	root := f.link(f.identity, f.a, nil, nil, nil)
	mid := f.link(f.a, f.b, &root, cav, nil)
	leaf = f.link(f.b, f.c, &mid, nil, nil)
	return leaf, map[hash.Hash]entity.Entity{root.ContentHash: root, mid.ContentHash: mid}
}

func (f *nFixture) do(op string, params entity.Entity, presented entity.Entity, included map[hash.Hash]entity.Entity) (*handler.Response, uint, string) {
	f.t.Helper()
	cd, _ := types.CapabilityTokenDataFromEntity(presented)
	hctx := &handler.HandlerContext{Store: f.cs, LocationIndex: f.li, LocalPeerID: f.kp.PeerID(), LocalIdentityHash: f.identity.ContentHash,
		AuthorHash: cd.Grantee, CallerCapability: presented, HandlerPattern: "system/capability", Included: included}
	resp, err := f.h.Handle(context.Background(), &handler.Request{Operation: op, Params: params, Context: hctx})
	if err != nil {
		f.t.Fatal(err)
	}
	code := ""
	if resp.Status != 200 {
		if e, err := types.ErrorDataFromEntity(resp.Result); err == nil {
			code = e.Code
		}
	}
	return resp, resp.Status, code
}

func (f *nFixture) requestParams(ttl *uint64) entity.Entity {
	f.t.Helper()
	e, err := types.CapabilityRequestData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + string(f.kp.PeerID()) + "/app/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}, TTLMs: ttl}.ToEntity()
	if err != nil {
		f.t.Fatal(err)
	}
	return e
}

// minted is the token a 200 request returned.
func minted(t *testing.T, resp *handler.Response) types.CapabilityTokenData {
	t.Helper()
	var g types.CapabilityGrantData
	if err := ecf.Decode(resp.Result.Data, &g); err != nil {
		t.Fatal(err)
	}
	ent, ok := resp.Included[g.Token]
	if !ok {
		t.Fatal("the response does not carry the minted token")
	}
	d, err := types.CapabilityTokenDataFromEntity(ent)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func depthOf(d types.CapabilityTokenData) *uint64 {
	if d.DelegationCaveats == nil {
		return nil
	}
	return d.DelegationCaveats.MaxDelegationDepth
}

// TestPost084NRule4_RequestIsJudgedAsADelegationFromTheLeaf is core -N
// DRAFT 1 rule 4 at `request` (§6.2 step 2a; rows CAVEAT-MINT-1, -3, -4, -5 in
// process), driven at a delegated leaf. The minted token carries the depth
// that remains and lives within the least max_delegation_ttl; a caveat that
// forbids a child refuses 403 capability_denied and mints nothing.
//
// Red before: request read scope, time and revocation only, so every row
// answered 200 with a caveat-free token.
func TestPost084NRule4_RequestIsJudgedAsADelegationFromTheLeaf(t *testing.T) {
	f := newNFixture(t)
	issued := func() int { return len(f.li.List("system/capability/issued")) }

	// CAVEAT-MINT-1: no_delegation on the leaf.
	yes := true
	leaf, inc := f.chain2(&types.DelegationCaveats{NoDelegation: &yes}, nil)
	before := issued()
	if _, st, code := f.do("request", f.requestParams(nil), leaf, inc); st != 403 || code != "capability_denied" {
		t.Errorf("CAVEAT-MINT-1: request under a no_delegation leaf: %d %q, want 403 capability_denied", st, code)
	}
	if issued() != before {
		t.Error("CAVEAT-MINT-1: a refused request wrote an issuance record")
	}
	leaf, inc = f.chain2(nil, nil)
	resp, st, code := f.do("request", f.requestParams(nil), leaf, inc)
	if st != 200 {
		t.Fatalf("CAVEAT-MINT-1 control: request under a caveat-free leaf: %d %q, want 200", st, code)
	}
	if d := minted(t, resp); d.DelegationCaveats != nil {
		t.Errorf("CAVEAT-MINT-1 control: a caveat-free chain minted delegation_caveats %+v", d.DelegationCaveats)
	}

	// CAVEAT-MINT-3: the leaf carries max_delegation_depth 2 → the token 1;
	// 1 → the token 0.
	for _, tc := range []struct{ leafDepth, want uint64 }{{2, 1}, {1, 0}} {
		d := tc.leafDepth
		leaf, inc = f.chain2(&types.DelegationCaveats{MaxDelegationDepth: &d}, nil)
		resp, st, code = f.do("request", f.requestParams(nil), leaf, inc)
		if st != 200 {
			t.Fatalf("CAVEAT-MINT-3: leaf depth %d: %d %q, want 200", d, st, code)
		}
		if got := depthOf(minted(t, resp)); got == nil || *got != tc.want {
			t.Errorf("CAVEAT-MINT-3: leaf depth %d: the token carries %v, want max_delegation_depth %d", d, got, tc.want)
		}
	}

	// CAVEAT-MINT-5: depth 2 one hop above the leaf → the token 0; depth 1
	// there → the chain is admitted, the mint refused.
	for _, tc := range []struct {
		midDepth uint64
		deny     bool
	}{{2, false}, {1, true}} {
		d := tc.midDepth
		leaf, inc = f.chain3(&types.DelegationCaveats{MaxDelegationDepth: &d})
		resp, st, code = f.do("request", f.requestParams(nil), leaf, inc)
		if tc.deny {
			if st != 403 || code != "capability_denied" {
				t.Errorf("CAVEAT-MINT-5 control: depth 1 one hop above the leaf: %d %q, want 403 capability_denied", st, code)
			}
			continue
		}
		if st != 200 {
			t.Fatalf("CAVEAT-MINT-5: %d %q, want 200", st, code)
		}
		if got := depthOf(minted(t, resp)); got == nil || *got != 0 {
			t.Errorf("CAVEAT-MINT-5: the token carries %v, want max_delegation_depth 0 (2 − 2)", got)
		}
	}

	// CAVEAT-MINT-4: max_delegation_ttl 60000 on a leaf expiring a day out;
	// a request for an hour → exactly created_at + 60000, no ttl carried.
	day := f.now + 86_400_000
	hour := uint64(3_600_000)
	ttl := uint64(60_000)
	leaf, inc = f.chain2(&types.DelegationCaveats{MaxDelegationTTL: &ttl}, &day)
	resp, st, code = f.do("request", f.requestParams(&hour), leaf, inc)
	if st != 200 {
		t.Fatalf("CAVEAT-MINT-4: %d %q, want 200 (a ttl caveat clamps, never refuses)", st, code)
	}
	if d := minted(t, resp); d.ExpiresAt == nil || *d.ExpiresAt != d.CreatedAt+ttl || d.DelegationCaveats != nil {
		t.Errorf("CAVEAT-MINT-4: expires_at %v (created_at %d), caveats %+v; want exactly created_at + 60000 and none carried", d.ExpiresAt, d.CreatedAt, d.DelegationCaveats)
	}
	leaf, inc = f.chain2(nil, &day)
	resp, st, _ = f.do("request", f.requestParams(&hour), leaf, inc)
	if d := minted(t, resp); st != 200 || d.ExpiresAt == nil || *d.ExpiresAt != d.CreatedAt+hour {
		t.Errorf("CAVEAT-MINT-4 control: expires_at %v, want exactly created_at + 3600000", d.ExpiresAt)
	}
}

// TestPost084NRule4_ConfigureIsJudgedAsADelegationFromTheLeaf is rule 4 at
// `configure` (CAVEAT-MINT-2 and -6's control, in process): an entry for
// another peer under a no_delegation leaf is refused 403 capability_denied
// and nothing is written; the withdrawal form (grants: []) passes nothing on
// and is written. Order (-N configure's Order): rule 4 answers before
// scope_exceeds_authority, so an entry both caveat-forbidden and beyond the
// leaf is capability_denied.
func TestPost084NRule4_ConfigureIsJudgedAsADelegationFromTheLeaf(t *testing.T) {
	f := newNFixture(t)
	other := hexOf(f.c.ContentHash)
	entry := func(grants []types.GrantEntry) entity.Entity {
		t.Helper()
		e, err := types.CapabilityPolicyEntryData{PeerPattern: other, Grants: grants}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	read := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + string(f.kp.PeerID()) + "/app/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}
	beyond := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}
	path := PolicyPathPrefix + "/" + other
	yes := true
	leaf, inc := f.chain2(&types.DelegationCaveats{NoDelegation: &yes}, nil)
	if _, st, code := f.do("configure", entry(read), leaf, inc); st != 403 || code != "capability_denied" {
		t.Errorf("CAVEAT-MINT-2: configure under a no_delegation leaf: %d %q, want 403 capability_denied", st, code)
	}
	if _, bound := f.li.Get(path); bound {
		t.Fatal("CAVEAT-MINT-2: a refused configure wrote the entry")
	}
	if _, st, code := f.do("configure", entry(beyond), leaf, inc); st != 403 || code != "capability_denied" {
		t.Errorf("order: an entry caveat-forbidden and beyond the leaf: %d %q, want 403 capability_denied (rule 4 before scope)", st, code)
	}
	if _, st, code := f.do("configure", entry([]types.GrantEntry{}), leaf, inc); st != 200 {
		t.Errorf("CAVEAT-MINT-6 control: the withdrawal form under a no_delegation leaf: %d %q, want 200", st, code)
	}
	if _, bound := f.li.Get(path); !bound {
		t.Error("CAVEAT-MINT-6 control: the withdrawal entry was not written")
	}
	leaf, inc = f.chain2(nil, nil)
	if _, st, code := f.do("configure", entry(read), leaf, inc); st != 200 {
		t.Errorf("CAVEAT-MINT-2 control: configure under a caveat-free leaf: %d %q, want 200", st, code)
	}
}

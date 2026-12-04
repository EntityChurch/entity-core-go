package capability

import (
	"context"
	"reflect"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// mintFrameFixture is proposal POST-0.8.3.31-A §5's AUTHZ-MINT-FOREIGN-GRANTER-
// SUBSET-1 at the handler: P is this peer, X a foreign granter, C the caller
// (C ≠ X). The presented leaf L is X→C; its resource patterns read in X's
// frame. What P mints reads in P's (§5.5a surface 4).
type mintFrameFixture struct {
	h         *Handler
	p, x, x2  crypto.Keypair
	pID, xID  entity.Entity
	x2ID, cID entity.Entity
	cs        store.ContentStore
	li        store.LocationIndex
	expiresAt uint64
}

func newMintFrameFixture(t *testing.T) *mintFrameFixture {
	t.Helper()
	f := &mintFrameFixture{expiresAt: uint64(time.Now().UnixMilli()) + 3_600_000}
	var c crypto.Keypair
	for _, kp := range []*crypto.Keypair{&f.p, &f.x, &f.x2, &c} {
		k, err := crypto.Generate()
		if err != nil {
			t.Fatal(err)
		}
		*kp = k
	}
	f.pID, _ = f.p.IdentityEntity()
	f.xID, _ = f.x.IdentityEntity()
	f.x2ID, _ = f.x2.IdentityEntity()
	f.cID, _ = c.IdentityEntity()
	f.cs = store.NewMemoryContentStore()
	for _, e := range []entity.Entity{f.pID, f.xID, f.x2ID, f.cID} {
		if _, err := f.cs.Put(e); err != nil {
			t.Fatal(err)
		}
	}
	f.li = store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(f.p.PeerID()))
	f.h = NewHandler()
	f.h.SetupAuthority(f.p, f.pID)
	return f
}

func treePut(include []string, exclude []string) types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: include, Exclude: exclude},
		Operations: types.CapabilityScope{Include: []string{"put"}},
	}
}

// leaf is the caller's presented capability, granted by `granter` to C. The
// request grant rides beside the tree grant so the leaf could also authorize
// the request itself; only the tree grant is asked for.
func (f *mintFrameFixture) leaf(t *testing.T, granter entity.Entity, g types.GrantEntry) entity.Entity {
	t.Helper()
	ent, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{g},
		Granter:   types.SingleSigGranter(granter.ContentHash),
		Grantee:   f.cID.ContentHash,
		CreatedAt: uint64(time.Now().UnixMilli()) - 1000,
		ExpiresAt: &f.expiresAt,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return ent
}

// request asks P to mint `ask` presenting `presented`, returning the status,
// the code, and the minted token's grants on 200.
func (f *mintFrameFixture) request(t *testing.T, presented entity.Entity, ask types.GrantEntry) (uint, string, []types.GrantEntry) {
	t.Helper()
	params, err := types.CapabilityRequestData{Grants: []types.GrantEntry{ask}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	hctx := &handler.HandlerContext{Store: f.cs, LocationIndex: f.li, LocalPeerID: f.p.PeerID(),
		AuthorHash: f.cID.ContentHash, CallerCapability: presented}
	resp, err := f.h.Handle(context.Background(), &handler.Request{Operation: "request", Params: params, Context: hctx})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		var e types.ErrorData
		_ = ecf.Decode(resp.Result.Data, &e)
		return resp.Status, e.Code, nil
	}
	var g types.CapabilityGrantData
	if err := ecf.Decode(resp.Result.Data, &g); err != nil {
		t.Fatal(err)
	}
	tok, ok := resp.Included[g.Token]
	if !ok {
		t.Fatal("200 with no minted token in included")
	}
	td, err := types.CapabilityTokenDataFromEntity(tok)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := td.Granter.SingleHash(); h != f.pID.ContentHash {
		t.Fatal("the minted token's granter is not P")
	}
	return 200, "", td.Grants
}

// TestRequestMintIsJudgedInTheFrameItsGrantWasWrittenIn is proposal
// POST-0.8.3.31-A §1 (X-12) at go's `request`: canon(ask, P) ⊆ canon(L,
// granter(L)), resources only. Arms A–H of §5. Before the fix go read both
// sides locally: A, A′, B″ and E minted (escalation) and B, B′ refused.
func TestRequestMintIsJudgedInTheFrameItsGrantWasWrittenIn(t *testing.T) {
	f := newMintFrameFixture(t)
	P, X, X2 := string(f.p.PeerID()), string(f.x.PeerID()), string(f.x2.PeerID())
	inc := func(s ...string) []string { return s }

	for _, tc := range []struct {
		arm     string
		granter entity.Entity
		leaf    types.GrantEntry
		ask     types.GrantEntry
		want    uint
	}{
		{"A relative", f.xID, treePut(inc("data/*"), nil), treePut(inc("data/*"), nil), 403},
		{"A′ absolute local", f.xID, treePut(inc("data/*"), nil), treePut(inc("/"+P+"/data/*"), nil), 403},
		{"B absolute within", f.xID, treePut(inc("data/*"), nil), treePut(inc("/"+X+"/data/sub/*"), nil), 200},
		{"B′ absolute equal", f.xID, treePut(inc("data/*"), nil), treePut(inc("/"+X+"/data/*"), nil), 200},
		{"B″ relative sub", f.xID, treePut(inc("data/*"), nil), treePut(inc("data/sub/*"), nil), 403},
		{"C leaf names P", f.xID, treePut(inc("/"+P+"/data/*"), nil), treePut(inc("data/*"), nil), 200},
		{"D P-rooted", f.pID, treePut(inc("data/*"), nil), treePut(inc("data/*"), nil), 200},
		{"E wildcard", f.xID, treePut(inc("*"), nil), treePut(inc("*"), nil), 403},
		{"F absolute foreign leaf", f.xID, treePut(inc("/"+X+"/data/*"), nil), treePut(inc("data/*"), nil), 403},
		{"G leaf from X2, ask in X1", f.x2ID, treePut(inc("data/*"), nil), treePut(inc("/"+X+"/data/*"), nil), 403},
		{"H excludes, ask drops P's", f.xID, treePut(inc("/*/*"), inc("data/*")), treePut(inc("/*/*"), inc("/"+P+"/data/*")), 403},
		{"H excludes, ask keeps X's", f.xID, treePut(inc("/*/*"), inc("data/*")), treePut(inc("/*/*"), inc("/"+X+"/data/*")), 200},
		{"control: X2's own namespace", f.x2ID, treePut(inc("data/*"), nil), treePut(inc("/"+X2+"/data/*"), nil), 200},
	} {
		t.Run(tc.arm, func(t *testing.T) {
			status, code, minted := f.request(t, f.leaf(t, tc.granter, tc.leaf), tc.ask)
			if status != tc.want {
				t.Fatalf("status %d %q, want %d", status, code, tc.want)
			}
			if tc.want == 403 && code != "scope_exceeds_authority" {
				t.Fatalf("code %q, want scope_exceeds_authority", code)
			}
			if tc.want == 200 && !reflect.DeepEqual(minted, []types.GrantEntry{tc.ask}) {
				t.Fatalf("minted %+v, want exactly the ask %+v", minted, tc.ask)
			}
		})
	}
}

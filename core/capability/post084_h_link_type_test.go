package capability

import (
	"bytes"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// asType is d's fields under another entity type: what a holder signed for
// another purpose, whose data reads as a token's.
func asType(t *testing.T, typ string, d types.CapabilityTokenData) entity.Entity {
	t.Helper()
	raw, err := ecf.Encode(d)
	if err != nil {
		t.Fatal(err)
	}
	e, err := entity.NewEntity(typ, cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// TestPost084H1_EveryLinkAChainCollectsIsACapabilityToken is core -H DRAFT 1 H1 at
// verify_capability_chain: a link whose type is not system/capability/token
// is refused at the chain step, 403 capability_denied, whatever its fields
// read as — as the presented capability (H-1's shape) and as a middle link
// (H-2's), at every caller of VerifyChain. Control: the same fields as a
// token verify. The refusal is with M3's structural checks, before any
// signature and before the format test, so an otherwise unrunnable address
// on such a link is still 403, never 400.
func TestPost084H1_EveryLinkAChainCollectsIsACapabilityToken(t *testing.T) {
	minter, holder := newSigner(t), newSigner(t)
	grants := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + string(minter.kp.PeerID()) + "/app/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}
	now := FreshnessNow()
	exp := now + 3_600_000
	root, err := types.CapabilityTokenData{
		Grants: grants, Granter: types.SingleSigGranter(minter.identity.ContentHash),
		Grantee: holder.identity.ContentHash, CreatedAt: now - 2000, ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	link := func(parent hash.Hash, created uint64) types.CapabilityTokenData {
		return types.CapabilityTokenData{
			Grants: grants, Granter: types.SingleSigGranter(holder.identity.ContentHash),
			Grantee: holder.identity.ContentHash, Parent: &parent, CreatedAt: created, ExpiresAt: &exp,
		}
	}
	base := func() map[hash.Hash]entity.Entity {
		inc := map[hash.Hash]entity.Entity{
			root.ContentHash:            root,
			minter.identity.ContentHash: minter.identity,
			holder.identity.ContentHash: holder.identity,
		}
		signSingle(t, root.ContentHash, minter, inc)
		return inc
	}
	add := func(inc map[hash.Hash]entity.Entity, e entity.Entity) {
		inc[e.ContentHash] = e
		signSingle(t, e.ContentHash, holder, inc)
	}
	local := minter.kp.PeerID()

	// H-1's shape: the presented capability.
	for _, typ := range []string{types.TypeCapToken, "primitive/any"} {
		inc := base()
		c := asType(t, typ, link(root.ContentHash, now-1000))
		add(inc, c)
		err := VerifyChain(c, inc, local)
		if typ == types.TypeCapToken {
			if err != nil {
				t.Fatalf("control: the child as a token was refused: %v", err)
			}
			continue
		}
		if !errors.Is(err, ecerrors.ErrCapabilityDenied) {
			t.Fatalf("a presented %s with a token's fields: %v, want ErrCapabilityDenied (-H H1)", typ, err)
		}
	}

	// H-2's shape: the middle link of three.
	for _, typ := range []string{types.TypeCapToken, "primitive/any"} {
		inc := base()
		m := asType(t, typ, link(root.ContentHash, now-1000))
		add(inc, m)
		l, err := link(m.ContentHash, now-500).ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		add(inc, l)
		err = VerifyChain(l, inc, local)
		if typ == types.TypeCapToken {
			if err != nil {
				t.Fatalf("control: every link a token was refused: %v", err)
			}
			continue
		}
		if !errors.Is(err, ecerrors.ErrCapabilityDenied) {
			t.Fatalf("a middle link of type %s: %v, want ErrCapabilityDenied (-H H1)", typ, err)
		}
		if err := VerifyChainStructure(l, inc, local); !errors.Is(err, ecerrors.ErrCapabilityDenied) {
			t.Fatalf("the request path's chain step (VerifyChainStructure): %v, want ErrCapabilityDenied", err)
		}
		if err := VerifyChainAsSender(l, inc, local); !errors.Is(err, ecerrors.ErrCapabilityDenied) {
			t.Fatalf("the presented-authority arm (VerifyChainAsSender): %v, want ErrCapabilityDenied", err)
		}
	}

	// Before the format test: a non-token link whose grantee is under a
	// format this peer does not run is still 403, never 400.
	reserved, err := hash.DecodeAddress(append([]byte{0x02}, bytes.Repeat([]byte{0x5a}, 64)...))
	if err != nil {
		t.Fatal(err)
	}
	inc := base()
	d := link(root.ContentHash, now-1000)
	d.Grantee = reserved
	c := asType(t, "primitive/any", d)
	add(inc, c)
	err = VerifyChain(c, inc, local)
	if errors.Is(err, ecerrors.ErrUnsupportedContentHashFormat) || !errors.Is(err, ecerrors.ErrCapabilityDenied) {
		t.Fatalf("a non-token link with an unrun-format grantee: %v, want ErrCapabilityDenied (with M3's checks, before the format test)", err)
	}
}

// TestPost084H1_StoredAuthorityReadsTheTypeOfEveryLink is core -H H1 at stored
// authority (§6.5): the chain a grant minted at a caller's request rests on
// is read by CheckParentLink at dispatch-time grant validation, and a link of
// it that is not a system/capability/token makes it not valid. Control: the
// link a token.
func TestPost084H1_StoredAuthorityReadsTheTypeOfEveryLink(t *testing.T) {
	cs, li := newPost084HStore()
	now := FreshnessNow()
	future := now + 3_600_000
	for _, typ := range []string{types.TypeCapToken, "primitive/any"} {
		root, _ := types.CapabilityTokenData{Grants: []types.GrantEntry{}, CreatedAt: now - 3000, ExpiresAt: &future}.ToEntity()
		_, _ = cs.Put(root)
		mid := asType(t, typ, types.CapabilityTokenData{Grants: []types.GrantEntry{}, Parent: &root.ContentHash, CreatedAt: now - 2000, ExpiresAt: &future})
		_, _ = cs.Put(mid)
		leaf, _ := types.CapabilityTokenData{Grants: []types.GrantEntry{}, Parent: &mid.ContentHash, CreatedAt: now - 1000, ExpiresAt: &future}.ToEntity()
		_, _ = cs.Put(leaf)
		err := CheckParentLink(leaf.ContentHash, cs, li)
		var pl *ErrParentLink
		if typ == types.TypeCapToken {
			if err != nil {
				t.Fatalf("control: a persisted chain of tokens was refused: %v", err)
			}
			continue
		}
		if !errors.As(err, &pl) {
			t.Fatalf("a persisted chain with a %s link: %v, want an *ErrParentLink (403 permission_denied at dispatch)", typ, err)
		}
		marked := asType(t, typ, types.CapabilityTokenData{Grants: []types.GrantEntry{}, CreatedAt: now - 1000, ExpiresAt: &future})
		_, _ = cs.Put(marked)
		if err := CheckParentLink(marked.ContentHash, cs, li); !errors.As(err, &pl) {
			t.Fatalf("minted_under naming a %s: %v, want an *ErrParentLink", typ, err)
		}
	}
}

func newPost084HStore() (store.ContentStore, store.LocationIndex) {
	return store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
}

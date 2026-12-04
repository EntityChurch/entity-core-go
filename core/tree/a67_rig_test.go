package tree

import (
	"context"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

type a67Rig struct {
	h        *Handler
	cs       store.ContentStore
	li       store.LocationIndex
	pid      crypto.PeerID
	identity entity.Entity
	x        entity.Entity // held, bound at private/note, unreadable by the caller
	absent   entity.Entity // never stored anywhere
}

func newA67Rig(t *testing.T) *a67Rig {
	t.Helper()
	h, cs, li, pid, identity := filterHarness(t)
	x := makeEntity(t, "test/doc", "private note, never sent to the caller")
	if _, err := cs.Put(x); err != nil {
		t.Fatal(err)
	}
	li.Set("private/note", x.ContentHash)
	return &a67Rig{h: h, cs: cs, li: li, pid: pid, identity: identity, x: x,
		absent: makeEntity(t, "test/doc", "an entity this peer never held")}
}

// capOn grants ops at system/tree on test/* only.
func (r *a67Rig) capOn(ops ...string) entity.Entity {
	c, _ := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"test/*"}},
			Operations: types.CapabilityScope{Include: ops},
		}},
		Granter:   types.SingleSigGranter(r.identity.ContentHash),
		Grantee:   r.identity.ContentHash,
		CreatedAt: 1000,
	}.ToEntity()
	return c
}

func (r *a67Rig) do(t *testing.T, op string, params, capEntity entity.Entity, res *types.ResourceTarget, included map[hash.Hash]entity.Entity) *handler.Response {
	t.Helper()
	req := &handler.Request{
		Path: "system/tree", Operation: op, Params: params,
		Context: &handler.HandlerContext{
			Origin:           handler.OriginPeer,
			LocalPeerID:      r.pid,
			Store:            r.cs,
			LocationIndex:    r.li,
			HandlerPattern:   "system/tree",
			CallerCapability: capEntity,
			Resource:         res,
			Included:         included,
		},
	}
	resp, err := r.h.Handle(context.Background(), req)
	if err != nil {
		t.Fatalf("%s: %v", op, err)
	}
	return resp
}

// control: the caller cannot read X where it is bound.
func (r *a67Rig) control(t *testing.T) {
	t.Helper()
	p, _ := types.GetRequestData{}.ToEntity()
	if resp := r.do(t, "get", p, r.capOn("get", "put", "merge"), &types.ResourceTarget{Targets: []string{"private/note"}}, nil); resp.Status != 403 {
		t.Fatalf("control: tree:get private/note must be 403 to a test/*-only caller, got %d", resp.Status)
	}
}

// TestHole860_GetPutRefuseUndecodableCap — not A-67: the sibling of the
// checkPathPerm fail-open fixed 2026-11-19. handleGet and handlePut each carry
// their own copy of the Level 2 check, guarded by `if err == nil`, so a caller
// capability that is present and does not decode skips the check. The fix
// must make both refuse 403, as checkPathPerm now does.
func TestHole860_GetPutRefuseUndecodableCap(t *testing.T) {
	r := newA67Rig(t)
	garbage, _ := entity.NewEntity("system/capability/token", cbor.RawMessage{0x01})
	p, _ := types.GetRequestData{}.ToEntity()
	if resp := r.do(t, "get", p, garbage, &types.ResourceTarget{Targets: []string{"private/note"}}, nil); resp.Status != 403 {
		t.Errorf("tree:get with an undecodable caller capability: got %d, want 403", resp.Status)
	}
	e := makeEntity(t, "test/doc", "written under an undecodable capability")
	pp, res, _ := CreatePutRequest("private/other", &e)
	if resp := r.do(t, "put", pp, garbage, res, nil); resp.Status != 403 {
		t.Errorf("tree:put with an undecodable caller capability: got %d, want 403", resp.Status)
	}
}

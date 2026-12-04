package tree

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPut_PathCheckThenAdmissionThenPrecondition pins core D DRAFT 3 item 2:
// put checks the path, then admits the entity, then the expected_hash
// precondition. §5.2 runs every authority step before the handler judges
// params.data, and the path check reads no part of `entity`.
//
// History: go put admission first at 2026-11-02, following arch's F200
// ruling (companion DRAFT 12 §1, A-K42-4). D DRAFT 3 rules that reading out
// and corrects F200. Red at 46467aa on "after the path check": a tampered
// entity at a path the capability does not cover answered 400; D's row wants
// 403. The precondition rows are unchanged: admission still precedes it.
func TestPut_PathCheckThenAdmissionThenPrecondition(t *testing.T) {
	const path = "local/files/order.txt"
	tampered := func() entity.Entity {
		e := makeEntity(t, "test/doc", map[string]string{"v": "new"})
		e.ContentHash = makeEntity(t, "test/doc", map[string]string{"v": "x"}).ContentHash
		return e
	}
	valid := makeEntity(t, "test/doc", map[string]string{"v": "new"})

	t.Run("before the precondition", func(t *testing.T) {
		for _, c := range []struct {
			name string
			ent  entity.Entity
			want uint
		}{{"tampered entity", tampered(), 400}, {"control: valid entity", valid, 409}} {
			h, cs, li, pid := setup(t)
			original := makeEntity(t, "test/doc", map[string]string{"v": "1"})
			cs.Put(original)
			li.Set(path, original.ContentHash)
			stale := makeEntity(t, "test/doc", map[string]string{"v": "stale"}).ContentHash
			raw, err := ecf.Encode(c.ent)
			if err != nil {
				t.Fatal(err)
			}
			reqEnt, err := types.PutRequestData{Entity: raw, ExpectedHash: &stale}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Handle(context.Background(), makeRequest(cs, li, pid, "system/tree", "put", reqEnt,
				&types.ResourceTarget{Targets: []string{path}}))
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != c.want {
				t.Errorf("%s with a stale expected_hash → %d, want %d", c.name, resp.Status, c.want)
			}
		}
	})

	// D §4 "the path check before admission": a caller that may not write P
	// sends an entity that does not hash to its content_hash → 403. Control:
	// a caller that may write P sends the same → 400 hash_mismatch.
	t.Run("after the path check", func(t *testing.T) {
		for _, c := range []struct {
			name   string
			ent    entity.Entity
			covers string
			want   uint
		}{
			{"tampered entity, path not covered", tampered(), "local/elsewhere/*", 403},
			{"valid entity, path not covered", valid, "local/elsewhere/*", 403},
			{"control: tampered entity, path covered", tampered(), "local/files/*", 400},
		} {
			h, cs, li, _ := setup(t)
			kp, _ := crypto.Generate()
			id, _ := kp.IdentityEntity()
			cs.Put(id)
			capEnt, err := types.CapabilityTokenData{
				Grants: []types.GrantEntry{{
					Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
					Resources:  types.CapabilityScope{Include: []string{c.covers}},
					Operations: types.CapabilityScope{Include: []string{"put"}},
				}},
				Granter:   types.SingleSigGranter(id.ContentHash),
				Grantee:   id.ContentHash,
				CreatedAt: 1000,
			}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := ecf.Encode(c.ent)
			if err != nil {
				t.Fatal(err)
			}
			reqEnt, err := types.PutRequestData{Entity: raw}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			req := makeRequest(cs, li, kp.PeerID(), "system/tree", "put", reqEnt,
				&types.ResourceTarget{Targets: []string{path}})
			req.Context.CallerCapability = capEnt
			resp, err := h.Handle(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != c.want {
				t.Errorf("%s → %d, want %d", c.name, resp.Status, c.want)
			}
		}
	})
}

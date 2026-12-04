package protocol

import (
	"encoding/hex"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestDurableWritesHaveAChosenPayer pins core rev 7 S-7's durable-write
// bound: a write a chain makes possible is charged to the chain's ROOT
// GRANTEE only when the operator chose that grantee — an exact-match policy
// entry with non-empty grants, or a root this peer bound. A root granted to
// anyone else (the floor's mints, a grantee named only by `default`, or by an
// entry whose grants are empty) has no payer, so the write is cached or
// request-scoped, never bound. Fresh sub-revokers cannot multiply a quota,
// and the count is durable private state that survives a restart.
func TestDurableWritesHaveAChosenPayer(t *testing.T) {
	local, _ := crypto.Generate()
	localID, _ := local.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	mkID := func() entity.Entity { kp, _ := crypto.Generate(); id, _ := kp.IdentityEntity(); return id }
	link := func(granter, grantee hash.Hash, parent *hash.Hash, n uint64) entity.Entity {
		e, err := types.CapabilityTokenData{Granter: types.SingleSigGranter(granter), Grantee: grantee, Parent: parent, CreatedAt: now + n}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	chosen, floor, emptied, bound := mkID(), mkID(), mkID(), mkID()
	cs, li, ls := store.NewMemoryContentStore(), store.NewMemoryLocationIndex(), store.NewMemoryLocalState()
	putPolicy := func(pattern string, grants []types.GrantEntry) {
		e, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: grants}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = cs.Put(e)
		_ = li.Set("system/capability/policy/"+pattern, e.ContentHash)
	}
	g := []types.GrantEntry{{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}}}
	putPolicy(hex.EncodeToString(chosen.ContentHash.Bytes()), g)
	putPolicy(hex.EncodeToString(emptied.ContentHash.Bytes()), []types.GrantEntry{})
	putPolicy("default", g)

	rootOf := map[string]entity.Entity{}
	for i, p := range []struct {
		name string
		id   entity.Entity
	}{{"chosen", chosen}, {"floor", floor}, {"emptied", emptied}, {"bound", bound}} {
		rootOf[p.name] = link(localID.ContentHash, p.id.ContentHash, nil, uint64(i))
	}
	_, _ = cs.Put(rootOf["bound"])
	_ = li.Set("system/capability/grants/operator-bound", rootOf["bound"].ContentHash)

	d := &Dispatcher{Store: cs, LocationIndex: li, LocalState: ls, LocalPeerID: local.PeerID(), LocalIdentityHash: localID.ContentHash, RevokeQuota: 2}
	inc := map[hash.Hash]entity.Entity{}
	below := func(root entity.Entity, grantee hash.Hash) entity.Entity {
		r := root.ContentHash
		inc[root.ContentHash] = root
		data, _ := types.CapabilityTokenDataFromEntity(root)
		l := link(data.Grantee, mkID().ContentHash, &r, 10)
		inc[l.ContentHash] = l
		return l
	}
	for name, want := range map[string]bool{"chosen": true, "bound": true, "floor": false, "emptied": false} {
		payer, ok := d.chainPayer(below(rootOf[name], hash.Hash{}), inc)
		if ok != want {
			t.Errorf("%s root: chosen=%v, want %v", name, ok, want)
		}
		if ok {
			data, _ := types.CapabilityTokenDataFromEntity(rootOf[name])
			if payer != data.Grantee {
				t.Errorf("%s root: payer must be the root grantee", name)
			}
		}
	}

	if !d.quotaCharge(chosen.ContentHash, 1) || !d.quotaCharge(chosen.ContentHash, 1) {
		t.Fatal("two writes within a quota of 2 must be admitted")
	}
	if d.quotaAdmits(chosen.ContentHash, 1) || d.quotaCharge(chosen.ContentHash, 1) {
		t.Error("a third write charged to the same party must be refused, whoever caused it")
	}
	if !d.quotaCharge(bound.ContentHash, 2) {
		t.Error("another chosen party has its own quota")
	}
	restarted := &Dispatcher{Store: cs, LocationIndex: li, LocalState: ls, LocalPeerID: local.PeerID(), LocalIdentityHash: localID.ContentHash, RevokeQuota: 2}
	if restarted.quotaAdmits(chosen.ContentHash, 1) {
		t.Error("the count is durable private state: a restart must not reset it")
	}
	if len(li.List("s7-quota/")) != 0 {
		t.Error("the count must never be bound in the tree (rev 6 S-5 private state)")
	}
}

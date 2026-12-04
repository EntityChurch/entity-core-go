package protocol

import (
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRevokeQuotaIsChargedToTheRootGrantee pins core rev 5 S-7: case-(b)
// writes count against the chain's ROOT LINK'S GRANTEE, so fresh sub-revokers
// (free keys) cannot multiply the quota; a different root grantee has its own;
// and a path already charged is not charged twice.
func TestRevokeQuotaIsChargedToTheRootGrantee(t *testing.T) {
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
	h1, h2 := mkID(), mkID()
	root1 := link(localID.ContentHash, h1.ContentHash, nil, 0)
	root2 := link(localID.ContentHash, h2.ContentHash, nil, 1)
	r1, r2 := root1.ContentHash, root2.ContentHash
	inc := map[hash.Hash]entity.Entity{root1.ContentHash: root1, root2.ContentHash: root2}
	var under1 []entity.Entity
	for i := uint64(0); i < 3; i++ {
		sub := mkID() // a fresh sub-revoker each time
		l := link(h1.ContentHash, sub.ContentHash, &r1, 10+i)
		inc[l.ContentHash] = l
		under1 = append(under1, l)
	}
	under2 := link(h2.ContentHash, mkID().ContentHash, &r2, 20)
	inc[under2.ContentHash] = under2

	d := &Dispatcher{Store: store.NewMemoryContentStore(), LocationIndex: store.NewMemoryLocationIndex(), LocalPeerID: local.PeerID(), RevokeQuota: 2}
	charge := func(e entity.Entity) bool { return d.chargeChain(capability.RevocationPathFor(e.ContentHash), e, inc) }
	if !charge(under1[0]) || !charge(under1[1]) {
		t.Fatal("two writes within a quota of 2 must be admitted")
	}
	if !charge(under1[0]) {
		t.Error("a path already charged writes nothing new and must not be refused")
	}
	if charge(under1[2]) {
		t.Error("a third write under the same root grantee must be refused, whoever revokes")
	}
	if !charge(under2) {
		t.Error("another root grantee has its own quota")
	}
}

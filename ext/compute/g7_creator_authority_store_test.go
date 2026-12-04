package compute

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
)

// -41-B G7 (DRAFT 6), check_creator_authority's arm, at install's CP1 audit.
// The literal capability is carried; its parent P, granted by another
// identity, is not. Whether the store holds P must not move the answer: 404
// chain_unreachable both, never 403 embedded_cap_unauthorized. Driven through
// installAuditConfig, the config install builds, which read included then
// the store until DRAFT 6.
func TestG7cInstallAuditAnswersTheSameWhetherOrNotTheStoreHoldsTheParent(t *testing.T) {
	answer := func(held bool) (uint, string) {
		cs := store.NewMemoryContentStore()
		installerKP, _ := crypto.Generate()
		otherKP, _ := crypto.Generate()
		installerID, _ := installerKP.IdentityEntity()
		otherID, _ := otherKP.IdentityEntity()
		root := makeCP1Cap(t, cs, otherID.ContentHash, otherID.ContentHash, nil)
		parent := root.ContentHash
		if !held {
			cs = store.NewMemoryContentStore()
			parent = hash.Hash{Algorithm: hash.AlgorithmSHA256}
			for i := 0; i < hash.SHA256DigestSize; i++ {
				parent.Digest[i] = byte(i + 3)
			}
		}
		leaf := makeCP1Cap(t, cs, otherID.ContentHash, otherID.ContentHash, &parent)
		apply := makeApplyWithLiteralCap(t, cs, leaf.ContentHash)
		hctx := &handler.HandlerContext{
			AuthorHash: installerID.ContentHash,
			Store:      cs,
			Included: map[hash.Hash]entity.Entity{
				leaf.ContentHash:        leaf,
				installerID.ContentHash: installerID,
			},
		}
		res := auditSubgraph(apply, cs, "", "", installAuditConfig(hctx))
		if res.Err == nil {
			t.Fatalf("parent held=%v: audit passed", held)
		}
		return res.Err.Status, res.Err.Code
	}
	for _, held := range []bool{true, false} {
		if st, code := answer(held); st != 404 || code != "chain_unreachable" {
			t.Errorf("parent held=%v: got %d %q, want 404 chain_unreachable", held, st, code)
		}
	}
}

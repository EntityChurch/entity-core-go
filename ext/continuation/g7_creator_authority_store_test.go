package continuation

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// -41-B G7 (DRAFT 6), check_creator_authority's arm; row G7-c. The writer
// embeds a carried dispatch_capability granted by another identity, whose
// parent is P, and carries nothing under P. Whether this peer holds a chain
// under P must not move the answer: 404 chain_unreachable both, never 403
// embedded_cap_unauthorized. With the old store arm, a held P completed the
// chain and the writer test answered 403.
func TestG7cInstallAnswersTheSameWhetherOrNotTheStoreHoldsTheParent(t *testing.T) {
	answer := func(held bool) (uint, string) {
		env := newInstallEnv(t)
		root := env.makeCap(t, env.other.ContentHash, env.other.ContentHash, nil)
		delete(env.hctx.Included, root.ContentHash)
		parent := root.ContentHash
		if held {
			if _, err := env.hctx.Store.Put(root); err != nil {
				t.Fatal(err)
			}
		} else {
			parent = hash.Hash{Algorithm: hash.AlgorithmSHA256}
			for i := 0; i < hash.SHA256DigestSize; i++ {
				parent.Digest[i] = byte(i + 3)
			}
		}
		leaf := env.makeCap(t, env.other.ContentHash, env.handler.ContentHash, &parent)
		cont := makeForward(t, "/peer/system/tree", "put", leaf.ContentHash)
		resp, err := env.h.handleInstall(context.Background(),
			makeInstallRequest(t, env.hctx, "/peer/system/continuation/g7c", cont))
		if err != nil {
			t.Fatal(err)
		}
		e, _ := types.ErrorDataFromEntity(resp.Result)
		return uint(resp.Status), e.Code
	}
	for _, held := range []bool{true, false} {
		if st, code := answer(held); st != 404 || code != "chain_unreachable" {
			t.Errorf("parent held=%v: got %d %q, want 404 chain_unreachable", held, st, code)
		}
	}
}

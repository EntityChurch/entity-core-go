package quorum

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// succeedsOrRevokes admits quorum-publish to case 3 for the keeper's
// selection only (publishEntitled). That is safe because verifiedAs routes
// every publish-kind statement offered as Q to case 2 first (isPublishOf keys
// on kind and attesting == Q), so a retired set's publish-kind statement
// naming U1 is judged by publishVerifies, never by U1's set. This row pins
// that routing: it stays green with E8 disabled, by design — it guards the
// carve-out, not E8 itself.
func TestT1b_APublishKindStatementIsRoutedToCase2NotJudgedByAnOldEventsSet(t *testing.T) {
	f, q, s, u1, _ := t1bChain(t, 0xc1)
	if ref := f.stateKind(t, types.KindQuorumPublish, q, makeFakeHash(0x6b), &u1, s[1]); f.verifiesAsQuorum(ref, q) {
		t.Fatal("retired b signs a quorum-publish-kind statement with supersedes: U1 → verified as Q")
	}
}

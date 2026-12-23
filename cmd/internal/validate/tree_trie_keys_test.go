package validate

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/tree"
)

// TestTKBucketMateSharesTheDecomposedKeysBucket holds TK-2's construction:
// the third key routes with the decomposed key at level 0 and not with the
// composed one, so the row's root judges that bucket's order.
func TestTKBucketMateSharesTheDecomposedKeysBucket(t *testing.T) {
	slot := func(k string) int { return tree.HashSlice(tree.HashKey(k), 0) }
	if slot(tkBucketMate) != slot(tkDecomposed) || slot(tkComposed) == slot(tkDecomposed) {
		t.Fatalf("slots: decomposed %d, composed %d, mate %d", slot(tkDecomposed), slot(tkComposed), slot(tkBucketMate))
	}
	if !(tkDecomposed < tkBucketMate && tkComposed > tkBucketMate) {
		t.Fatal("the mate must order after the decomposed key by bytes and before the composed (NFC) form")
	}
}

package validate

import (
	"fmt"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// A row that asks which side is low (REV-KEEP-BOTH-ORDER-BESIDE,
// REV-RULE-ORDER-FROM-BASE) draws on §4.4.4's order: the floor-format content
// hashes, never the native ones. At SHA-384 a native draw agrees with the
// floor order about half the time, so the row passed or failed a correct
// kernel on a coin flip (py -17-a P-17a-5). This drives a pair whose two
// orders disagree, both ways round.
func TestFloorLessIsTheFloorOrderNotTheNative(t *testing.T) {
	mk := func(i int) entity.Entity {
		raw, err := ecf.Encode(map[string]string{"content": fmt.Sprintf("draw-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		e, err := entity.NewEntityFormat(hash.AlgorithmSHA384, "test/revision-draft2-file", cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	floor := func(e entity.Entity) hash.Hash {
		fh, ok := floorHashOf(e)
		if !ok || fh.Algorithm != hash.AlgorithmSHA256 {
			t.Fatalf("floorHashOf(%s) = %v, %v; want an ECFv1-SHA-256 hash", e.ContentHash, fh, ok)
		}
		return fh
	}
	for i := 0; i < 256; i++ {
		a, b := mk(2*i), mk(2*i+1)
		nativeALow := hashBytesLess(a.ContentHash, b.ContentHash)
		floorALow := hashBytesLess(floor(a), floor(b))
		if nativeALow == floorALow {
			continue
		}
		if got := floorLess(a, b); got != floorALow {
			t.Fatalf("floorLess(a, b) = %v; the floor order says %v and the native order %v", got, floorALow, nativeALow)
		}
		if got := floorLess(b, a); got == floorALow {
			t.Fatalf("floorLess(b, a) = %v; want %v (the floor order, reversed)", got, !floorALow)
		}
		return
	}
	t.Fatal("no pair in 256 draws whose SHA-384 and floor orders disagree")
}

// At the floor itself the two orders are one.
func TestFloorLessAtTheFloorIsTheContentOrder(t *testing.T) {
	mk := func(c string) entity.Entity {
		raw, _ := ecf.Encode(map[string]string{"content": c})
		e, err := entity.NewEntityFormat(hash.AlgorithmSHA256, "test/revision-draft2-file", cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	a, b := mk("a"), mk("b")
	if floorLess(a, b) != hashBytesLess(a.ContentHash, b.ContentHash) || floorLess(a, b) == floorLess(b, a) {
		t.Fatalf("floorLess at the floor is not the content order")
	}
}

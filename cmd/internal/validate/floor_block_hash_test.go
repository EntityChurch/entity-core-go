package validate

import (
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// -C Am. 5 row 57: the census compares hashes. A deletion-marker type
// published without `fields` decodes as the block, so only its hash shows it.
func TestFloorBlockHashDiffSeesFieldsAbsentAgainstEmpty(t *testing.T) {
	publish := func(alg byte, raw []byte) hash.Hash {
		e, err := entity.NewEntityFormat(alg, types.TypeType, raw)
		if err != nil {
			t.Fatal(err)
		}
		return e.ContentHash
	}
	asWritten, err := ecf.Encode(map[string]any{"name": types.TypeDeletionMarker, "fields": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	dropped, err := ecf.Encode(map[string]any{"name": types.TypeDeletionMarker})
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []byte{hash.AlgorithmSHA256, hash.AlgorithmSHA384} {
		if msg := floorBlockHashDiff(types.TypeDeletionMarker, publish(alg, asWritten)); msg != "" {
			t.Errorf("alg %d: the block's own spelling refused: %s", alg, msg)
		}
		if msg := floorBlockHashDiff(types.TypeDeletionMarker, publish(alg, dropped)); !strings.Contains(msg, "not its bytes") {
			t.Errorf("alg %d: fields dropped was not seen: %q", alg, msg)
		}
	}
}

// Every floor type go publishes is its block, byte for byte.
func TestGoFloorTypesHashAsTheirBlock(t *testing.T) {
	reg := localTypeRegistry()
	n := 0
	for name := range coreTypeFloor {
		d, ok := reg.Get(name)
		if !ok {
			continue
		}
		e, err := d.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if diffs, _, ok := floorBlockDiff(name, d); !ok || len(diffs) > 0 {
			continue // shape drift is TestGoDescriptorsAgainstTheSpec's
		}
		n++
		if msg := floorBlockHashDiff(name, e.ContentHash); msg != "" {
			t.Errorf("%s: %s", name, msg)
		}
	}
	if n < 40 {
		t.Fatalf("only %d floor types compared; the reference or the registry did not load", n)
	}
}

package validate

import (
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/content/chunker"
)

// TestOCVectorsAreThisChunkersOutput holds go's own producer to the pinned
// OC vectors: BuildCanonical over each case's input gives the pinned sizes and
// the pinned SHA-256 blob hash, and ocExpectedBlob (no chunker) agrees. The
// pins are what rust and py compare against, so a change to go's chunker that
// moves any boundary fails here before any peer is measured.
//
// OC_PRINT=1 prints the vectors in the table's form instead of checking
// them. A pin is never hand-edited: regenerate, and say which moved.
func TestOCVectorsAreThisChunkersOutput(t *testing.T) {
	if entity.DefaultHashAlgorithm() != hash.AlgorithmSHA256 {
		t.Skip("the pins are SHA-256 blob hashes; this process's default format is not the floor")
	}
	rows := make([]string, 0, len(ocCases))
	for r := range ocCases {
		rows = append(rows, r)
	}
	sort.Strings(rows)
	for _, row := range rows {
		for _, c := range ocCases[row] {
			data := c.in.bytes()
			blobEnt, _, err := content.BuildCanonical(data)
			if err != nil {
				t.Fatalf("%s: BuildCanonical: %v", c.id, err)
			}
			var b types.ContentBlobData
			if err := ecf.Decode(blobEnt.Data, &b); err != nil {
				t.Fatalf("%s: decode: %v", c.id, err)
			}
			got := hex.EncodeToString(blobEnt.ContentHash.Bytes())
			if os.Getenv("OC_PRINT") == "1" {
				fmt.Printf("%s %s sizes=%s blob=%s boundaries=%s\n", c.id, c.in, ocSizesString(b.Sizes), got, ocSizesString(ocBoundaries(b.Sizes)))
				continue
			}
			if d := ocFirstBoundaryDiff(b.Sizes, c.sizes); d != "" {
				t.Errorf("%s: go's chunker: %s", c.id, d)
			}
			if got != c.blob {
				t.Errorf("%s: go's blob %s, pinned %s", c.id, got, c.blob)
			}
			want, _, err := ocExpectedBlob(data, c.sizes, hash.AlgorithmSHA256)
			if err != nil {
				t.Fatalf("%s: ocExpectedBlob: %v", c.id, err)
			}
			if hex.EncodeToString(want.ContentHash.Bytes()) != c.blob {
				t.Errorf("%s: the chunker-free rebuild %s is not the pin %s", c.id, hex.EncodeToString(want.ContentHash.Bytes()), c.blob)
			}
			if msg := ocJudge(c, data, blobEnt.ContentHash, b); msg != "" {
				t.Errorf("ocJudge refuses go's own blob: %s", msg)
			}
		}
	}
}

// TestOCGearFirst16 is OC-1 against go's table and against §3.6.1's formula.
func TestOCGearFirst16(t *testing.T) {
	for i, want := range ocGearFirst16 {
		if os.Getenv("OC_PRINT") == "1" {
			fmt.Printf("gear[%d] = 0x%016x\n", i, chunker.GearTable[i])
			continue
		}
		if chunker.GearTable[i] != want {
			t.Errorf("gear[%d] = 0x%016x, pinned 0x%016x", i, chunker.GearTable[i], want)
		}
		if f := ocGearFormula(byte(i)); f != want {
			t.Errorf("§3.6.1 formula gives gear[%d] = 0x%016x, pinned 0x%016x", i, f, want)
		}
	}
}

// TestOCGeneratorKnownAnswer pins the generator itself, so a reader can check
// an implementation of sha256-ctr before running any case: the first 40
// bytes of sha256-ctr("OC-6") span two blocks.
func TestOCGeneratorKnownAnswer(t *testing.T) {
	got := hex.EncodeToString(ocGenerate("OC-6", 40))
	if os.Getenv("OC_PRINT") == "1" {
		fmt.Printf("sha256-ctr(\"OC-6\", 40) = %s\n", got)
		return
	}
	if got != ocGeneratorKAT {
		t.Fatalf("sha256-ctr(\"OC-6\", 40) = %s, pinned %s", got, ocGeneratorKAT)
	}
}

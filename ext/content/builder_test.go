package content

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
)

// TestCanonicalBlobHashInIsBuildCanonicalInTheNamedFormat: in the home format
// it is BuildCanonical's hash, and in another it differs only by format.
func TestCanonicalBlobHashInIsBuildCanonicalInTheNamedFormat(t *testing.T) {
	data := make([]byte, 3*1024*1024+17)
	for i := range data {
		data[i] = byte(i*31 + i/7)
	}
	built, _, err := BuildCanonical(data)
	if err != nil {
		t.Fatal(err)
	}
	got, err := CanonicalBlobHashIn(built.ContentHash.Algorithm, data)
	if err != nil {
		t.Fatal(err)
	}
	if got != built.ContentHash {
		t.Fatalf("CanonicalBlobHashIn = %s, BuildCanonical = %s", got, built.ContentHash)
	}
	other, err := CanonicalBlobHashIn(hash.AlgorithmSHA384, data)
	if err != nil {
		t.Fatal(err)
	}
	if other.Algorithm != hash.AlgorithmSHA384 || other == got {
		t.Fatalf("a SHA-384 derivation answered %s", other)
	}
}

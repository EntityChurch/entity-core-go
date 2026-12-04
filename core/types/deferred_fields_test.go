package types

import (
	"bytes"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// TestDeferredFieldsAreOptional: the frame-budget proposal's `deferred` and
// `too_large` (DRAFT 2 D-1, D-5) are optional. A result without them encodes
// byte-identically to the shape before the fields existed, and a responder
// that sends neither decodes with both nil.
func TestDeferredFieldsAreOptional(t *testing.T) {
	h := hash.Hash{Algorithm: hash.AlgorithmSHA256}
	h.Digest[0] = 1

	type contentBefore struct {
		Found   []hash.Hash `cbor:"found"`
		Missing []hash.Hash `cbor:"missing"`
	}
	type entitiesBefore struct {
		Found   []hash.Hash `cbor:"found"`
		Missing []hash.Hash `cbor:"missing,omitempty"`
	}
	cases := []struct {
		name        string
		now, before any
		decode      func([]byte) (deferred, tooLarge []hash.Hash, err error)
	}{
		{"content-response", ContentGetResponseData{Found: []hash.Hash{h}, Missing: []hash.Hash{}}, contentBefore{Found: []hash.Hash{h}, Missing: []hash.Hash{}},
			func(b []byte) ([]hash.Hash, []hash.Hash, error) {
				var d ContentGetResponseData
				err := ecf.Decode(b, &d)
				return d.Deferred, d.TooLarge, err
			}},
		{"fetch-entities-result", RevisionFetchEntitiesResultData{Found: []hash.Hash{h}, Missing: []hash.Hash{h}}, entitiesBefore{Found: []hash.Hash{h}, Missing: []hash.Hash{h}},
			func(b []byte) ([]hash.Hash, []hash.Hash, error) {
				var d RevisionFetchEntitiesResultData
				err := ecf.Decode(b, &d)
				return d.Deferred, d.TooLarge, err
			}},
	}
	for _, c := range cases {
		now, err := ecf.Encode(c.now)
		if err != nil {
			t.Fatal(err)
		}
		before, err := ecf.Encode(c.before)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(now, before) {
			t.Errorf("%s: an empty deferred/too_large changed the encoding", c.name)
		}
		deferred, tooLarge, err := c.decode(before)
		if err != nil || deferred != nil || tooLarge != nil {
			t.Errorf("%s: the old shape must decode with both fields nil: %v %v %v", c.name, deferred, tooLarge, err)
		}
	}
}

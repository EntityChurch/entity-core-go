package types

import (
	"bytes"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
)

// A nil Grants is the empty list on the wire, never CBOR null: `grants` is a
// list_of field. Bytes are asserted, not a round-trip — a decode reads null
// back as a nil slice and passes under either encoding.
func TestCapabilityTokenDataNilGrantsEncodesAsEmptyList(t *testing.T) {
	nilGrants, err := ecf.Encode(CapabilityTokenData{})
	if err != nil {
		t.Fatal(err)
	}
	emptyGrants, err := ecf.Encode(CapabilityTokenData{Grants: []GrantEntry{}})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(nilGrants, emptyGrants) {
		t.Fatalf("nil Grants encodes as %x, want the empty-list form %x", nilGrants, emptyGrants)
	}
	if !bytes.Contains(nilGrants, []byte("grants\x80")) {
		t.Fatalf("nil Grants: want `grants` followed by an empty array (0x80), got %x", nilGrants)
	}
	if bytes.Contains(nilGrants, []byte("grants\xf6")) {
		t.Fatalf("nil Grants encodes as CBOR null: %x", nilGrants)
	}
}

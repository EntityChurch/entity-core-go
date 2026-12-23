package protocol

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
)

// TestRequiredMembersPresent: §5.2 member types refuses an absent required
// member. §3.2 declares request_id, uri, operation and params required; every
// other member is optional (keystone -08-e G-K08e-8).
func TestRequiredMembersPresent(t *testing.T) {
	full := map[string]any{"request_id": "r", "uri": "system/tree", "operation": "get", "params": map[string]any{}}
	enc := func(m map[string]any) cbor.RawMessage {
		raw, err := ecf.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if err := requiredMembersPresent(enc(full)); err != nil {
		t.Fatalf("every required member present: %v", err)
	}
	for _, k := range []string{"request_id", "uri", "operation", "params"} {
		m := map[string]any{}
		for kk, v := range full {
			if kk != k {
				m[kk] = v
			}
		}
		if err := requiredMembersPresent(enc(m)); err == nil {
			t.Errorf("%s absent: admitted", k)
		}
	}
}

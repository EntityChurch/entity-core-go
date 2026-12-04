package capability

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/types"
)

// TestNestedConstraintValueSkipsTheEntry pins core rev 6 S-13 (K-29 rev 6): a
// declared key whose structured value the handler does not understand makes
// the entry unreadable for that handler, so the search moves to the next entry
// — and with none left, nothing authorizes.
func TestNestedConstraintValueSkipsTheEntry(t *testing.T) {
	enc := func(v any) cbor.RawMessage {
		b, err := cbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	understood := func(key string, v cbor.RawMessage) bool {
		var m map[string]cbor.RawMessage
		if cbor.Unmarshal(v, &m) != nil {
			return false
		}
		for f := range m {
			if f != "max_compute_depth" {
				return false
			}
		}
		return key == "system/compute"
	}
	entry := func(constraints cbor.RawMessage, op string) types.GrantEntry {
		return types.GrantEntry{
			Handlers:    types.CapabilityScope{Include: []string{"system/compute"}},
			Resources:   types.CapabilityScope{Include: []string{"/*/*"}},
			Operations:  types.CapabilityScope{Include: []string{op}},
			Constraints: constraints,
		}
	}
	known := enc(map[string]any{"system/compute": map[string]any{"max_compute_depth": 3}})
	unknown := enc(map[string]any{"system/compute": map[string]any{"max_compute_depth": 3, "max_compute_fanout": 1}})
	exec := types.ExecuteData{Operation: "eval"}
	declared := []string{"system/compute"}

	capOnlyUnknown := types.CapabilityTokenData{Grants: []types.GrantEntry{entry(unknown, "eval")}}
	if _, ok := ScopeMatchingGrantForHandler(exec, capOnlyUnknown, "system/compute", testPeerID, testPeerID, declared, understood); ok {
		t.Error("an entry whose system/compute carries an unknown field must be unreadable")
	}
	if _, ok := ScopeMatchingGrantForHandler(exec, capOnlyUnknown, "system/compute", testPeerID, testPeerID, declared, nil); !ok {
		t.Error("control: with no value check the outer key alone admits it (the rev 5 behaviour)")
	}
	capBoth := types.CapabilityTokenData{Grants: []types.GrantEntry{entry(unknown, "eval"), entry(known, "eval")}}
	g, ok := ScopeMatchingGrantForHandler(exec, capBoth, "system/compute", testPeerID, testPeerID, declared, understood)
	if !ok || string(g.Constraints) != string(known) {
		t.Error("the next entry, whose value is understood, must authorize")
	}
}

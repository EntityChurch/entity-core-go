package capability

import (
	"crypto/sha256"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/mr-tron/base58"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// P-2 (ENTITY-CORE-PROTOCOL 0.8.3.24 §3.6; check-set requirement C-10 at mint):
// the mint surfaces refuse a bad `grants` list and an unreadable requested grant
// with 400 invalid_request, before the subset bound; a non-canonical peers value
// as the ONLY defect is 400 unsupported_key_type (keystone G-6 pins the order).
func TestP2_MintReadability(t *testing.T) {
	wide := map[string]any{"include": []any{"*"}}
	ok := func() map[string]any {
		return map[string]any{"handlers": wide, "resources": wide, "operations": wide}
	}
	kp, _ := crypto.Generate()
	sum := sha256.Sum256(kp.PublicKey)
	sha256Form := base58.Encode(append([]byte{crypto.KeyTypeEd25519, crypto.HashTypeSHA256}, sum[:]...))

	codeOf := func(r *handler.Response) string {
		if r == nil {
			return ""
		}
		if r.Status != 400 {
			t.Fatalf("status %d, want 400", r.Status)
		}
		ed, err := types.ErrorDataFromEntity(r.Result)
		if err != nil {
			t.Fatalf("decode error result: %v", err)
		}
		return ed.Code
	}
	run := func(t *testing.T, params map[string]any) string {
		t.Helper()
		raw, err := cbor.Marshal(params)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if c := codeOf(grantsListRefusal(raw)); c != "" {
			return c
		}
		var rr types.CapabilityRequestData
		if err := ecf.Decode(raw, &rr); err != nil {
			t.Fatalf("typed decode after the list check: %v", err)
		}
		return codeOf(unreadableGrantRefusal(rr.Grants))
	}

	missingRes := ok()
	delete(missingRes, "resources")
	nullOps := ok()
	nullOps["operations"] = nil
	badExclude := ok()
	badExclude["operations"] = map[string]any{"include": []any{"*"}, "exclude": "delete"}
	nonMapConstraints := ok()
	nonMapConstraints["constraints"] = 7
	nullOptional := ok()
	nullOptional["peers"], nullOptional["constraints"], nullOptional["allowances"] = nil, nil, nil
	badPeers := ok()
	badPeers["peers"] = map[string]any{"include": []any{sha256Form}}
	badPeersAndShape := ok()
	badPeersAndShape["peers"] = map[string]any{"include": []any{sha256Form}}
	delete(badPeersAndShape, "resources")

	cases := []struct {
		name   string
		params map[string]any
		want   string
	}{
		{"grants absent", map[string]any{}, "invalid_request"},
		{"grants not an array", map[string]any{"grants": ok()}, "invalid_request"},
		{"grants null", map[string]any{"grants": nil}, "invalid_request"},
		{"element not a map", map[string]any{"grants": []any{7}}, "invalid_request"},
		{"missing resources (G-2)", map[string]any{"grants": []any{missingRes}}, "invalid_request"},
		{"null operations (G-3)", map[string]any{"grants": []any{nullOps}}, "invalid_request"},
		{"ill-typed exclude (P-1)", map[string]any{"grants": []any{badExclude}}, "invalid_request"},
		{"non-map constraints (P-2, go)", map[string]any{"grants": []any{nonMapConstraints}}, "invalid_request"},
		{"non-canonical peers only", map[string]any{"grants": []any{badPeers}}, "unsupported_key_type"},
		{"peers AND shape defect (G-6)", map[string]any{"grants": []any{badPeersAndShape}}, "invalid_request"},
		{"peers in one grant, shape in another (G-6)", map[string]any{"grants": []any{badPeers, missingRes}}, "invalid_request"},
		{"control: readable", map[string]any{"grants": []any{ok()}}, ""},
		{"control: null on optional fields is absent", map[string]any{"grants": []any{nullOptional}}, ""},
		{"control: empty list is an array", map[string]any{"grants": []any{}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(t, tc.params); got != tc.want {
				t.Fatalf("code = %q, want %q", got, tc.want)
			}
		})
	}
}

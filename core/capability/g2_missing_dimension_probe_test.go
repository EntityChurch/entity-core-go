package capability

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// G-2 probe (ENTITY-CORE-PROTOCOL 0.8.3.24 §3.6/§5.2 grant_readable; arch
// ROUTING-2026-10-03-b §0 item 3). A grant MISSING a required dimension
// (`handlers`, `resources` or `operations` — §3.6 declares all three without
// `optional` and gives them no default) is unreadable and satisfies nothing.
// Keystone measured four of five peers reading a missing `resources` as an empty
// scope, which authorized an EXECUTE carrying no resource (200).
//
// The P-1 probe's decode-boundary defense does not reach this: a missing field is
// not a type error, so the strict decoder yields a zero CapabilityScope. The
// token is driven through the real receive decode (CapabilityTokenDataFromEntity),
// then through the dispatch check. The control is the same grant with every
// dimension present, proving the harness reaches an allow.
func TestG2_MissingRequiredDimension_SatisfiesNothing(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	L := kp.PeerID()
	wide := map[string]any{"include": []any{"*"}}

	decodeGrant := func(t *testing.T, grant map[string]any) types.CapabilityTokenData {
		t.Helper()
		raw, err := cbor.Marshal(map[string]any{
			"grants":     []any{grant},
			"granter":    []byte{},
			"grantee":    []byte{},
			"created_at": uint64(0),
		})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		tok, err := types.CapabilityTokenDataFromEntity(entity.Entity{Type: types.TypeCapToken, Data: raw})
		if err != nil {
			// A decode refusal is also fail-closed; record it and stop.
			t.Logf("decode refused: %v", err)
			return types.CapabilityTokenData{}
		}
		return tok
	}
	// An EXECUTE with no resource, aimed at the local namespace.
	exec := types.ExecuteData{Operation: "get", URI: "/" + string(L) + "/system/tree"}

	t.Run("control: all three present allows", func(t *testing.T) {
		tok := decodeGrant(t, map[string]any{"handlers": wide, "resources": wide, "operations": wide})
		if !CheckPermission(exec, tok, "system/tree", L, L) {
			t.Fatal("control did not allow — harness cannot reach an allow")
		}
	})
	for _, missing := range []string{"handlers", "resources", "operations"} {
		t.Run("missing "+missing, func(t *testing.T) {
			g := map[string]any{"handlers": wide, "resources": wide, "operations": wide}
			delete(g, missing)
			tok := decodeGrant(t, g)
			if CheckPermission(exec, tok, "system/tree", L, L) {
				t.Fatalf("FAIL-OPEN: a grant missing %q authorized a resource-less EXECUTE", missing)
			}
		})
		t.Run("null "+missing, func(t *testing.T) {
			g := map[string]any{"handlers": wide, "resources": wide, "operations": wide}
			g[missing] = nil
			tok := decodeGrant(t, g)
			if CheckPermission(exec, tok, "system/tree", L, L) {
				t.Fatalf("FAIL-OPEN: a grant with %s: null authorized a resource-less EXECUTE", missing)
			}
		})
	}
}

// TestG5_PerGrantPair (0.8.3.24 §5.6; check-set requirement C-11). Readability is
// per grant, and per grant PAIR at attenuation: an unreadable grant covers
// nothing, but a readable sibling in the same token still does. Before 0.8.3.24
// go failed the whole token's decode on an ill-typed scope, which voided the
// sibling — fail-closed, but stricter than dispatch for no security gain.
func TestG5_PerGrantPair(t *testing.T) {
	pid := testPeerID
	wide := map[string]any{"include": []any{"*"}}
	unreadable := map[string]any{"handlers": wide, "resources": wide,
		"operations": map[string]any{"include": []any{"*"}, "exclude": "delete"}}
	readable := map[string]any{"handlers": wide, "resources": wide, "operations": wide}
	tokenOf := func(t *testing.T, grants ...any) types.CapabilityTokenData {
		t.Helper()
		raw, err := cbor.Marshal(map[string]any{"grants": grants, "granter": []byte{}, "grantee": []byte{}, "created_at": uint64(0)})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		tok, err := types.CapabilityTokenDataFromEntity(entity.Entity{Type: types.TypeCapToken, Data: raw})
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		return tok
	}
	child := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}}

	if !IsAttenuated(child, tokenOf(t, unreadable, readable), pid, pid, pid) {
		t.Fatal("a readable sibling parent grant must still cover the child")
	}
	if IsAttenuated(child, tokenOf(t, unreadable), pid, pid, pid) {
		t.Fatal("a parent whose only covering grant is unreadable must cover nothing")
	}
	if IsAttenuated(tokenOf(t, unreadable), tokenOf(t, readable), pid, pid, pid) {
		t.Fatal("an unreadable child grant must be covered by nothing")
	}
	both := tokenOf(t, unreadable, readable)
	if !CheckPermission(types.ExecuteData{Operation: "get"}, both, "system/tree", pid, pid) {
		t.Fatal("dispatch: the readable sibling must still authorize")
	}
}

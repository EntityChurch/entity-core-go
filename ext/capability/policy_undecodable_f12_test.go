package capability

import (
	"encoding/hex"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestFAm3F12_APolicyEntryThatDoesNotDecodeIsDead is core -F Amendment 3 F12
// (§12.3) at the capability handler's reader: an entry stored at a policy path
// that does not decode as a policy entry — its minted_under a text string, or
// an entity of another type carrying an entry's fields — still matches, grants
// nothing, and suppresses `default`, which grants more. minted_under null is
// absent (§1.3), not undecodable: that entry is live. Control: the entry
// removed, `default` applies.
func TestFAm3F12_APolicyEntryThatDoesNotDecodeIsDead(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(), HandlerPattern: "system/capability"}
	wide := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}
	callerHex := hex.EncodeToString(callerID.ContentHash.Bytes())
	bindRaw := func(pattern, typ string, data map[string]any) {
		t.Helper()
		raw, err := ecf.Encode(data)
		if err != nil {
			t.Fatal(err)
		}
		e, err := entity.NewEntity(typ, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
		if err := li.Set(PolicyPathPrefix+"/"+pattern, e.ContentHash); err != nil {
			t.Fatal(err)
		}
	}
	def, _ := types.CapabilityPolicyEntryData{PeerPattern: "default", Grants: wide}.ToEntity()
	_, _ = cs.Put(def)
	if err := li.Set(PolicyPathPrefix+"/default", def.ContentHash); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		typ  string
		data map[string]any
	}{
		{"minted_under a text string", types.TypeCapPolicyEntry, map[string]any{"peer_pattern": callerHex, "grants": wide, "minted_under": "not a hash"}},
		{"an entity of another type", "primitive/any", map[string]any{"peer_pattern": callerHex, "grants": wide}},
		{"data that is not a map", types.TypeCapPolicyEntry, nil},
	} {
		data := tc.data
		if data == nil {
			raw, _ := ecf.Encode("not an entry")
			e, _ := entity.NewEntity(tc.typ, cbor.RawMessage(raw))
			_, _ = cs.Put(e)
			if err := li.Set(PolicyPathPrefix+"/"+callerHex, e.ContentHash); err != nil {
				t.Fatal(err)
			}
		} else {
			bindRaw(callerHex, tc.typ, data)
		}
		entry, ok, exact := h.lookupPolicy(hctx, callerID.ContentHash, caller.PeerID())
		if !ok || !exact {
			t.Fatalf("%s: ok=%v exact=%v, want the entry to match (an entry is found by its path)", tc.name, ok, exact)
		}
		if len(entry.Grants) != 0 {
			t.Fatalf("%s: the entry grants %d entries, want none (-F F12: an entry the peer cannot read is dead, never `default`)", tc.name, len(entry.Grants))
		}
	}

	// minted_under null is absent: a live entry, its grants applied.
	bindRaw(callerHex, types.TypeCapPolicyEntry, map[string]any{"peer_pattern": callerHex, "grants": wide, "minted_under": nil})
	if entry, ok, exact := h.lookupPolicy(hctx, callerID.ContentHash, caller.PeerID()); !ok || !exact || len(entry.Grants) != 1 {
		t.Fatalf("minted_under null: ok=%v exact=%v grants=%d, want the entry live with its grant (§1.3: null is absent)", ok, exact, len(entry.Grants))
	}

	// Control: R's entry removed, `default` applies.
	if _, _, err := li.Remove(PolicyPathPrefix + "/" + callerHex); err != nil {
		t.Fatal(err)
	}
	if entry, ok, exact := h.lookupPolicy(hctx, callerID.ContentHash, caller.PeerID()); !ok || exact || len(entry.Grants) != 1 {
		t.Fatalf("control: with R's entry removed, ok=%v exact=%v grants=%d, want `default`'s", ok, exact, len(entry.Grants))
	}
}

// TestFAm3F12_AnUndecodableBase58EntryIsNotCanonicalized: a dead entry the peer
// cannot read is not rewritten into a readable one at the hex key. It still
// matches, grants nothing, and stays where it is.
func TestFAm3F12_AnUndecodableBase58EntryIsNotCanonicalized(t *testing.T) {
	kp, _ := crypto.Generate()
	identity, _ := kp.IdentityEntity()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	h := NewHandler()
	h.SetupAuthority(kp, identity)
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	hctx := &handler.HandlerContext{Store: cs, LocationIndex: li, LocalPeerID: kp.PeerID(), HandlerPattern: "system/capability"}
	raw, _ := ecf.Encode(map[string]any{"peer_pattern": string(caller.PeerID()), "grants": []any{}, "minted_under": "not a hash"})
	e, _ := entity.NewEntity(types.TypeCapPolicyEntry, cbor.RawMessage(raw))
	_, _ = cs.Put(e)
	b58 := PolicyPathPrefix + "/" + string(caller.PeerID())
	if err := li.Set(b58, e.ContentHash); err != nil {
		t.Fatal(err)
	}
	entry, ok, exact := h.lookupPolicy(hctx, callerID.ContentHash, caller.PeerID())
	if !ok || !exact || len(entry.Grants) != 0 {
		t.Fatalf("ok=%v exact=%v grants=%d, want a dead exact match", ok, exact, len(entry.Grants))
	}
	if _, bound := li.Get(PolicyPathPrefix + "/" + hex.EncodeToString(callerID.ContentHash.Bytes())); bound {
		t.Fatal("an entry that does not decode was canonicalized into a readable one at the hex key")
	}
	if got, bound := li.Get(b58); !bound || got != e.ContentHash {
		t.Fatal("the undecodable Base58 entry was moved or removed")
	}
}

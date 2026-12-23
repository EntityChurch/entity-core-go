package protocol

import (
	"encoding/hex"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestFAm3F12_RowF12_AnUndecodableEntryGrantsTheFloorOnly is core -F Amendment 3
// row F-12 (§12.5) in process: `default` grants above the floor; R's entry is
// stored with minted_under a text string; R authenticates and receives the
// floor only — the entry is dead (F12), never read as absent, which would
// hand R `default`'s grants. Control: R's entry removed → `default`'s grants.
func TestFAm3F12_RowF12_AnUndecodableEntryGrantsTheFloorOnly(t *testing.T) {
	r := newPRig(t)
	above := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"app/*"}},
		Operations: types.CapabilityScope{Include: []string{"get", "put"}},
	}
	r.setEntry([]types.GrantEntry{above}, nil)
	rHex := hex.EncodeToString(mustIdentityHash(t, r.remoteKP).Bytes())
	raw, err := ecf.Encode(map[string]any{"peer_pattern": rHex, "grants": []types.GrantEntry{above}, "minted_under": "not a hash"})
	if err != nil {
		t.Fatal(err)
	}
	corrupt, err := entity.NewEntity(types.TypeCapPolicyEntry, cbor.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = r.cs.Put(corrupt)
	path := handshakePolicyPathPrefix + "/" + rHex
	if err := r.li.Set(path, corrupt.ContentHash); err != nil {
		t.Fatal(err)
	}
	floor := len(DefaultConnectionGrants())

	tok := r.handshake()
	td, err := types.CapabilityTokenDataFromEntity(tok)
	if err != nil {
		t.Fatal(err)
	}
	if len(td.Grants) != floor {
		t.Fatalf("R's entry does not decode: R received %d grant entries, want the floor's %d (-F F12: the entry is dead, so `default` does not apply)", len(td.Grants), floor)
	}

	if _, _, err := r.li.Remove(path); err != nil {
		t.Fatal(err)
	}
	tok = r.handshake()
	td, err = types.CapabilityTokenDataFromEntity(tok)
	if err != nil {
		t.Fatal(err)
	}
	if len(td.Grants) != floor+1 {
		t.Fatalf("control: with R's entry removed R received %d grant entries, want the floor's %d and `default`'s", len(td.Grants), floor)
	}
}

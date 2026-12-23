package protocol

import (
	"encoding/hex"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

func f15AboveFloor() types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"app/*"}},
		Operations: types.CapabilityScope{Include: []string{"get", "put"}},
	}
}

// TestFAm5F15_RowF15_ABoundEntryNotHeldGrantsTheFloorOnly is core -F
// Amendment 5 row F-15 (§14.5), in process: `default` grants above the
// floor; R's policy path is bound to a hash this peer does not hold; R
// authenticates and receives the floor only — the entry is dead, never read
// as absent (F15). Control: the binding removed → `default`'s grants.
func TestFAm5F15_RowF15_ABoundEntryNotHeldGrantsTheFloorOnly(t *testing.T) {
	r := newPRig(t)
	r.setEntry([]types.GrantEntry{f15AboveFloor()}, nil)
	rHex := hex.EncodeToString(mustIdentityHash(t, r.remoteKP).Bytes())
	path := handshakePolicyPathPrefix + "/" + rHex
	if err := r.li.Set(path, hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: [64]byte{0x15}}); err != nil {
		t.Fatal(err)
	}
	floor := len(DefaultConnectionGrants())
	td, err := types.CapabilityTokenDataFromEntity(r.handshake())
	if err != nil {
		t.Fatal(err)
	}
	if len(td.Grants) != floor {
		t.Fatalf("F-15: R's entry is bound and not held: R received %d grant entries, want the floor's %d", len(td.Grants), floor)
	}
	if _, _, err := r.li.Remove(path); err != nil {
		t.Fatal(err)
	}
	td, err = types.CapabilityTokenDataFromEntity(r.handshake())
	if err != nil {
		t.Fatal(err)
	}
	if len(td.Grants) != floor+1 {
		t.Fatalf("F-15 control: the binding removed, R received %d grant entries, want the floor's and `default`'s", len(td.Grants))
	}
}

// TestFAm5F16_RowF16_ADeadEntrysUndecodableTTLIsAbsent is core -F Amendment
// 5 row F-16 (§14.5), in process: R's entry is stored with ttl_ms a text
// string; R authenticates and receives the floor only, its token with no
// expires_at (F16: a field that does not decode is absent). Control: ttl_ms
// 60000 and grants not an array → the floor, expires_at = created_at +
// 60000: the entry is dead, and the field of it that decodes still sets the
// lifetime (§4.4).
func TestFAm5F16_RowF16_ADeadEntrysUndecodableTTLIsAbsent(t *testing.T) {
	r := newPRig(t)
	r.setEntry([]types.GrantEntry{f15AboveFloor()}, nil)
	rHex := hex.EncodeToString(mustIdentityHash(t, r.remoteKP).Bytes())
	path := handshakePolicyPathPrefix + "/" + rHex
	bind := func(data map[string]any) {
		t.Helper()
		raw, err := ecf.Encode(data)
		if err != nil {
			t.Fatal(err)
		}
		e, err := entity.NewEntity(types.TypeCapPolicyEntry, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = r.cs.Put(e)
		if err := r.li.Set(path, e.ContentHash); err != nil {
			t.Fatal(err)
		}
	}
	floor := len(DefaultConnectionGrants())

	bind(map[string]any{"peer_pattern": rHex, "grants": []types.GrantEntry{f15AboveFloor()}, "ttl_ms": "sixty seconds"})
	td, err := types.CapabilityTokenDataFromEntity(r.handshake())
	if err != nil {
		t.Fatal(err)
	}
	if len(td.Grants) != floor || td.ExpiresAt != nil {
		t.Fatalf("F-16: ttl_ms a text string: %d grant entries, expires_at %v; want the floor's %d and no expires_at", len(td.Grants), td.ExpiresAt, floor)
	}

	bind(map[string]any{"peer_pattern": rHex, "grants": "not an array", "ttl_ms": uint64(60000)})
	td, err = types.CapabilityTokenDataFromEntity(r.handshake())
	if err != nil {
		t.Fatal(err)
	}
	if len(td.Grants) != floor {
		t.Fatalf("F-16 control: grants not an array: %d grant entries, want the floor's %d", len(td.Grants), floor)
	}
	if td.ExpiresAt == nil || *td.ExpiresAt != td.CreatedAt+60000 {
		t.Fatalf("F-16 control: ttl_ms 60000 on a dead entry: expires_at %v, want created_at + 60000 (%d)", td.ExpiresAt, td.CreatedAt+60000)
	}
}

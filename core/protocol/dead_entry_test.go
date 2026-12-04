package protocol

import (
	"encoding/hex"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHandshakeDeadEntryStillMatchesAndGrantsNothing is the handshake half of
// 0.8.3.26 §4.6 / §6.2 (keystone F98): an expired exact entry suppresses a
// generous `default`, contributes no grants beyond the floor, does not name
// the key. B C-9 (DRAFT 2, ruled): its ttl_ms still sets the lifetime of what is
// minted under it, and its past expires_at does not cap that — the token is
// not born expired.
func TestHandshakeDeadEntryStillMatchesAndGrantsNothing(t *testing.T) {
	kp, _ := crypto.Generate()
	caller, _ := crypto.Generate()
	callerID, _ := caller.IdentityEntity()
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
	bind := func(pattern string, e types.CapabilityPolicyEntryData) {
		t.Helper()
		ent, err := e.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Put(ent); err != nil {
			t.Fatal(err)
		}
		if err := li.Set(handshakePolicyPathPrefix+"/"+pattern, ent.ContentHash); err != nil {
			t.Fatal(err)
		}
	}
	all := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}}
	callerHex := hex.EncodeToString(callerID.ContentHash.Bytes())
	past := uint64(time.Now().Add(-time.Hour).UnixMilli())
	bind(handshakePolicyFallbackSegment, types.CapabilityPolicyEntryData{PeerPattern: "default", Grants: all})
	hour := uint64(time.Hour / time.Millisecond)
	bind(callerHex, types.CapabilityPolicyEntryData{PeerPattern: callerHex, Grants: all, ExpiresAt: &past, TTLMs: &hour})

	grants, exact := readHandshakePolicyGrants(cs, li, callerID.ContentHash, caller.PeerID())
	if !exact || len(grants) != 0 {
		t.Fatalf("an expired exact entry: exact=%v grants=%d, want exact and none (it fell through to default)", exact, len(grants))
	}
	if NamedByExactPolicyEntry(cs, li, callerID.ContentHash, caller.PeerID()) {
		t.Fatal("an expired exact entry names the key")
	}
	life := (&ConnectHandler{}).HandshakeLifetime(cs, li, caller.PeerID(), callerID.ContentHash)
	if life == nil || *life != hour {
		t.Fatalf("what is minted under an expired entry with ttl_ms %d has lifetime %v, want %d: the dead entry keeps its ttl_ms and its expires_at does not cap the floor (B C-9)", hour, life, hour)
	}

	// No ttl_ms: nothing sets a lifetime, so none (landed §4.4) — and still
	// not 0 from the dead expires_at.
	bind(callerHex, types.CapabilityPolicyEntryData{PeerPattern: callerHex, Grants: all, ExpiresAt: &past})
	if life := (&ConnectHandler{}).HandshakeLifetime(cs, li, caller.PeerID(), callerID.ContentHash); life != nil {
		t.Fatalf("an expired entry with no ttl_ms gave lifetime %d, want none: its expires_at does not cap the floor (B C-9)", *life)
	}
}

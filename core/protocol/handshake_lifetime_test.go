package protocol

import (
	"encoding/hex"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHandshakeLifetimeIsTheEntrys pins rev 12 S-6: a token minted under a
// policy entry — exact or `default` — carries that entry's ttl_ms, none when
// it sets none; what the floor alone grants carries no expires_at.
func TestHandshakeLifetimeIsTheEntrys(t *testing.T) {
	local, _ := crypto.Generate()
	h, err := NewConnectHandler(local, nil)
	if err != nil {
		t.Fatal(err)
	}
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	put := func(pattern string, ttl *uint64) {
		e, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: DefaultConnectionGrants(), TTLMs: ttl}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = cs.Put(e)
		_ = li.Set(handshakePolicyPathPrefix+"/"+pattern, e.ContentHash)
	}
	key := func() (crypto.PeerID, hash.Hash) {
		kp, _ := crypto.Generate()
		id, _ := kp.IdentityEntity()
		return kp.PeerID(), id.ContentHash
	}
	lifetime := func(pid crypto.PeerID, id hash.Hash) *uint64 { return h.HandshakeLifetime(cs, li, pid, id) }
	str := func(p *uint64) any {
		if p == nil {
			return "none"
		}
		return *p
	}

	sPID, sHex := key()
	if got := lifetime(sPID, sHex); got != nil {
		t.Fatalf("floor only, no entry: %v, want none (landed §4.4)", str(got))
	}
	short, long := uint64(60_000), uint64(172_800_000)
	put("default", &short)
	if got := lifetime(sPID, sHex); got == nil || *got != short {
		t.Fatalf("under default with ttl_ms %d: %v", short, str(got))
	}
	put("default", nil)
	if got := lifetime(sPID, sHex); got != nil {
		t.Fatalf("under default with no ttl_ms: %v, want none", str(got))
	}

	nPID, nHex := key()
	put(hex.EncodeToString(nHex.Bytes()), nil)
	if got := lifetime(nPID, nHex); got != nil {
		t.Fatalf("named by hex, no ttl_ms: %v, want none", str(got))
	}
	mPID, mHex := key()
	put(string(mPID), &long)
	if got := lifetime(mPID, mHex); got == nil || *got != long {
		t.Fatalf("named by peer_id, ttl_ms %d: %v — the entry's, even above the peer's own", long, str(got))
	}
}

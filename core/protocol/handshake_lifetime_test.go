package protocol

import (
	"encoding/hex"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHandshakeLifetimeStrangerExpiresNamedIsTheEntrys pins core rev 10 S-7:
// a key no policy entry names always gets an expires_at — the lesser of
// `default`'s ttl_ms and this peer's own — while a key an exact-match entry
// names gets that entry's ttl_ms, and none when the entry sets none.
func TestHandshakeLifetimeStrangerExpiresNamedIsTheEntrys(t *testing.T) {
	local, _ := crypto.Generate()
	h, err := NewConnectHandler(local, nil)
	if err != nil {
		t.Fatal(err)
	}
	own := uint64(DefaultHandshakeTokenTTL.Milliseconds())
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
	if got := lifetime(sPID, sHex); got == nil || *got != own {
		t.Fatalf("stranger, no default entry: %v, want the peer's own %d", str(got), own)
	}
	short, long := uint64(60_000), own*2
	put("default", &long)
	if got := lifetime(sPID, sHex); got == nil || *got != own {
		t.Fatalf("stranger, default ttl above the peer's: %v, want %d", str(got), own)
	}
	put("default", &short)
	if got := lifetime(sPID, sHex); got == nil || *got != short {
		t.Fatalf("stranger, default ttl below the peer's: %v, want %d", str(got), short)
	}
	put("default", nil)
	if got := lifetime(sPID, sHex); got == nil || *got != own {
		t.Fatalf("stranger, default with no ttl_ms: %v, want %d — a stranger always expires", str(got), own)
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

// TestAssembleInboundGrantsNamesNoSeamFromFloorOrDefault pins core rev 10 §7:
// a seam named by the floor or the `default` entry is dropped at the mint;
// one named by an exact-match entry is the operator's and stays.
func TestAssembleInboundGrantsNamesNoSeamFromFloorOrDefault(t *testing.T) {
	local, _ := crypto.Generate()
	h, err := NewConnectHandler(local, nil)
	if err != nil {
		t.Fatal(err)
	}
	seam := types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/validate/clock"}}, Operations: types.CapabilityScope{Include: []string{"*"}}}
	tree := types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/tree", "system/validate/echo"}}, Operations: types.CapabilityScope{Include: []string{"get"}}}
	h.SetConnectionGrants([]types.GrantEntry{seam, tree})
	cs, li := store.NewMemoryContentStore(), store.NewMemoryLocationIndex()
	put := func(pattern string) {
		e, _ := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: []types.GrantEntry{seam}}.ToEntity()
		_, _ = cs.Put(e)
		_ = li.Set(handshakePolicyPathPrefix+"/"+pattern, e.ContentHash)
	}
	put("default")
	kp, _ := crypto.Generate()
	id, _ := kp.IdentityEntity()
	names := func() int {
		n := 0
		for _, g := range h.AssembleInboundGrants(cs, li, kp.PeerID(), id.ContentHash) {
			for _, p := range g.Handlers.Include {
				if len(p) >= len("system/validate/") && p[:len("system/validate/")] == "system/validate/" {
					n++
				}
			}
		}
		return n
	}
	if n := names(); n != 0 {
		t.Fatalf("the floor and default named %d seam patterns in the mint, want 0", n)
	}
	put(hex.EncodeToString(id.ContentHash.Bytes()))
	if n := names(); n != 1 {
		t.Fatalf("an exact-match entry naming a seam: %d seam patterns in the mint, want 1", n)
	}
}

package protocol

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// pRig is a responder with one policy entry ("default") the test rewrites,
// and a remote that authenticates against it.
type pRig struct {
	t        *testing.T
	remoteKP crypto.Keypair
	cs       store.ContentStore
	li       store.LocationIndex
	d        *Dispatcher
}

func newPRig(t *testing.T) *pRig {
	t.Helper()
	localKP, _ := crypto.Generate()
	remoteKP, _ := crypto.Generate()
	ch, err := NewConnectHandler(localKP, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg := handler.NewRegistry()
	reg.Register("system/protocol/connect", ch)
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
	if err := SeedHandlersFromRegistry(cs, li, reg); err != nil {
		t.Fatal(err)
	}
	return &pRig{t: t, remoteKP: remoteKP, cs: cs, li: li, d: NewDispatcher(reg, cs, li, localKP, nil)}
}

func (r *pRig) setEntry(grants []types.GrantEntry, ttlMs *uint64) {
	r.t.Helper()
	entry, err := types.CapabilityPolicyEntryData{PeerPattern: "default", Grants: grants, TTLMs: ttlMs}.ToEntity()
	if err != nil {
		r.t.Fatal(err)
	}
	_, _ = r.cs.Put(entry)
	if err := r.li.Set(handshakePolicyPathPrefix+"/default", entry.ContentHash); err != nil {
		r.t.Fatal(err)
	}
}

// handshake authenticates the remote and returns the token it was delivered.
func (r *pRig) handshake() entity.Entity {
	r.t.Helper()
	helloEnv, _, _ := CreateHelloExecute(r.remoteKP, nil)
	cstate := NewConnectionState()
	if _, err := r.d.DispatchEnvelope(context.Background(), helloEnv, cstate); err != nil {
		r.t.Fatal(err)
	}
	authEnv, _ := CreateAuthenticateExecute(r.remoteKP, cstate.OurNonce)
	respEnv, err := r.d.DispatchEnvelope(context.Background(), authEnv, cstate)
	if err != nil {
		r.t.Fatal(err)
	}
	rd, _ := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if rd.Status != 200 {
		r.t.Fatalf("authenticate: %d", rd.Status)
	}
	var ge entity.Entity
	var g types.CapabilityGrantData
	if ecf.Decode(rd.Result, &ge) != nil || ecf.Decode(ge.Data, &g) != nil {
		r.t.Fatal("grant does not decode")
	}
	tok, ok := r.cs.Get(g.Token)
	if !ok {
		r.t.Fatal("the minted token is not stored")
	}
	return tok
}

func (r *pRig) revoked(tok entity.Entity) bool {
	r.t.Helper()
	revoked, err := capability.Revocation(tok, capability.RevocationContext{ContentStore: r.cs, LocationIndex: r.li})
	if err != nil {
		r.t.Fatal(err)
	}
	return revoked
}

// TestP_AReplacedHandshakeTokenIsRevoked is core -P §5 row 1, at go: the
// operator narrows a remote's entry, the remote reconnects and is delivered
// T2, and T1 — the wider token T2 replaced — is revoked, so CAP-4's
// withdrawal (revoke what the slot names) cannot leave it live. Control: T2
// is live, and a reconnect that reuses T2 revokes nothing.
func TestP_AReplacedHandshakeTokenIsRevoked(t *testing.T) {
	r := newPRig(t)
	wide := append(DefaultConnectionGrants(), types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"app/*"}},
		Operations: types.CapabilityScope{Include: []string{"get", "put"}},
	})
	r.setEntry(wide, nil) // no ttl_ms: T1 has no expires_at, so it never ends by itself
	t1 := r.handshake()
	if tok, _ := types.CapabilityTokenDataFromEntity(t1); tok.ExpiresAt != nil {
		t.Fatal("setup: with no ttl_ms the handshake token carries no expires_at")
	}

	r.setEntry(DefaultConnectionGrants(), nil)
	t2 := r.handshake()
	if t2.ContentHash == t1.ContentHash {
		t.Fatal("setup: a narrowed entry must mint a fresh token")
	}
	if !r.revoked(t1) {
		t.Error("the token a fresh mint replaced is live: a withdrawal that revokes the slot's token (T2) leaves the wider T1 admitting the remote (-P §4.2)")
	}
	if r.revoked(t2) {
		t.Error("control: the replacing token must be live")
	}

	// CAP-4's withdrawal now ends everything: revoke T2, the one the slot names.
	slot, ok := ReadMintedCapability(r.cs, r.li, string(r.d.LocalPeerID), mustIdentityHash(t, r.remoteKP))
	if !ok || slot.ContentHash != t2.ContentHash {
		t.Fatal("the slot must name the replacing token")
	}

	// Reuse revokes nothing.
	if again := r.handshake(); again.ContentHash != t2.ContentHash {
		t.Fatal("setup: an unchanged entry reuses the cached token")
	}
	if r.revoked(t2) {
		t.Error("a reconnect that reuses the token must not revoke it")
	}
}

// TestP_AHalfLifeRenewalRevokesWhatItReplaces is -P §5 row 2: past half its
// lifetime a handshake mints fresh, and the token it replaces is revoked
// even though it has not expired.
func TestP_AHalfLifeRenewalRevokesWhatItReplaces(t *testing.T) {
	r := newPRig(t)
	const ttl = 400 * time.Millisecond
	ttlMs := uint64(ttl.Milliseconds())
	r.setEntry(DefaultConnectionGrants(), &ttlMs)
	first := r.handshake()
	time.Sleep(ttl/2 + 50*time.Millisecond)
	renewed := r.handshake()
	if renewed.ContentHash == first.ContentHash {
		t.Fatal("setup: past half its lifetime a handshake mints fresh")
	}
	if !r.revoked(first) {
		t.Error("a half-life renewal left the token it replaced live (-P §4.2)")
	}
	if r.revoked(renewed) {
		t.Error("control: the renewed token must be live")
	}
}

// TestP_AnExpiredReplacedTokenTakesNoMarker: a token past its expiry is not
// outstanding, so its replacement writes no marker for it.
func TestP_AnExpiredReplacedTokenTakesNoMarker(t *testing.T) {
	r := newPRig(t)
	ttlMs := uint64(100)
	r.setEntry(DefaultConnectionGrants(), &ttlMs)
	first := r.handshake()
	time.Sleep(150 * time.Millisecond)
	if again := r.handshake(); again.ContentHash == first.ContentHash {
		t.Fatal("setup: an expired token is not reused")
	}
	if r.li.Has(capability.RevocationPathFor(first.ContentHash)) {
		t.Error("an expired token was marked revoked; -P revokes only what is unexpired and unrevoked")
	}
}

func mustIdentityHash(t *testing.T, kp crypto.Keypair) hash.Hash {
	t.Helper()
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	return id.ContentHash
}

// TestB1_ConcurrentAuthenticatesLeaveOneLiveToken is core -39-B row B1-a, at
// go: one identity runs authenticate on many sessions at once. Each mint is
// recorded before its response leaves and a pair MAY hold several sessions,
// so a revoke keyed on what was delivered misses a token another session
// recorded a moment earlier. After every response, at most one delivered
// token may be live (§4.2: one live handshake token per remote identity).
// Fresh rig, so no session starts with a token to reuse: every handshake
// that reads the slot before another writes it mints.
func TestB1_ConcurrentAuthenticatesLeaveOneLiveToken(t *testing.T) {
	for round := 0; round < 20; round++ {
		r := newPRig(t)
		const sessions = 16
		toks := make(chan entity.Entity, sessions)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < sessions; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				toks <- r.handshake()
			}()
		}
		close(start)
		wg.Wait()
		close(toks)
		live := map[hash.Hash]bool{}
		for tok := range toks {
			if !r.revoked(tok) {
				live[tok.ContentHash] = true
			}
		}
		if len(live) != 1 {
			t.Fatalf("round %d: %d live handshake tokens for one remote identity after %d concurrent authenticates; want exactly 1 (-39-B B1)", round, len(live), sessions)
		}
		slot, ok := ReadMintedCapability(r.cs, r.li, string(r.d.LocalPeerID), mustIdentityHash(t, r.remoteKP))
		if !ok || !live[slot.ContentHash] {
			t.Fatalf("round %d: the slot does not name the one live token, so CAP-4's withdrawal would miss it", round)
		}
	}
}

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
	tok, _ := r.session()
	return tok
}

// session authenticates the remote on a fresh connection and returns the
// token it was delivered and the connection, established.
func (r *pRig) session() (entity.Entity, *ConnectionState) {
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
	return r.grantIn(respEnv, "authenticate"), cstate
}

func (r *pRig) grantIn(respEnv entity.Envelope, what string) entity.Entity {
	r.t.Helper()
	rd, _ := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if rd.Status != 200 {
		r.t.Fatalf("%s: %d", what, rd.Status)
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

// named is the set capability.IssuedRootsFor names for the remote.
func (r *pRig) named() map[hash.Hash]bool {
	r.t.Helper()
	roots, err := capability.IssuedRootsFor(r.cs, r.li, mustIdentityHash(r.t, r.remoteKP), capability.FreshnessNow())
	if err != nil {
		r.t.Fatal(err)
	}
	out := map[hash.Hash]bool{}
	for _, h := range roots {
		out[h] = true
	}
	return out
}

// live is: no marker, the issuance record held, and named for a withdrawal.
func (r *pRig) live(tok entity.Entity, what string) {
	r.t.Helper()
	if r.revoked(tok) {
		r.t.Errorf("%s is revoked: a mint revokes nothing (core -F F1, §4.2)", what)
	}
	if !capability.HoldsIssuanceRecord(r.li, tok.ContentHash) {
		r.t.Errorf("%s has no issuance record: a mint drops no record because it minted another (core -F F1)", what)
	}
	if !r.named()[tok.ContentHash] {
		r.t.Errorf("%s is not named by IssuedRootsFor: a withdrawal would miss it (core -F F3)", what)
	}
}

// TestF1_AScopeChangeLeavesTheEarlierTokenLive is core -F §6 F-1 at go: the
// operator narrows a remote's entry, the remote reconnects and is delivered
// T2, and T1 stays live, recorded and named for a withdrawal. Under 0.8.3.38
// T1 was revoked here; that reached every session using it (-F §1 C1-C3).
// The slot names the latest token; reuse still hands it back.
func TestF1_AScopeChangeLeavesTheEarlierTokenLive(t *testing.T) {
	r := newPRig(t)
	wide := append(DefaultConnectionGrants(), types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"app/*"}},
		Operations: types.CapabilityScope{Include: []string{"get", "put"}},
	})
	r.setEntry(wide, nil)
	t1 := r.handshake()
	r.setEntry(DefaultConnectionGrants(), nil)
	t2 := r.handshake()
	if t2.ContentHash == t1.ContentHash {
		t.Fatal("setup: a narrowed entry must mint a fresh token")
	}
	r.live(t1, "T1, the earlier token")
	r.live(t2, "T2")
	slot, ok := ReadMintedCapability(r.cs, r.li, string(r.d.LocalPeerID), mustIdentityHash(t, r.remoteKP))
	if !ok || slot.ContentHash != t2.ContentHash {
		t.Fatal("the slot names the latest token (EXTENSION-NETWORK §6.6 as -F's companion states it)")
	}
	if again := r.handshake(); again.ContentHash != t2.ContentHash {
		t.Fatal("an unchanged entry reuses the cached token")
	}
	if n := len(r.named()); n != 2 {
		t.Errorf("IssuedRootsFor names %d roots for the remote; want T1 and T2", n)
	}
}

// TestF1_AHalfLifeRenewalLeavesTheEarlierTokenLive is F-2's renewal road by
// authenticate: past half its lifetime a handshake mints fresh, and the
// token it supersedes stays live until it expires or is revoked.
func TestF1_AHalfLifeRenewalLeavesTheEarlierTokenLive(t *testing.T) {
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
	r.live(first, "the superseded token")
	r.live(renewed, "the renewed token")
}

// TestF1_NoMintWritesAMarker: no handshake mint writes a revocation marker,
// expired predecessor or not. (F-3, a renew on one session reaching no other,
// needs a session and is driven on the wire: validate's F-3 row.)
func TestF1_NoMintWritesAMarker(t *testing.T) {
	r := newPRig(t)
	ttlMs := uint64(100)
	r.setEntry(DefaultConnectionGrants(), &ttlMs)
	first := r.handshake()
	time.Sleep(150 * time.Millisecond)
	if again := r.handshake(); again.ContentHash == first.ContentHash {
		t.Fatal("setup: an expired token is not reused")
	}
	if n := len(r.li.List(capability.RevocationsRoot + "/")); n != 0 {
		t.Errorf("%d revocation marker(s) after two handshake mints; a mint revokes nothing (core -F F1)", n)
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

// TestF1_ConcurrentAuthenticatesRevokeNothingAndEveryTokenIsNamed: one
// identity authenticates on many sessions at once. Every delivered token is
// live and every one is named by IssuedRootsFor, so a withdrawal reaches all
// of them; the slot names one of them. Under 0.8.3.38 this test asserted
// exactly one live token (-39-B B1).
func TestF1_ConcurrentAuthenticatesRevokeNothingAndEveryTokenIsNamed(t *testing.T) {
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
		named := r.named()
		delivered := map[hash.Hash]bool{}
		for tok := range toks {
			delivered[tok.ContentHash] = true
			if r.revoked(tok) {
				t.Fatalf("round %d: a delivered token is revoked; a mint revokes nothing (-F F1)", round)
			}
			if !named[tok.ContentHash] {
				t.Fatalf("round %d: a delivered token is not named for withdrawal (-F F3)", round)
			}
		}
		if len(named) != len(delivered) {
			t.Fatalf("round %d: IssuedRootsFor names %d roots, %d were delivered: every recorded root for the remote was delivered", round, len(named), len(delivered))
		}
		slot, ok := ReadMintedCapability(r.cs, r.li, string(r.d.LocalPeerID), mustIdentityHash(t, r.remoteKP))
		if !ok || !delivered[slot.ContentHash] {
			t.Fatalf("round %d: the slot does not name a delivered token", round)
		}
	}
}

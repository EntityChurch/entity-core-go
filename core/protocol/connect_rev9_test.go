package protocol

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHandshakeTokensExpire: a capability the handshake mints under an entry
// with ttl_ms carries that lifetime (rev 12 S-6), and a cached token is
// reused only while more than half its lifetime remains — so a later
// handshake (or connect:renew, which mints the same way) extends the holder's
// authority instead of handing back a token about to die.
func TestHandshakeTokensExpire(t *testing.T) {
	localKP, _ := crypto.Generate()
	remoteKP, _ := crypto.Generate()
	ch, err := NewConnectHandler(localKP, nil)
	if err != nil {
		t.Fatal(err)
	}
	const ttl = 400 * time.Millisecond
	reg := handler.NewRegistry()
	reg.Register("system/protocol/connect", ch)
	cs := store.NewMemoryContentStore()
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
	if err := SeedHandlersFromRegistry(cs, li, reg); err != nil {
		t.Fatal(err)
	}
	ttlMs := uint64(ttl.Milliseconds())
	entry, err := types.CapabilityPolicyEntryData{PeerPattern: "default", Grants: DefaultConnectionGrants(), TTLMs: &ttlMs}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cs.Put(entry)
	if err := li.Set(handshakePolicyPathPrefix+"/default", entry.ContentHash); err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(reg, cs, li, localKP, nil)

	handshake := func() types.CapabilityTokenData {
		t.Helper()
		helloEnv, _, _ := CreateHelloExecute(remoteKP, nil)
		cstate := NewConnectionState()
		if _, err := d.DispatchEnvelope(context.Background(), helloEnv, cstate); err != nil {
			t.Fatal(err)
		}
		authEnv, _ := CreateAuthenticateExecute(remoteKP, cstate.OurNonce)
		respEnv, err := d.DispatchEnvelope(context.Background(), authEnv, cstate)
		if err != nil {
			t.Fatal(err)
		}
		rd, _ := types.ExecuteResponseDataFromEntity(respEnv.Root)
		if rd.Status != 200 {
			t.Fatalf("authenticate: %d", rd.Status)
		}
		var ge entity.Entity
		var g types.CapabilityGrantData
		if ecf.Decode(rd.Result, &ge) != nil || ecf.Decode(ge.Data, &g) != nil {
			t.Fatal("grant does not decode")
		}
		tokEnt, ok := respEnv.Included[g.Token]
		if !ok {
			tokEnt, ok = cs.Get(g.Token)
		}
		if !ok {
			t.Fatal("the minted token is neither carried nor stored")
		}
		tok, err := types.CapabilityTokenDataFromEntity(tokEnt)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	first := handshake()
	if first.ExpiresAt == nil {
		t.Fatal("a capability minted under an entry with ttl_ms must carry expires_at (rev 12 S-6)")
	}
	if got := *first.ExpiresAt - first.CreatedAt; got != uint64(ttl.Milliseconds()) {
		t.Errorf("expires_at - created_at = %d ms; the entry's ttl_ms is %d", got, ttl.Milliseconds())
	}
	if again := handshake(); again.CreatedAt != first.CreatedAt {
		t.Error("with most of its lifetime left, the cached token is reused (R3a)")
	}
	time.Sleep(ttl/2 + 50*time.Millisecond)
	renewed := handshake()
	if renewed.ExpiresAt == nil || *renewed.ExpiresAt <= *first.ExpiresAt {
		t.Error("past half its lifetime, a handshake mints a fresh token that outlives the old one")
	}

	// A revoked cached token is never handed back, however much life it has.
	tokHash := func(tok types.CapabilityTokenData) entity.Entity {
		e, err := tok.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	revokedEnt := tokHash(renewed)
	marker, _ := types.CapabilityRevocationData{Token: revokedEnt.ContentHash}.ToEntity()
	_, _ = cs.Put(marker)
	if err := li.Set(capability.RevocationPathFor(revokedEnt.ContentHash), marker.ContentHash); err != nil {
		t.Fatal(err)
	}
	after := handshake()
	if tokHash(after).ContentHash == revokedEnt.ContentHash {
		t.Error("a handshake handed back a token whose revocation marker is bound; it must mint fresh")
	}

	// The same millisecond: a fresh mint at F of a token revoked at F is
	// byte-identical to it. The peer steps created_at BACK, so the new token
	// is valid the instant it exists; a step forward would mint one not yet
	// valid on F (py's correction to go's R9-3).
	revoke := func(tok types.CapabilityTokenData) {
		t.Helper()
		e := tokHash(tok)
		m, _ := types.CapabilityRevocationData{Token: e.ContentHash}.ToEntity()
		_, _ = cs.Put(m)
		if err := li.Set(capability.RevocationPathFor(e.ContentHash), m.ContentHash); err != nil {
			t.Fatal(err)
		}
	}
	now := capability.FreshnessNow() + 10_000 // a millisecond no earlier mint used
	defer capability.SetFreshnessClock(func() uint64 { return now })()
	revoke(after)
	atF := handshake()
	if atF.CreatedAt != now {
		t.Fatalf("setup: the fresh mint is stamped %d, want F = %d", atF.CreatedAt, now)
	}
	revoke(atF)
	stepped := handshake()
	if tokHash(stepped).ContentHash == tokHash(atF).ContentHash {
		t.Fatal("a same-millisecond mint handed back the revoked token")
	}
	if stepped.CreatedAt > now {
		t.Errorf("the stepped token's created_at is %d, after F = %d: not yet valid when minted", stepped.CreatedAt, now)
	}
}

// TestReentryGrantExpires: the initiator's grant for the responder (S-4) is a
// handshake mint too; with no policy entry for the responder it carries no
// expires_at (rev 12 S-6 — what the floor alone grants, as landed §4.4).
func TestReentryGrantExpires(t *testing.T) {
	kp, _ := crypto.Generate()
	other, _ := crypto.Generate()
	oid, _ := other.IdentityEntity()
	h, err := NewConnectHandler(kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	env, err := BuildReentryGrantEnvelope(kp, oid.ContentHash, DefaultConnectionGrants(), 0x00, h.HandshakeLifetime(nil, nil, other.PeerID(), oid.ContentHash), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range env.Included {
		if e.Type != types.TypeCapToken {
			continue
		}
		tok, err := types.CapabilityTokenDataFromEntity(e)
		if err != nil {
			t.Fatal(err)
		}
		if tok.ExpiresAt != nil {
			t.Error("with no policy entry, the reciprocal handshake grant carries no expires_at (rev 12 S-6)")
		}
		return
	}
	t.Fatal("no capability token in the reentry grant envelope")
}

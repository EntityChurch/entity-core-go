package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

type constNonce byte

func (c constNonce) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(c)
	}
	return len(p), nil
}

// TestHandshakeNeverReturnsARevokedCandidate is K-2 (go ROUTING-2026-11-20-b
// §3; arch named the same bug at rust): the handshake's re-mint loop signed
// and returned its last candidate after its bound even when that candidate
// was still revoked. With the clock and the nonce both pinned, every
// candidate is the revoked token's bytes; the handshake must refuse rather
// than hand it back.
func TestHandshakeNeverReturnsARevokedCandidate(t *testing.T) {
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
	d := NewDispatcher(reg, cs, li, localKP, nil)

	now := capability.FreshnessNow() + 10_000
	defer capability.SetFreshnessClock(func() uint64 { return now })()
	defer capability.SetNonceSource(constNonce(1))()

	authenticate := func() (uint, entity.Entity) {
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
			return rd.Status, entity.Entity{}
		}
		var ge entity.Entity
		var g types.CapabilityGrantData
		if ecf.Decode(rd.Result, &ge) != nil || ecf.Decode(ge.Data, &g) != nil {
			t.Fatal("grant does not decode")
		}
		tok, ok := respEnv.Included[g.Token]
		if !ok {
			tok, ok = cs.Get(g.Token)
		}
		if !ok {
			t.Fatal("the minted token is neither carried nor stored")
		}
		return 200, tok
	}

	st, first := authenticate()
	if st != 200 {
		t.Fatalf("control: the first handshake answered %d", st)
	}
	marker, _ := types.CapabilityRevocationData{Token: first.ContentHash}.ToEntity()
	_, _ = cs.Put(marker)
	if err := li.Set(capability.RevocationPathFor(first.ContentHash), marker.ContentHash); err != nil {
		t.Fatal(err)
	}
	st, again := authenticate()
	if st == 200 && again.ContentHash == first.ContentHash {
		t.Fatal("the handshake handed back a token whose revocation marker is bound")
	}
	if st == 200 {
		t.Fatalf("with every candidate revoked the handshake answered 200 with %s; it must refuse", again.ContentHash)
	}
}

package validate

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/identity"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// putKeeperPlant is a defect planted at identity's two keeping hooks, for a
// write whose operation is tree:put only. A merge is untouched, so the row's
// merge control still passes and its put arm alone can go red.
type putKeeperPlant int

const (
	plantNone putKeeperPlant = iota
	// plantPutKeepsNothing: a put arrival is judged, and keeps nothing it
	// carries (the reading the ruling rejects).
	plantPutKeepsNothing
	// plantPutIsLocal: a put is treated as a local write — not judged, and
	// nothing kept — so the cert stays bound with no signature at its pointer.
	plantPutIsLocal
	// plantPutKeepsEveryCarried: a put keeps every carried signature it can
	// name a signer for, entitled or not — the every-namespace write the
	// keeper's "who" bound rules out.
	plantPutKeepsEveryCarried
)

// startIdentityPeer is an in-process listening peer with the identity stack
// (attestation, quorum, identity and their hooks) wired as entity-peer wires
// it, under open access, and a connected validator client.
func startIdentityPeer(t *testing.T, plant putKeeperPlant) *PeerClient {
	t.Helper()
	var err error
	attH := attestation.NewHandler()
	quorumH := quorum.NewHandler()
	identityH := identity.NewHandler()

	isPut := func(evt store.TreeChangeEvent) bool {
		return evt.Context != nil && evt.Context.Operation == "put"
	}
	stripped := func(evt store.TreeChangeEvent) store.TreeChangeEvent {
		c := *evt.Context
		c.KeepCarried = nil
		evt.Context = &c
		return evt
	}
	var p *peer.Peer
	keepBeforeBind := func(evt store.TreeChangeEvent) func() {
		if !isPut(evt) {
			return identityH.KeepBeforeBind(evt)
		}
		switch plant {
		case plantPutKeepsNothing, plantPutIsLocal:
			return nil
		case plantPutKeepsEveryCarried:
			// After identity's own keep (which retains the cert ahead of its
			// binding), keep whatever the put carries for every identity the
			// row staged at this peer — the signers the plant can name.
			release := identityH.KeepBeforeBind(evt)
			if evt.Context.KeepCarried != nil {
				for _, e := range p.LocationIndex().List("/" + string(p.PeerID()) + "/validate/id17/plant/") {
					if ent, ok := p.Store().Get(e.Hash); ok && ent.Type == types.TypePeer {
						_, _ = evt.Context.KeepCarried(evt.Hash, e.Hash)
					}
				}
			}
			return release
		}
		return identityH.KeepBeforeBind(evt)
	}
	onTreeChange := func(evt store.TreeChangeEvent) *store.ConsumerResult {
		if isPut(evt) {
			switch plant {
			case plantPutIsLocal:
				return nil
			case plantPutKeepsNothing:
				evt = stripped(evt)
			}
		}
		return identityH.OnTreeChange(evt)
	}

	p, err = peer.New(
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
		peer.WithNamedSyncHook("attestation/index-maintainer", attH.OnTreeChange),
		peer.WithNamedSyncHook("quorum/cache-invalidator", quorumH.OnTreeChange),
		peer.WithNamedSyncHook("identity/process-attestation", onTreeChange),
		peer.WithPreBindHook("quorum/keep-before-bind", quorumH.KeepBeforeBind),
		peer.WithPreBindHook("identity/keep-before-bind", keepBeforeBind),
		peer.WithHandler("system/attestation", attH),
		peer.WithHandler("system/quorum", quorumH),
		peer.WithHandler("system/identity", identityH),
	)
	if err != nil {
		t.Fatalf("peer.New: %v", err)
	}
	attH.SetupStore(p.Store(), p.LocationIndex(), p.PeerID())
	quorumH.SetupStore(p.Store(), p.LocationIndex(), p.PeerID())
	quorumH.SetupAttestation(attH)
	identityH.SetupAuthority(p.Keypair(), p.Identity())
	identityH.SetupStore(p.Store(), p.LocationIndex(), p.PeerID())
	if err := identityH.SetupSubstrate(attH, quorumH); err != nil {
		t.Fatalf("identity SetupSubstrate: %v", err)
	}

	listenCtx, cancelListen := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go func() { _ = p.ListenReady(listenCtx, ready) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("listener not ready in 5s")
	}
	client, err := NewPeerClient(p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	connCtx, connCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer connCancel()
	if err := client.Connect(connCtx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	client.PerformHandshake(connCtx)
	if !client.Connected() {
		t.Fatal("handshake failed")
	}
	t.Cleanup(func() {
		client.Close()
		cancelListen()
		_ = p.Close()
	})
	return client
}

// TestPutKeeperRowDiscriminates runs identity_d17_a_put_keeps_its_carried_
// entitled_signatures against go's own identity stack, then against each
// planted reading of a put that does not keep, and requires the row to go
// red on each plant's own symptom while its merge control stays green.
func TestPutKeeperRowDiscriminates(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant putKeeperPlant
		want  string // "" = PASS; otherwise a substring of the FAIL message
	}{
		{"correct", plantNone, ""},
		{"put_keeps_nothing", plantPutKeepsNothing, "The put road keeps nothing"},
		{"put_is_a_local_write", plantPutIsLocal, "cert still bound: true"},
		{"put_keeps_every_carried", plantPutKeepsEveryCarried, "a stranger's genuine signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := startIdentityPeer(t, tc.plant)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			out := id17PutKeeps(ctx, client, "validate/id17/plant/"+tc.name)
			t.Logf("%v: %s", out.Severity(), out.message)
			if tc.want == "" {
				if out.Severity() != Pass {
					t.Fatalf("against a correct peer: %v %s", out.Severity(), out.message)
				}
				return
			}
			if out.Severity() != Fail {
				t.Fatalf("plant %s: the row answered %v (%s); want FAIL", tc.name, out.Severity(), out.message)
			}
			if strings.HasPrefix(out.message, "fixture:") || strings.HasPrefix(out.message, "control:") {
				t.Fatalf("plant %s: the row failed on its fixture or control, not on the put arm: %s", tc.name, out.message)
			}
			if !strings.Contains(out.message, tc.want) {
				t.Fatalf("plant %s: FAIL message %q does not name %q", tc.name, out.message, tc.want)
			}
		})
	}
}

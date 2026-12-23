package validate

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/peer"
)

// TestHarnessPeerKeyFromEnvironment: a keypair file named by the environment
// is the peer's key only when it is the peer under test's; another peer's
// key is an error, never a silent fallback, and an unreadable file is one too.
func TestHarnessPeerKeyFromEnvironment(t *testing.T) {
	peer, _ := crypto.Generate()
	other, _ := crypto.Generate()
	dir := t.TempDir()
	if err := crypto.SaveIdentityToDir(dir, "peer", peer); err != nil {
		t.Fatal(err)
	}
	if err := crypto.SaveIdentityToDir(dir, "other", other); err != nil {
		t.Fatal(err)
	}
	client := &PeerClient{remotePeerID: peer.PeerID()}

	t.Setenv(peerKeyEnv, filepath.Join(dir, "peer"))
	kp, _, err := harnessPeerKey(client)
	if err != nil || kp.PeerID() != peer.PeerID() {
		t.Fatalf("the peer's own key file: %v, %s", err, kp.PeerID())
	}
	t.Setenv(peerKeyEnv, filepath.Join(dir, "other"))
	if _, _, err := harnessPeerKey(client); err == nil || !strings.Contains(err.Error(), "not the peer under test") {
		t.Errorf("another peer's key file was accepted: %v", err)
	}
	t.Setenv(peerKeyEnv, filepath.Join(dir, "absent"))
	if _, _, err := harnessPeerKey(client); err == nil {
		t.Error("an unreadable key file was accepted")
	}
}

// TestMultisigRowsRunWithAHarnessHeldKey: with the peer's key named by
// ENTITY_VALIDATE_PEER_KEY, the seven rows that need a root the peer's key
// signed (-E E5's satisfaction mode) run instead of skipping, and every row of
// the category passes against an in-process peer built from this tree.
func TestMultisigRowsRunWithAHarnessHeldKey(t *testing.T) {
	sessionDefaultsForTest(t)
	p := startOrderPeer(t, peer.WithSession(true))
	dir := t.TempDir()
	if err := crypto.SaveIdentityToDir(dir, "peer", p.Keypair()); err != nil {
		t.Fatal(err)
	}
	t.Setenv(peerKeyEnv, filepath.Join(dir, "peer"))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	client, err := NewPeerClient(p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	for _, c := range client.PerformHandshake(ctx) {
		if c.Severity == Fail {
			t.Fatalf("handshake: %s: %s", c.Name, c.Message)
		}
	}
	res := runMultiSig(ctx, client)
	if len(res) == 0 {
		t.Fatal("the multisig category returned no rows")
	}
	for _, c := range res {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
}

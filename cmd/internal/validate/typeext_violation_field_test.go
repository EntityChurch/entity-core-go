package validate

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/peer"
	typeext "go.entitychurch.org/entity-core-go/ext/type"
	constrainth "go.entitychurch.org/entity-core-go/ext/type/constraint"
)

// TestViolationFieldRowAgainstThisTree drives VIOLATION-FIELD-1 against a
// peer built from this tree with the type extension wired.
func TestViolationFieldRowAgainstThisTree(t *testing.T) {
	sessionDefaultsForTest(t)
	p := startOrderPeer(t, peer.WithSession(true), peer.WithHandler("system/type", typeext.NewHandler()),
		peer.WithHandler("system/type/constraint", constrainth.NewHandler()))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	client, err := NewPeerClient(p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, c := range client.PerformHandshake(ctx) {
		if c.Severity == Fail {
			t.Fatalf("handshake: %s: %s", c.Name, c.Message)
		}
	}
	found := false
	for _, c := range runType(ctx, client) {
		if c.Name != rowViolationField {
			continue
		}
		found = true
		if c.Severity != Pass {
			t.Fatalf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
	if !found {
		t.Fatal("the row did not run")
	}
}

package validate

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/peer"
	typeext "go.entitychurch.org/entity-core-go/ext/type"
	constrainth "go.entitychurch.org/entity-core-go/ext/type/constraint"
)

// TestViolationFieldAm1RowsAgainstThisTree drives VIOLATION-FIELD-2…4 (-M
// Amendment 1 §9.7) and VIOLATION-FIELD-5…8 (Amendment 2 §10.5) against a
// peer built from this tree with the type extension wired, over the session
// binding the gate runs.
func TestViolationFieldAm1RowsAgainstThisTree(t *testing.T) {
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
	want := map[string]bool{rowViolationField2: false, rowViolationField3: false, rowViolationField4: false,
		rowViolationField5: false, rowViolationField6: false, rowViolationField7: false, rowViolationField8: false}
	for _, c := range runType(ctx, client) {
		if _, ok := want[c.Name]; !ok {
			continue
		}
		want[c.Name] = true
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
	for name, ran := range want {
		if !ran {
			t.Errorf("%s did not run", name)
		}
	}
}

package peer

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
)

// TestFinalCloseFuncsRunAfterEveryCloseFunc: the store's close, registered
// final, runs after every ordinary close func, whatever the registration
// order (W-25c-4: entity-peer registered the sqlite close before local files'
// watchers, so the store closed under their final flush).
func TestFinalCloseFuncsRunAfterEveryCloseFunc(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	p, err := New(
		WithIdentity(kp),
		WithCloseFunc(func() { order = append(order, "first") }),
		WithFinalCloseFunc(func() { order = append(order, "store") }),
		WithCloseFunc(func() { order = append(order, "registered after the store") }),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	want := []string{"first", "registered after the store", "store"}
	if len(order) != len(want) {
		t.Fatalf("close order = %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("close order = %v, want %v", order, want)
		}
	}
}

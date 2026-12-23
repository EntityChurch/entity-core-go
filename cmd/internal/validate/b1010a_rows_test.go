package validate

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

// TestB1010aRowsPassAgainstThisTree drives the rows arch -09-q §6 (G-09p-1)
// and §5 added — put with entity: null is a removal, and supersede's
// previous_hash answers an inadmissible hash as one not held — against an
// in-process peer built from this tree, and requires each to PASS. A row that
// cannot pass against the kernel it was written beside is a harness defect.
func TestB1010aRowsPassAgainstThisTree(t *testing.T) {
	attH := attestation.NewHandler()
	p := startOrderPeer(t,
		peer.WithHandler("system/attestation", attH),
		peer.WithNamedSyncHook("attestation/index-maintainer", attH.OnTreeChange))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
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

	want := map[string]bool{
		"put_remove_null_entity_bound_200":             false,
		"put_remove_null_entity_unbound_404_not_found": false,
	}
	for _, c := range runTreePutErrorCodes(ctx, client) {
		if _, ok := want[c.Name]; ok {
			want[c.Name] = true
			if c.Severity != Pass {
				t.Errorf("%s: %v %s", c.Name, c.Severity, c.Message)
			}
		}
	}
	for name, seen := range want {
		if !seen {
			t.Errorf("%s: the category did not run it", name)
		}
	}

	out := probeAttSupersedePreviousNotHeld(ctx, client)
	if out.Severity() != Pass {
		t.Errorf("%s: %v %s", rowAttSupersedePreviousNotHeld, out.Severity(), out.message)
	}
}

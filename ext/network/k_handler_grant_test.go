package network

import (
	"context"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestKThePeerPresentsItsOwnHandlerGrantUnderItsRecord is -K DRAFT 2 §8's
// self-presented handler grant row: NETWORK's self-execute sends the handler
// grant as an EXECUTE's capability, so the grant is a root the peer presents
// and carries a record (DRAFT 1 excluded it; all three seats found that
// false). Recorded → 200. The record is what is read: dropped → 403
// capability_denied, so the 200 is the record's and not a skipped check.
func TestKThePeerPresentsItsOwnHandlerGrantUnderItsRecord(t *testing.T) {
	kp, _ := crypto.Generate()
	lp := startLifecyclePeer(t, kp, "127.0.0.1:0", nil)

	emptyRaw, _ := ecf.Encode(map[string]interface{}{})
	emptyParams, _ := entity.NewEntity("primitive/any", cbor.RawMessage(emptyRaw))
	status := func() (uint, string) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		st, res, err := lp.h.selfExecute(ctx, HandlerPattern, "status", emptyParams,
			&types.ResourceTarget{Targets: []string{HandlerPattern}}, "")
		if err != nil {
			t.Fatalf("status dispatch: %v", err)
		}
		// selfExecute returns the result entity's data: for a refusal, the
		// system/error payload.
		var ed struct {
			Code string `cbor:"code"`
		}
		_ = ecf.Decode(res, &ed)
		return st, ed.Code
	}

	grant, _, err := lp.h.handlerGrant()
	if err != nil {
		t.Fatal(err)
	}
	if !capability.HoldsIssuanceRecord(lp.p.LocationIndex(), grant.ContentHash) {
		t.Fatal("the network handler grant has no issuance record: the peer mints a root it presents without recording it (-K §3.2)")
	}
	if st, code := status(); st != 200 {
		t.Fatalf("self-execute under the recorded handler grant: got (%d, %q), want 200", st, code)
	}
	if _, ok, err := lp.p.LocationIndex().Remove(capability.IssuancePathFor(grant.ContentHash)); err != nil || !ok {
		t.Fatalf("drop the record: ok=%v err=%v", ok, err)
	}
	if st, code := status(); st != 403 || code != "capability_denied" {
		t.Fatalf("self-execute with the handler grant's record dropped: got (%d, %q), want 403 capability_denied", st, code)
	}
}

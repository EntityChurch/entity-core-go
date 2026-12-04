package protocol

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestRenew_CountsAgainstHandshakeRate is S-6 / §4.10(h): "connect:renew
// counts against it too. Past it, ... for renew, 429 rate_limited". renew does
// a handshake's minting work, so a renew the counter refuses must be answered
// before anything is minted, and must be counted against the session's
// observed source. go answered renew uncounted until 2026-10-07.
func TestRenew_CountsAgainstHandshakeRate(t *testing.T) {
	kp, _ := crypto.Generate()
	ch, err := NewConnectHandler(kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	ch.SetRenewAdmit(func(src string) bool { asked = append(asked, src); return false })

	cs := &ConnectionState{
		Completed:          true,
		RemoteIdentityHash: hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: [64]byte{1}},
		ObservedAddress:    "203.0.113.7:4444",
	}
	// A nil Context: a refused renew must not reach the store, the key
	// revocation check or the mint.
	resp, err := ch.handleRenew(&handler.Request{Operation: "renew"}, cs)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 429 {
		t.Fatalf("renew past the handshake rate: status %d, want 429", resp.Status)
	}
	var e types.ErrorData
	if err := cbor.Unmarshal(resp.Result.Data, &e); err != nil {
		t.Fatal(err)
	}
	if e.Code != "rate_limited" {
		t.Fatalf("renew past the handshake rate: code %q, want rate_limited", e.Code)
	}
	if len(asked) != 1 || asked[0] != cs.ObservedAddress {
		t.Fatalf("renew must count once against the session's observed source; counted %q", asked)
	}
}

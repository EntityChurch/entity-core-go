package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
)

// The cost of carried-request DRAFT 2 §3a at go, for keystone's measurement
// to be read beside: one wire dispatch with and without the response
// signature (the same path; only SignWireResponse differs), and the caller's
// verification alone. Run: go test ./core/protocol -run '^$' -bench SignedResponse
func BenchmarkSignedResponse(b *testing.B) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	d := newF12Dispatcher(b, localKP)
	lid, _ := localKP.IdentityEntity()
	d.LocalIdentityHash = lid.ContentHash // as cmd/entity-peer wires it
	cid, _ := callerKP.IdentityEntity()
	uri := entity.PathToURI("/" + string(localKP.PeerID()) + "/system/tree")
	env, err := CreateAuthenticatedExecute(callerKP, cid, cid, "bench-1", uri, "get", cid, nil)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	cs := NewConnectionState()

	b.Run("dispatch-unsigned", func(b *testing.B) {
		for b.Loop() {
			if _, err := d.dispatchEnvelope(ctx, env, cs); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("dispatch-signed", func(b *testing.B) {
		for b.Loop() {
			if _, err := d.DispatchEnvelope(ctx, env, cs); err != nil {
				b.Fatal(err)
			}
		}
	})
	resp, err := d.DispatchEnvelope(ctx, env, cs)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("verify", func(b *testing.B) {
		for b.Loop() {
			if err := VerifyResponse(resp, lid, env.Root.ContentHash, true); err != nil {
				b.Fatal(err)
			}
		}
	})
}

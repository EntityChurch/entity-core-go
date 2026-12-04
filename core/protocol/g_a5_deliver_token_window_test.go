package protocol

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// G-A5 (go AUDIT-2026-11-06-a §2), the time half. EXTENSION-CONTINUATION
// §3.6a: the result deliver_token carries `expires_at: <= the continuation's
// own dispatch window`, and §4.3: "the token's TTL bounds the continuation's
// effective dispatch window". The window is therefore the dispatch
// capability's — the authority the dispatch that asks for the delivery runs
// under. Driven through the dispatcher's remote branch, the site that mints
// for a cross-peer continuation dispatch.
func TestGA5_DeliverTokenExpiresWithinTheDispatchWindow(t *testing.T) {
	for _, tc := range []struct {
		name   string
		window *uint64 // the dispatch capability's expires_at
	}{
		{"finite_window", ptrU64(capability.FreshnessNow() + 5*60_000)},
		{"unbounded_window", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var captured capturedDispatch
			d, _, localIdentity := newDeliveryDispatcher(t, &captured)
			d.Registry.Register("system/inbox", inboxStub{})
			remoteKP, _ := crypto.Generate()

			dispatchCap, err := types.CapabilityTokenData{
				Grants: []types.GrantEntry{{
					Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
					Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
					Operations: types.CapabilityScope{Include: []string{"get"}},
				}},
				Granter:   types.SingleSigGranter(localIdentity.ContentHash),
				Grantee:   localIdentity.ContentHash,
				CreatedAt: capability.FreshnessNow() - 1000,
				ExpiresAt: tc.window,
			}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			exec := d.makeLocalExecute(context.Background(), &handler.HandlerContext{Origin: handler.OriginPeer, LocalPeerID: d.LocalPeerID})
			resp, err := exec(context.Background(), "entity://"+string(remoteKP.PeerID())+"/system/tree", "get", entity.Entity{},
				handler.WithCapability(dispatchCap),
				handler.WithDeliverTo(&types.DeliverySpec{
					URI:       "entity://" + string(d.LocalPeerID) + "/system/inbox/result-1",
					Operation: "receive",
				}))
			if err != nil || resp == nil || resp.Status != 200 {
				t.Fatalf("dispatch: %v %+v", err, resp)
			}
			if len(captured.async) == 0 || captured.async[0] == nil {
				t.Fatal("no async delivery carried — the deliver_token was not minted")
			}
			tok := captured.async[0].DeliverToken
			if _, ok := captured.async[0].Extras[tok.ContentHash]; !ok {
				t.Fatal("the deliver_token entity does not ride the dispatch")
			}
			td, err := types.CapabilityTokenDataFromEntity(tok)
			if err != nil {
				t.Fatal(err)
			}
			if td.ExpiresAt == nil {
				t.Fatalf("G-A5: the deliver_token has no expires_at — a standing grant to the servicing peer over %v (§3.6a: expires_at <= the dispatch window)",
					td.Grants[0].Resources.Include)
			}
			if *td.ExpiresAt <= td.CreatedAt {
				t.Fatalf("deliver_token expires_at %d not after created_at %d", *td.ExpiresAt, td.CreatedAt)
			}
			if tc.window != nil && *td.ExpiresAt > *tc.window {
				t.Fatalf("G-A5: deliver_token expires_at %d outlives the dispatch window %d (§3.6a)", *td.ExpiresAt, *tc.window)
			}
		})
	}
}

// TestGA5_NoDeliverTokenOutOfAClosedWindow: a dispatch window that has
// already ended mints nothing (ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's
// request, rule 2: a mint whose expires_at would not be later than its
// created_at is refused, 403 capability_expired).
func TestGA5_NoDeliverTokenOutOfAClosedWindow(t *testing.T) {
	var captured capturedDispatch
	d, _, localIdentity := newDeliveryDispatcher(t, &captured)
	d.Registry.Register("system/inbox", inboxStub{})
	remoteKP, _ := crypto.Generate()
	ended := capability.FreshnessNow() - 60_000
	dispatchCap, _ := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}},
		Granter:   types.SingleSigGranter(localIdentity.ContentHash),
		Grantee:   localIdentity.ContentHash,
		CreatedAt: ended - 60_000,
		ExpiresAt: &ended,
	}.ToEntity()
	exec := d.makeLocalExecute(context.Background(), &handler.HandlerContext{Origin: handler.OriginPeer, LocalPeerID: d.LocalPeerID})
	resp, err := exec(context.Background(), "entity://"+string(remoteKP.PeerID())+"/system/tree", "get", entity.Entity{},
		handler.WithCapability(dispatchCap),
		handler.WithDeliverTo(&types.DeliverySpec{
			URI:       "entity://" + string(d.LocalPeerID) + "/system/inbox/result-1",
			Operation: "receive",
		}))
	if err != nil {
		t.Fatal(err)
	}
	if captured.uri != "" {
		t.Fatalf("a dispatch whose window had ended went out with a deliver_token (response %d)", resp.Status)
	}
	if resp.Status != 403 {
		t.Fatalf("status %d, want 403 capability_expired", resp.Status)
	}
	if ed, _ := types.ErrorDataFromEntity(resp.Result); ed.Code != "capability_expired" {
		t.Fatalf("code %q, want capability_expired", ed.Code)
	}
}

func ptrU64(v uint64) *uint64 { return &v }

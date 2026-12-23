package peer

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestAnAcceptorCarriesOnlyACapabilityItHoldsFromTheDialer is core -C Am. 9
// row 68 at the sender: an authored request carries a capability this peer
// holds from its target, normally the grant the target delivered at the
// handshake (§1.4 PD-2, §4.4). On an accepted connection the in-memory session
// cap is the one this peer minted FOR the dialer, so it is never carried: with
// the dialer's grant gone, nothing is sent.
//
// Before the fix the acceptor fell back to that cap and sent it, so the dialer
// got its own token back as the request's authority.
func TestAnAcceptorCarriesOnlyACapabilityItHoldsFromTheDialer(t *testing.T) {
	dialer := newMultiplexTestPeer(t, 0)
	acceptor := newMultiplexTestPeer(t, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialer.Connect(ctx, acceptor.Addr().String())
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close()
	if err := conn.PerformConnect(ctx); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	inbound := acceptorConnFor(t, acceptor, dialer)

	dialerHash, err := protocol.ResolveRemoteIdentityHash(dialer.PeerID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The dialer's grant, as S-4 installs it when authenticate carries one.
	grant, sig := mintOriginatingCap(t, dialerHash, acceptor.identity.ContentHash)
	inbound.SetOriginatingCapability(grant, map[hash.Hash]entity.Entity{sig.ContentHash: sig})
	// Control: with the dialer's grant held, that grant is what is carried.
	cap, _, ok := inbound.selectOutboundCapability()
	if !ok {
		t.Fatal("control: the acceptor holds the dialer's grant and selected nothing")
	}
	d, err := types.CapabilityTokenDataFromEntity(cap)
	if err != nil {
		t.Fatal(err)
	}
	if cap.ContentHash != grant.ContentHash {
		t.Fatalf("control: the acceptor selected %s, not the dialer's grant %s", cap.ContentHash, grant.ContentHash)
	}
	if g, single := d.Granter.SingleHash(); !single || g != dialerHash || d.Grantee != acceptor.identity.ContentHash {
		t.Fatalf("control: the acceptor selected a capability granted by %v to %s, want the dialer's grant to the acceptor", d.Granter, d.Grantee)
	}

	// The dialer's grant gone: the session cap left is the dialer's own.
	inbound.authMu.Lock()
	inbound.originatingCap, inbound.originatingIncluded = nil, nil
	inbound.authMu.Unlock()
	if sd, err := types.CapabilityTokenDataFromEntity(*inbound.session.Capability); err != nil || sd.Grantee == acceptor.identity.ContentHash {
		t.Fatalf("test is vacuous: the accepted session's own cap is not the one minted for the dialer (%v)", err)
	}
	if got, _, ok := inbound.selectOutboundCapability(); ok {
		t.Fatalf("with no grant from the dialer the acceptor selected %s; it holds no capability from the dialer", got.ContentHash)
	}

	raw, _ := cbor.Marshal(map[string]string{"v": "row 68"})
	params, err := entity.NewEntity("primitive/any", raw)
	if err != nil {
		t.Fatal(err)
	}
	uri := fmt.Sprintf("entity://%s/test/echo", dialer.PeerID())
	if _, err := inbound.Execute(ctx, uri, "echo", params, nil); !errors.Is(err, errNoHeldCapability) {
		t.Fatalf("Execute with no capability held from the target answered %v, want it refused before anything is sent", err)
	}
	if _, err := inbound.ExecuteWithIncluded(ctx, uri, "echo", params, nil, nil); !errors.Is(err, errNoHeldCapability) {
		t.Fatalf("ExecuteWithIncluded with no capability held from the target answered %v, want it refused before anything is sent", err)
	}

	// A dispatch on the reentry road answers it as this peer's own refusal,
	// 403 capability_denied, never a transport code, and the connection,
	// on which nothing failed, stays.
	for name, send := range map[string]func() (*handler.Response, error){
		"RemoteExecute": func() (*handler.Response, error) {
			return acceptor.RemoteExecute(ctx, uri, "echo", params, nil)
		},
		"RemoteExecuteWithIncluded": func() (*handler.Response, error) {
			return acceptor.RemoteExecuteWithIncluded(ctx, uri, "echo", params, nil, nil)
		},
	} {
		resp, err := send()
		if err != nil {
			t.Fatalf("%s answered an error, %v; a send this peer refused is its own 403", name, err)
		}
		var ed types.ErrorData
		if resp.Result.Type == types.TypeError {
			ed, _ = types.ErrorDataFromEntity(resp.Result)
		}
		if resp.Status != 403 || ed.Code != "capability_denied" {
			t.Fatalf("%s answered %d %q, want 403 capability_denied", name, resp.Status, ed.Code)
		}
		if inbound.IsClosed() || acceptor.inboundForReentry(dialer.PeerID()) != inbound {
			t.Fatalf("%s: the refusal closed or unregistered the connection; nothing failed on it", name)
		}
	}
}

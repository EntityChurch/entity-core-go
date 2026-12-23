package peer

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// dialPair has dialer dial each server and returns, per server, the server's
// accepted connection from dialer and dialer's outbound connection to it.
func dialPair(t *testing.T, dialer *Peer, server *Peer) (accepted, outbound *Connection) {
	t.Helper()
	getReq, getRes, _ := tree.CreateGetRequest("system/type/system/peer", "entity")
	uri := fmt.Sprintf("entity://%s/system/tree", server.PeerID())
	// The answer may be a refusal (a server whose floor is empty grants
	// nothing); the session is what is needed.
	_, _ = dialer.remoteExecute(context.Background(), uri, "get", getReq, getRes)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (accepted == nil || outbound == nil) {
		for _, c := range server.Connections() {
			if !c.IsOutbound() && c.ConnState() != nil && c.ConnState().Completed && c.ConnState().RemotePeerID == dialer.PeerID() {
				accepted = c
			}
		}
		for _, c := range dialer.Connections() {
			if c.IsOutbound() && c.ConnState() != nil && c.ConnState().RemotePeerID == server.PeerID() {
				outbound = c
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if accepted == nil || outbound == nil {
		t.Fatalf("no established session from %s to %s", dialer.PeerID(), server.PeerID())
	}
	return accepted, outbound
}

// renewedGrant reads a 200 renew answer: the token it grants, from the
// response's included, with the granter's identity and a signature by it over
// the token that verifies (§4.4's response bullet). It fails the test
// otherwise.
func renewedGrant(t *testing.T, resp entity.Envelope, granter *Peer) (entity.Entity, types.CapabilityTokenData) {
	t.Helper()
	st, code, _, _ := responseStatus(t, resp)
	if st != 200 {
		t.Fatalf("renew answered %d %q, want 200 (-M Am. 1 §9.4: never a refusal)", st, code)
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		t.Fatal(err)
	}
	var ge entity.Entity
	var g types.CapabilityGrantData
	if ecf.Decode(rd.Result, &ge) != nil || ge.Type != types.TypeCapGrant || ecf.Decode(ge.Data, &g) != nil || g.Token.IsZero() {
		t.Fatalf("renew's result is no system/capability/grant naming a token (never no grant, §9.4)")
	}
	tok, ok := resp.Included[g.Token]
	if !ok {
		t.Fatal("renew's response does not carry the token it grants")
	}
	gid, err := granter.Keypair().IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := resp.FindIncluded(gid.ContentHash); !ok {
		t.Fatal("renew's response does not carry the granter's identity")
	}
	signed := false
	for _, e := range resp.Included {
		if e.Type == types.TypeSignature && capability.IsSignatureBy(e, gid, g.Token) {
			signed = true
		}
	}
	if !signed {
		t.Fatal("renew's response carries no signature over the token by the granter that verifies")
	}
	cd, err := types.CapabilityTokenDataFromEntity(tok)
	if err != nil {
		t.Fatal(err)
	}
	if !capability.HoldsIssuanceRecord(granter.locationIndex, g.Token) {
		t.Fatal("the renewed token is not recorded at its granter (§4.2, §5.1)")
	}
	return tok, cd
}

// TestRenewIsServedAtTheDialer is core -M M1 as Amendment 1 §9.4 keeps it
// (RENEW-DIALER-1, in process): the end that dialed serves connect:renew for
// the grant it issued, answering what its authenticate would carry now —
// granted by it to the session's peer, signed and recorded. Mutation: the
// dialer's reader not dispatching connect:renew → no answer.
func TestRenewIsServedAtTheDialer(t *testing.T) {
	harness := startPeer(t, WithSession(true), WithAcceptPlain(true))
	dialer := startPeer(t, WithSession(true), WithRemotePeer(harness.PeerID(), PlainAddressScheme+harness.Addr().String()))
	accepted, _ := dialPair(t, dialer, harness)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := accepted.Renew(ctx)
	if err != nil {
		t.Fatalf("renew sent down the session the dialer opened: %v", err)
	}
	_, cd := renewedGrant(t, resp, dialer)
	hid, _ := harness.Keypair().IdentityEntity()
	did, _ := dialer.Keypair().IdentityEntity()
	if cd.Grantee != hid.ContentHash || !cd.Granter.EqualsHash(did.ContentHash) {
		t.Fatalf("the renewed grant is granted by %v to %v; want by the dialer to the session's peer", cd.Granter, cd.Grantee)
	}
	if len(cd.Grants) == 0 {
		t.Fatal("the dialer's floor covers something, and the renewed grant covers nothing")
	}
}

// TestRenewOfAnEmptyAssemblyIsAnEmptyGrant is -M Amendment 1 §9.4
// (RENEW-EMPTY-1, in process), at both ends: a peer whose floor and policy
// give the other end nothing answers renew 200 with a grant whose token's
// grants is a present empty array, recorded as any root is — never a
// refusal, never no grant. Mutations: a renew of an empty assembly refused, or
// its grants written as null/absent → red.
func TestRenewOfAnEmptyAssemblyIsAnEmptyGrant(t *testing.T) {
	check := func(t *testing.T, resp entity.Envelope, granter *Peer) {
		tok, cd := renewedGrant(t, resp, granter)
		if len(cd.Grants) != 0 {
			t.Fatalf("an empty assembly renewed a grant covering %d entries", len(cd.Grants))
		}
		var m map[string]cbor.RawMessage
		if err := ecf.Decode(tok.Data, &m); err != nil {
			t.Fatal(err)
		}
		if raw, ok := m["grants"]; !ok || !bytes.Equal(raw, []byte{0x80}) {
			t.Fatalf("the token's grants is %x (present %v), want the empty array 80 (grants: [])", raw, ok)
		}
	}
	nothing := WithConnectionGrants([]types.GrantEntry{})
	t.Run("at the responder", func(t *testing.T) {
		server := startPeer(t, WithSession(true), WithAcceptPlain(true), nothing)
		client := startPeer(t, WithSession(true), WithRemotePeer(server.PeerID(), PlainAddressScheme+server.Addr().String()))
		_, outbound := dialPair(t, client, server)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := outbound.Renew(ctx)
		if err != nil {
			t.Fatal(err)
		}
		check(t, resp, server)
	})
	t.Run("at the dialer", func(t *testing.T) {
		harness := startPeer(t, WithSession(true), WithAcceptPlain(true))
		dialer := startPeer(t, WithSession(true), nothing, WithRemotePeer(harness.PeerID(), PlainAddressScheme+harness.Addr().String()))
		accepted, _ := dialPair(t, dialer, harness)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resp, err := accepted.Renew(ctx)
		if err != nil {
			t.Fatal(err)
		}
		check(t, resp, dialer)
	})
}

// TestRenewAtTheDialerCountsAgainstTheSessionsPeer is -M Amendment 1 §9.4's
// second sentence: at the dialing end, §4.10(h)'s per-source limb's source is
// the session's peer. A dialer holding sessions with two peers counts each
// one's renews apart: one past its per-source bound is 429 rate_limited, and
// the other is still answered. Mutation: RenewSource keying the dialer by its
// (empty) observed address → both share one bucket, and the second is 429.
func TestRenewAtTheDialerCountsAgainstTheSessionsPeer(t *testing.T) {
	h1 := startPeer(t, WithSession(true), WithAcceptPlain(true))
	h2 := startPeer(t, WithSession(true), WithAcceptPlain(true))
	dialer := startPeer(t, WithSession(true),
		WithRemotePeer(h1.PeerID(), PlainAddressScheme+h1.Addr().String()),
		WithRemotePeer(h2.PeerID(), PlainAddressScheme+h2.Addr().String()))
	a1, o1 := dialPair(t, dialer, h1)
	a2, _ := dialPair(t, dialer, h2)
	if !o1.ConnState().Initiator {
		t.Fatal("the dialer's connection does not mark itself the initiator")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for attempt := 0; ; attempt++ {
		window := time.Now().Unix()
		src := protocol.RenewSource(o1.ConnState())
		if got, want := src, protocol.PeerSourcePrefix+string(h1.PeerID()); got != want {
			t.Fatalf("the dialer's renew source for h1 is %q, want the session's peer %q", got, want)
		}
		for i := 0; i < handshakesPerSourcePerSecond; i++ {
			dialer.handshakes.admitSource(src)
		}
		r2, err := a2.Renew(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r1, err := a1.Renew(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if time.Now().Unix() != window {
			if attempt < 3 {
				continue // the window turned under the test; its counts reset
			}
			t.Fatal("could not fit the run in one rate window")
		}
		if st, _, _, _ := responseStatus(t, r2); st != 200 {
			t.Fatalf("h2's renew answered %d after h1's source was spent; the sources are not apart", st)
		}
		if st, code, _, _ := responseStatus(t, r1); st != 429 || code != "rate_limited" {
			t.Fatalf("h1's renew past its per-source bound answered %d %q, want 429 rate_limited", st, code)
		}
		return
	}
}

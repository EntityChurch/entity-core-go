package validate

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/relay"
)

// The intermediate hop's authority (EXTENSION-RELAY 1.8 §3.1.1). The target
// is the relay; the next relay is a peer the harness owns, so the harness
// chooses what it grants on connect. Admitted: the next relay grants the
// target relay-forward, and the target forwards. Refused: it grants nothing
// that covers the forward, and the target answers its caller 403
// capability_denied — a refused hop is not an unreachable one, so §6.2.1's
// fallback does not fire and nothing is queued. Whose 403 it is: the target
// may send the forward and relay the next relay's refusal, or — having
// received a grant on connect that does not cover the forward — refuse at
// its own gate without sending it. Both are conformant; what the refused row
// needs is that the target CONNECTED to the next relay, which is what makes
// the 403 a judgement on the next relay's grant rather than the target's
// refusal of us. The admitted row needs the forward itself to arrive.
const (
	rowRelayHopAdmitted = "relay_hop_forwards_under_the_grant_the_next_relay_delivered"
	rowRelayHopRefused  = "relay_hop_refused_by_the_next_relay_is_403_not_fallback"
	rowRelayHopDead     = "relay_hop_to_a_dead_address_is_unreachable_and_falls_back"
	relayHopRef         = "EXTENSION-RELAY 1.8 §3.1.1 (intermediate hop) with §5.4 and V7 §4.4 / §6.9a.2"
)

// relayNextHop is a harness-owned relay serving behind its own listener. It
// counts the system/relay:forward EXECUTEs it receives.
type relayNextHop struct {
	peer             *peer.Peer
	ln               net.Listener
	addr, id, hexID  string
	mu               sync.Mutex
	forwardsReceived int
	connections      int
}

func (n *relayNextHop) noteInbound(evt peer.WireEvent) {
	if evt.Direction != peer.WireInbound || evt.RootType != types.TypeExecute {
		return
	}
	var env entity.Envelope
	if ecf.Decode(evt.FrameBytes, &env) != nil {
		return
	}
	var ed types.ExecuteData
	if ecf.Decode(env.Root.Data, &ed) != nil {
		return
	}
	if ed.Operation == relay.OpForward && strings.HasSuffix(ed.URI, "/"+relay.HandlerPattern) {
		n.mu.Lock()
		n.forwardsReceived++
		n.mu.Unlock()
	}
}

func (n *relayNextHop) forwards() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.forwardsReceived
}

func (n *relayNextHop) connectionsAccepted() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.connections
}

func (n *relayNextHop) close() {
	n.ln.Close()
	n.peer.Close()
}

func startRelayNextHop(grants []types.GrantEntry) (*relayNextHop, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, fmt.Errorf("generate next-relay keypair: %w", err)
	}
	n := &relayNextHop{}
	rh := relay.NewHandler()
	p, err := peer.New(
		peer.WithIdentity(kp),
		peer.WithConnectionGrants(grants),
		peer.WithWireHook("relay-next-hop", n.noteInbound),
		peer.WithHandler(relay.HandlerPattern, rh),
		peer.WithSession(SessionMode),
	)
	if err != nil {
		return nil, fmt.Errorf("construct next-relay peer: %w", err)
	}
	rh.SetupStore(string(p.PeerID()))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("next-relay listen: %w", err)
	}
	h, err := types.ComputePeerIdentityHashFromPeerID(p.PeerID())
	if err != nil {
		ln.Close()
		p.Close()
		return nil, fmt.Errorf("derive next-relay identity hash: %w", err)
	}
	n.peer, n.ln = p, ln
	n.addr, n.id, n.hexID = ln.Addr().String(), string(p.PeerID()), types.PeerIdentityHashHex(h)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			n.mu.Lock()
			n.connections++
			n.mu.Unlock()
			go p.ServeConn(raw)
		}
	}()
	return n, nil
}

// forwardViaNextHop has the target forward toward a destination nobody can
// reach, through a harness-owned next relay granting grants. It returns the
// target's status and code, its forward-result status, how many forwards the
// next relay received, and how many connections it accepted.
func forwardViaNextHop(ctx context.Context, client *PeerClient, grants []types.GrantEntry) (uint, string, string, int, int, *CheckOutcome) {
	if !client.GrantsAllow("system/peer/transport/*") {
		o := SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
		return 0, "", "", 0, 0, &o
	}
	n, err := startRelayNextHop(grants)
	if err != nil {
		o := FailCheck("start in-process next relay: " + err.Error())
		return 0, "", "", 0, 0, &o
	}
	defer n.close()
	if _, err := client.TreePut(ctx, transportProfilePath(n.hexID), tcpProfileEntityFor(n.id, n.addr)); err != nil {
		o := FailCheck("publish the next relay's transport profile on the target: " + err.Error())
		return 0, "", "", 0, 0, &o
	}
	dest, err := crypto.Generate()
	if err != nil {
		o := FailCheck("generate destination: " + err.Error())
		return 0, "", "", 0, 0, &o
	}
	inner, err := makeRelayInnerEnvelope(fmt.Sprintf("relay-hop-%d", time.Now().UnixNano()))
	if err != nil {
		o := FailCheck("build inner: " + err.Error())
		return 0, "", "", 0, 0, &o
	}
	destID := string(dest.PeerID())
	params, err := types.ForwardRequestData{
		Destination: destID, Route: []string{n.id, destID}, NextHop: n.id,
		TTLHops: 4, EnvelopeInner: inner.ContentHash,
	}.ToEntity()
	if err != nil {
		o := FailCheck("build forward-request: " + err.Error())
		return 0, "", "", 0, 0, &o
	}
	st, result, err := relayExecute(ctx, client, relay.OpForward, params, map[hash.Hash]entity.Entity{inner.ContentHash: inner})
	if err != nil {
		o := FailCheck(":forward execute: " + err.Error())
		return 0, "", "", 0, 0, &o
	}
	var frStatus string
	if fr, ferr := types.ForwardResultDataFromEntity(result); ferr == nil {
		frStatus = fr.Status
	}
	return st, relayErrCode(result), frStatus, n.forwards(), n.connectionsAccepted(), nil
}

func runRelayHopGrantRows(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Run(rowRelayHopAdmitted, func() CheckOutcome {
		st, code, fr, seen, _, o := forwardViaNextHop(ctx, client, []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{relay.HandlerPattern}},
			Resources:  types.CapabilityScope{Include: []string{relay.HandlerPattern, relay.HandlerPattern + "/*"}},
			Operations: types.CapabilityScope{Include: []string{relay.OpForward}},
		}})
		if o != nil {
			return *o
		}
		if st == 401 || (st == 403 && seen == 0) {
			return SkipCheck(fmt.Sprintf("the target refused our forward itself (%d/%q) without reaching the next relay — our own grant there is not established, so the hop is unmeasured", st, code))
		}
		if st != 200 || fr != types.ForwardStatusForwarded {
			return FailCheck(fmt.Sprintf("the next relay granted the target relay-forward on connect, and the target answered %d/%q (forward-result %q), want 200 %q (%s)",
				st, code, fr, types.ForwardStatusForwarded, relayHopRef))
		}
		if seen == 0 {
			return FailCheck(fmt.Sprintf("the target answered %q but the next relay received no forward: the hop was not sent (%s)", fr, relayHopRef))
		}
		return PassCheck("forwarded under the grant the next relay delivered on connect")
	})
	r.Run(rowRelayHopRefused, func() CheckOutcome {
		st, code, fr, _, conns, o := forwardViaNextHop(ctx, client, []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"test/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}})
		if o != nil {
			return *o
		}
		if st == 401 {
			return SkipCheck(fmt.Sprintf("the target refused our forward itself (%d/%q) — unmeasured", st, code))
		}
		if st == 200 {
			return FailCheck(fmt.Sprintf("the next relay granted nothing covering relay-forward and refused the hop, and the target told its caller 200 %q: a refusal was reported as success, or queued as if unreachable (%s)", fr, relayHopRef))
		}
		if st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("the next relay refused the hop; the target answered %d/%q, want 403 capability_denied (%s)", st, code, relayHopRef))
		}
		if conns == 0 {
			return SkipCheck("the target answered 403 capability_denied without connecting to the next relay, so the refusal cannot be told from its own refusal of us — unmeasured here; the admitted twin decides whether it reaches the next relay at all")
		}
		return PassCheck("refused 403 capability_denied on the grant the next relay delivered, nothing queued")
	})
	// The refused row's other half: a next relay with a published profile
	// that nobody answers at. Nothing can be asked, so nothing is refused —
	// §6.2.1's trigger, not §3.1.1's. The address is a port the harness bound
	// and released, so the dial is refused at TCP. (mp3's comment names a
	// port-1 profile but drives a peer with no profile at all; this is the
	// row that dials.) A 403 here fails: PD-2 runs after the connect that
	// delivers the credential, so a connect that fails is unreachable, never
	// refused — arch ruled py SA-PY-98 as C-4 (2026-10-20), and until then this
	// arm WARNed. Every other wrong answer fails too.
	r.Run(rowRelayHopDead, func() CheckOutcome {
		if !client.GrantsAllow("system/peer/transport/*") {
			return SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return FailCheck("reserve a port to release: " + err.Error())
		}
		dead := ln.Addr().String()
		ln.Close()
		hopKP, err := crypto.Generate()
		if err != nil {
			return FailCheck("generate next-relay identity: " + err.Error())
		}
		hopHash, err := types.ComputePeerIdentityHashFromPeerID(hopKP.PeerID())
		if err != nil {
			return FailCheck("derive next-relay identity hash: " + err.Error())
		}
		hopID := string(hopKP.PeerID())
		if _, err := client.TreePut(ctx, transportProfilePath(types.PeerIdentityHashHex(hopHash)), tcpProfileEntityFor(hopID, dead)); err != nil {
			return FailCheck("publish the dead next relay's transport profile on the target: " + err.Error())
		}
		dest, err := crypto.Generate()
		if err != nil {
			return FailCheck("generate destination: " + err.Error())
		}
		inner, err := makeRelayInnerEnvelope(fmt.Sprintf("relay-hop-dead-%d", time.Now().UnixNano()))
		if err != nil {
			return FailCheck("build inner: " + err.Error())
		}
		destID := string(dest.PeerID())
		params, err := types.ForwardRequestData{
			Destination: destID, Route: []string{hopID, destID}, NextHop: hopID,
			TTLHops: 4, EnvelopeInner: inner.ContentHash,
		}.ToEntity()
		if err != nil {
			return FailCheck("build forward-request: " + err.Error())
		}
		st, result, err := relayExecute(ctx, client, relay.OpForward, params, map[hash.Hash]entity.Entity{inner.ContentHash: inner})
		if err != nil {
			return FailCheck(":forward execute: " + err.Error())
		}
		code := relayErrCode(result)
		if st == 401 {
			return SkipCheck(fmt.Sprintf("the target refused our forward itself (%d/%q) — unmeasured", st, code))
		}
		if st == 403 {
			return FailCheck(fmt.Sprintf("the next relay's address refuses connections (%s), and the target answered 403/%q: an unreachable hop reported as a refusal. PD-2 runs after the connect that delivers the credential, so a connect that fails ends before the gate — unreachable, never 403 (arch ROUTING-2026-10-20-b C-4, py SA-PY-98) — %s", dead, code, relayHopRef))
		}
		fr, ferr := types.ForwardResultDataFromEntity(result)
		if st != 200 || ferr != nil || fr.Status != types.ForwardStatusQueuedFallback {
			got := ""
			if ferr == nil {
				got = fr.Status
			}
			return FailCheck(fmt.Sprintf("the next relay's address refuses connections (%s); the target answered %d/%q (forward-result %q), want 200 %q — EXTENSION-RELAY 1.8 §6.2.1", dead, st, code, got, types.ForwardStatusQueuedFallback))
		}
		return PassCheck(fmt.Sprintf("a next relay nobody answers at was unreachable, not refused: 200 %s, stored_at=%q", fr.Status, fr.StoredAt))
	})
}

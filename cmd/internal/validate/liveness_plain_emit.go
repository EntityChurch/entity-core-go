package validate

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/inbox"
)

// The send side over plain (py P-19-E). Every other plain row drives the
// target as a RESPONDER; this one makes it the INITIATOR and reads what it
// wrote. A profile naming plain is dialed over plain and nothing else
// (channel DRAFT 3 §4.3), and a request authored over a binding that is not
// secure is carried and carries expires_at (carried-request DRAFT 2 §3).
// Asserted at a counterpart the harness owns, ahead of any receiver logic,
// since a receiver that does not enforce the rule cannot see its omission.
const rowPlainEmitExpiresAt = "liveness_plain_dial_carries_expires_at"

// plainCounterpart is a harness-owned peer serving plain behind its own
// listener, so it can record which binding each inbound connection opened.
type plainCounterpart struct {
	peer   *peer.Peer
	ln     net.Listener
	addr   string
	peerID string
	hexID  string

	mu       sync.Mutex
	openings []string            // first three bytes of each inbound connection
	authored []types.ExecuteData // every authored EXECUTE received
}

// openingConn records a connection's first three bytes: "ECS" ecs, "ECP"
// plain, 0x16… a TLS record.
type openingConn struct {
	net.Conn
	pc   *plainCounterpart
	seen []byte
	done bool
}

func (c *openingConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if !c.done && n > 0 {
		c.seen = append(c.seen, b[:n]...)
		if len(c.seen) >= 3 {
			c.done = true
			c.pc.mu.Lock()
			c.pc.openings = append(c.pc.openings, string(c.seen[:3]))
			c.pc.mu.Unlock()
		}
	}
	return n, err
}

func (pc *plainCounterpart) noteInbound(evt peer.WireEvent) {
	if evt.Direction != peer.WireInbound || evt.RootType != types.TypeExecute {
		return
	}
	var env entity.Envelope
	if ecf.Decode(evt.FrameBytes, &env) != nil {
		return
	}
	var ed types.ExecuteData
	if ecf.Decode(env.Root.Data, &ed) != nil || ed.Author.IsZero() {
		return
	}
	pc.mu.Lock()
	pc.authored = append(pc.authored, ed)
	pc.mu.Unlock()
}

func (pc *plainCounterpart) snapshot() ([]string, []types.ExecuteData) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return append([]string(nil), pc.openings...), append([]types.ExecuteData(nil), pc.authored...)
}

func (pc *plainCounterpart) close() {
	pc.ln.Close()
	pc.peer.Close()
}

func startPlainCounterpart() (*plainCounterpart, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, fmt.Errorf("generate counterpart keypair: %w", err)
	}
	pc := &plainCounterpart{}
	p, err := peer.New(
		peer.WithIdentity(kp),
		peer.WithConnectionGrants(peer.OpenAccessGrants()),
		peer.WithWireHook("plain-emit-authored", pc.noteInbound),
		peer.WithHandler("system/inbox", inbox.NewHandler()),
		peer.WithSession(SessionMode),
		peer.WithAcceptPlain(true),
	)
	if err != nil {
		return nil, fmt.Errorf("construct counterpart peer: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("counterpart listen: %w", err)
	}
	h, err := types.ComputePeerIdentityHashFromPeerID(p.PeerID())
	if err != nil {
		ln.Close()
		p.Close()
		return nil, fmt.Errorf("derive counterpart identity hash: %w", err)
	}
	pc.peer, pc.ln = p, ln
	pc.addr, pc.peerID, pc.hexID = ln.Addr().String(), string(p.PeerID()), types.PeerIdentityHashHex(h)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go p.ServeConn(&openingConn{Conn: raw, pc: pc})
		}
	}()
	return pc, nil
}

// tcpProfileEntityOn is tcpProfileEntityFor with the binding named.
func tcpProfileEntityOn(peerID, addr, channel string) entity.Entity {
	data := types.TCPProfileData{
		PeerID:        peerID,
		TransportType: "tcp",
		Endpoint:      types.TransportEndpointURL{URL: "tcp://" + addr},
		SupportedOps:  []string{types.OpExecute},
		Freshness:     "live",
		NonceRequired: true,
		CapFlow:       "both",
		AdvertisedAt:  uint64(time.Now().UnixMilli()),
		Channel:       channel,
	}
	raw, _ := ecf.Encode(data)
	ent, _ := entity.NewEntity(types.TypePeerTransportTCP, cbor.RawMessage(raw))
	return ent
}

func runPlainEmitRow(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Run(rowPlainEmitExpiresAt, func() CheckOutcome {
		if !client.GrantsAllow("system/peer/transport/*") {
			return SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
		}
		pc, err := startPlainCounterpart()
		if err != nil {
			return FailCheck("start in-process plain counterpart: " + err.Error())
		}
		defer pc.close()

		tag := fmt.Sprintf("plain-emit-%d", time.Now().UnixNano())
		if _, err := client.TreePut(ctx, transportProfilePath(pc.hexID), tcpProfileEntityOn(pc.peerID, pc.addr, "plain")); err != nil {
			return FailCheck("publish the counterpart's plain transport profile: " + err.Error())
		}
		deliverURI := "entity://" + pc.peerID + "/system/inbox/" + tag
		dc, err := client.DeliveryTokenFromOwner(pc.peer.Keypair(), pc.peer.Identity(), client.RemotePeerIdentityHash(), deliverURI, "receive", 5*time.Minute)
		if err != nil {
			return FailCheck("create delivery token: " + err.Error())
		}
		if err := dc.RecordAt(pc.peer.Store(), pc.peer.LocationIndex()); err != nil {
			return FailCheck("record delivery token: " + err.Error())
		}
		if _, _, _, err := client.SubscribeChained(ctx, "system/validate/"+tag+"/*", deliverURI, "receive",
			dc, []string{"created"}, nil); err != nil {
			return FailCheck("subscribe: " + err.Error())
		}
		if _, err := client.TreePut(ctx, "system/validate/"+tag+"/emit", mustCreateEntity("test/liveness-probe", map[string]string{"phase": "plain-emit"})); err != nil {
			return FailCheck("trigger put: " + err.Error())
		}

		var openings []string
		var authored []types.ExecuteData
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if openings, authored = pc.snapshot(); len(authored) > 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		for _, o := range openings {
			if o != "ECP" {
				return FailCheck(fmt.Sprintf("the target dialed a profile naming plain and opened with %q, not \"ECP\": a dial uses the binding its address names and never another (V7 §4.0a)", o))
			}
		}
		if len(openings) == 0 {
			return FailCheck("the target never dialed the counterpart's plain profile within 15s: its subscription delivery did not go out over the binding the profile names (V7 §4.0a, system/transport.channel)")
		}
		if len(authored) == 0 {
			return FailCheck(fmt.Sprintf("the target opened %d plain connection(s) but authored no EXECUTE on them within 15s: the delivery this row reads never arrived", len(openings)))
		}
		for _, ed := range authored {
			if ed.ExpiresAt == nil {
				return FailCheck(fmt.Sprintf("the target's %s to %s went over plain with no expires_at: a request on a binding that is not secure is carried and must carry its own deadline (V7 §4.2a)", ed.Operation, ed.URI))
			}
		}
		return PassCheck(fmt.Sprintf("%d authored EXECUTE(s) over %d plain connection(s), each with expires_at", len(authored), len(openings)))
	})
}

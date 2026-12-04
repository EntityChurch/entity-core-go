package validate

import (
	"context"
	"fmt"
	"net"
	neturl "net/url"
	"sort"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
)

// FloorWebSocketURL overrides where floor_websocket_listener dials
// (validate-peer -ws-url). Empty — the default — dials the WebSocket
// profile the target publishes under its own transport prefix, which is
// what B §3 requires; a target that publishes none FAILs.
var FloorWebSocketURL string

const floorRef = "PROPOSAL-POST-0.8.3.30-B §2, §3, §6 (the stabilization floor)"

// runFloorRows runs B §6's two new rows in the negotiation category, which
// declares them (runNegotiation: a declaration the register reads
// statically). Its
// floor-declaration rows are format_advertised and keytype_advertised, and
// its two refusals are format_disjoint_reject and keytype_disjoint_reject,
// all four already in this category.
func runFloorRows(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Run("floor_identity", func() CheckOutcome {
		pid := client.RemotePeerID()
		d, err := pid.Decode()
		if err != nil {
			return FailCheck(fmt.Sprintf("the target's peer_id %q does not decode: %v (%s)", pid, err, floorRef))
		}
		if d.KeyType != crypto.KeyTypeEd25519 {
			return FailCheck(fmt.Sprintf("the target's identity key_type is %s, want ed25519 (%s §2)", crypto.KeyTypeString(d.KeyType), floorRef))
		}
		return PassCheck("the target's identity key is Ed25519")
	})

	r.Run("floor_websocket_listener", func() CheckOutcome {
		url, source := FloorWebSocketURL, "-ws-url"
		if url == "" {
			var why string
			if url, why = publishedWebSocketURL(ctx, client); url == "" {
				return FailCheck(fmt.Sprintf("the target publishes no WebSocket address: %s (%s §3, \"and publishes that address\")", why, floorRef))
			}
			source = "its published websocket profile"
		}
		if !strings.HasPrefix(url, "ws://") && !strings.HasPrefix(url, "wss://") {
			return FailCheck(fmt.Sprintf("-ws-url %q is not a ws:// or wss:// URL", url))
		}
		kp, err := crypto.Generate()
		if err != nil {
			return FailCheck("generate keypair: " + err.Error())
		}
		p, err := peer.New(peer.WithIdentity(kp), peer.WithSession(true))
		if err != nil {
			return FailCheck("build the dialing peer: " + err.Error())
		}
		defer p.Close()
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		conn, err := p.ConnectWebSocket(dctx, url)
		if err != nil {
			return FailCheck(fmt.Sprintf("a WebSocket dial to %s under ecs did not complete the session: %v (%s §3)", url, err, floorRef))
		}
		if ch := conn.ConnState().SessionChannel; ch != session.ChannelECS {
			return FailCheck(fmt.Sprintf("the WebSocket session at %s runs channel %q, want ecs (%s §3)", url, ch, floorRef))
		}
		conn.ExpectPeer(client.RemotePeerID()) // a dial names its peer (§4.7)
		if err := conn.PerformConnect(dctx); err != nil {
			return FailCheck(fmt.Sprintf("the ecs session over WebSocket at %s opened, and its connect exchange failed: %v (%s §3)", url, err, floorRef))
		}
		if got, want := conn.ConnState().RemotePeerID, client.RemotePeerID(); got != want {
			return FailCheck(fmt.Sprintf("the WebSocket listener at %s is peer %s, not the target %s (%s §3)", url, got, want, floorRef))
		}
		return PassCheck(fmt.Sprintf("a WebSocket dial to %s (from %s) completed an ecs session and its connect exchange with the target", url, source))
	})
}

// publishedWebSocketURL reads the websocket profile the target publishes
// under system/peer/transport/{its identity hash}/, and returns its URL with
// a wildcard host (0.0.0.0, ::) replaced by the host the validator reached
// the target at. "" and the reason when there is none.
func publishedWebSocketURL(ctx context.Context, client *PeerClient) (string, string) {
	own, err := types.ComputePeerIdentityHashFromPeerID(client.RemotePeerID())
	if err != nil {
		return "", "identity hash: " + err.Error()
	}
	prefix := "system/peer/transport/" + types.PeerIdentityHashHex(own) + "/"
	listing, _, err := client.TreeListing(ctx, prefix)
	if err != nil {
		return "", "listing " + prefix + ": " + err.Error()
	}
	keys := make([]string, 0, len(listing))
	for k := range listing {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ent, _, err := client.TreeGet(ctx, prefix+k)
		if err != nil || ent.Type != types.TypePeerTransportWebSocket {
			continue
		}
		prof, err := types.WebSocketProfileDataFromEntity(ent)
		if err != nil || prof.Endpoint.URL == "" {
			continue
		}
		return dialableURL(prof.Endpoint.URL, client.Addr()), ""
	}
	return "", fmt.Sprintf("no system/peer/transport/websocket entity under %s (%d profiles listed)", prefix, len(keys))
}

func dialableURL(raw, reachedAt string) string {
	u, err := neturl.Parse(raw)
	if err != nil {
		return raw
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsUnspecified() {
		if h, _, err := net.SplitHostPort(reachedAt); err == nil {
			u.Host = net.JoinHostPort(h, u.Port())
		}
	}
	return u.String()
}

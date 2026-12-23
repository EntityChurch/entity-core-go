package validate

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
)

// SessionMode makes every PeerClient run the session (core post-0.8.3.25 S-1)
// over the run's Channel and the session-proof connect exchange (S-2).
// UseChannel sets it, and no tool unsets it: --temporary-plaintext, the
// pre-session mode, was deleted when plain landed (channel DRAFT 3 §4.4). The
// branches that read it false are reachable only from a caller that never
// called UseChannel, and are owed deletion with the library's pre-session
// path.
var SessionMode bool

// performSessionHandshake is PerformHandshake on a session: the responder's
// hello arrives first, carrying its proof over the session's h; the client
// checks it (§4.7 as amended by S-2), then sends authenticate with its own
// proof. The validator dials by address, so this is an explicit discovery
// dial: it authenticates whatever key answers, and that key is the peer
// under test.
func (c *PeerClient) performSessionHandshake(ctx context.Context) []CheckResult {
	const cat = "connectivity"
	var checks []CheckResult
	frame, err := c.readFrame(ctx)
	if err != nil {
		return append(checks, fail(cat, "session_hello_recv", "S-2", "no first frame after the session handshake: "+err.Error()))
	}
	var env entity.Envelope
	if err := ecf.Decode(frame, &env); err != nil {
		return append(checks, fail(cat, "session_hello_decode", "S-2", "first frame does not decode: "+err.Error()))
	}
	binding := c.sessionConn.Binding()
	sh, err := protocol.VerifySessionHello(env, "", c.sessionConn.Channel(), binding[:])
	if err != nil {
		return append(checks, fail(cat, "session_hello_verified", "S-2", err.Error()))
	}
	checks = append(checks, pass(cat, "session_hello_verified", "S-2", "the responder's hello and its proof over h verify; identity "+string(sh.PeerID)))
	c.remotePeerID = sh.PeerID
	c.sessionHello = &sh.Hello
	active, _, ok := protocol.NegotiateActiveHashFormat(protocol.DefaultAdvertisedHashFormats(), sh.Hello.HashFormats)
	if !ok {
		return append(checks, fail(cat, "negotiate_active_hash_format", "V7 §4.5", "no common content_hash_format with the responder"))
	}
	c.activeHashFormat = active
	var grant *types.CapabilityGrantData
	var grantInc map[hash.Hash]entity.Entity
	if !c.noSessionGrant {
		tok, inc, err := c.mintSessionGrant(sh.Identity.ContentHash, active)
		if err != nil {
			return append(checks, fail(cat, "authenticate_create", "S-4", "mint the session grant: "+err.Error()))
		}
		grant, grantInc, c.sessionGrant = &types.CapabilityGrantData{Token: tok.ContentHash}, inc, tok
	}
	auth, err := protocol.CreateSessionAuthenticate(c.keypair, sh.PeerID, c.sessionConn.Channel(), binding[:],
		protocol.DefaultAdvertisedHashFormats(), protocol.DefaultAdvertisedKeyTypes(), grant, grantInc)
	if err != nil {
		return append(checks, fail(cat, "authenticate_create", "S-2", "build session authenticate: "+err.Error()))
	}
	if err := c.writeEnvelope(ctx, auth); err != nil {
		return append(checks, fail(cat, "authenticate_send", "S-2", "send session authenticate: "+err.Error()))
	}
	return c.finishHandshake(ctx, checks)
}

// mintSessionGrant is S-4's initiator half as the validator plays it: like a
// peer that dials, it grants the peer it dialed, so a request that peer
// authors back over this session has a capability to carry (core -C Am. 9
// row 68: the grant the target delivered at the handshake, §4.4). The token
// is minted under the session's active format, as a peer's handshake grant
// is. It is broad: the validator enforces nothing a narrower one would show
// at the far end of a target's send, and a sender that judges its held
// grant's coverage before sending must not be stopped by the validator's
// choice of scope.
func (c *PeerClient) mintSessionGrant(grantee hash.Hash, format byte) (entity.Entity, map[hash.Hash]entity.Entity, error) {
	now := uint64(time.Now().UnixMilli())
	expires := now + uint64((2 * time.Hour).Milliseconds())
	tok, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(c.identityEntity.ContentHash),
		Grantee:   grantee,
		CreatedAt: now,
		ExpiresAt: &expires,
	}.ToEntityFormat(format)
	if err != nil {
		return entity.Entity{}, nil, err
	}
	sig, err := types.SignatureData{
		Target:    tok.ContentHash,
		Signer:    c.identityEntity.ContentHash,
		Signature: c.keypair.Sign(tok.ContentHash.Bytes()),
	}.ToEntityFormat(format)
	if err != nil {
		return entity.Entity{}, nil, err
	}
	return tok, map[hash.Hash]entity.Entity{
		tok.ContentHash:              tok,
		sig.ContentHash:              sig,
		c.identityEntity.ContentHash: c.identityEntity,
	}, nil
}

// sendAs sends env, an EXECUTE authored by kp, the way a session-mode peer
// requires (S-12: a session carries only frames its authenticated peer
// authored). In SessionMode it opens a session as kp, authenticates, sends
// env on it and closes; otherwise it sends on client's own connection, as
// the plaintext protocol allows. The receipt is the response envelope.
func sendAs(client *PeerClient, kp crypto.Keypair, env entity.Envelope) (entity.Envelope, error) {
	if !SessionMode {
		resp, _, err := client.SendRawEnvelope(env)
		return resp, err
	}
	pc, err := NewPeerClientWithKeypair(client.Addr(), kp)
	if err != nil {
		return entity.Envelope{}, err
	}
	defer pc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := pc.Connect(ctx); err != nil {
		return entity.Envelope{}, fmt.Errorf("session as the author: %w", err)
	}
	for _, ch := range pc.PerformHandshake(ctx) {
		if ch.Severity == Fail {
			return entity.Envelope{}, fmt.Errorf("session as the author: %s", ch.Message)
		}
	}
	resp, _, err := pc.SendRawEnvelope(env)
	return resp, err
}

// authorKeys maps an identity hash to the keypair a probe signed with, so a
// session-mode client can route that author's EXECUTE onto its own session.
var (
	authorKeysMu sync.Mutex
	authorKeys   = map[hash.Hash]crypto.Keypair{}
)

func rememberAuthorKey(identity hash.Hash, kp crypto.Keypair) {
	authorKeysMu.Lock()
	authorKeys[identity] = kp
	authorKeysMu.Unlock()
}

func authorKey(identity hash.Hash) (crypto.Keypair, bool) {
	authorKeysMu.Lock()
	defer authorKeysMu.Unlock()
	kp, ok := authorKeys[identity]
	return kp, ok
}

// sessionAuthenticateAs is authenticateAs on a session: kp runs the session
// handshake, checks the responder's hello, sends its session authenticate,
// and reports the response's status and code. ok=false means the exchange
// could not be driven to an answer (warn carries why).
func sessionAuthenticateAs(ctx context.Context, addr string, kp crypto.Keypair) (uint, string, bool) {
	pc, err := NewPeerClientWithKeypair(addr, kp)
	if err != nil {
		return 0, "could not create probe client: " + err.Error(), false
	}
	defer pc.Close()
	if err := pc.Connect(ctx); err != nil {
		return 0, "session connect failed: " + err.Error(), false
	}
	frame, err := pc.readFrame(ctx)
	if err != nil {
		return 0, "no session hello: " + err.Error(), false
	}
	var hello entity.Envelope
	if err := ecf.Decode(frame, &hello); err != nil {
		return 0, "session hello does not decode: " + err.Error(), false
	}
	b := pc.sessionConn.Binding()
	sh, err := protocol.VerifySessionHello(hello, "", pc.sessionConn.Channel(), b[:])
	if err != nil {
		return 0, err.Error(), false
	}
	auth, err := protocol.CreateSessionAuthenticate(kp, sh.PeerID, pc.sessionConn.Channel(), b[:], protocol.DefaultAdvertisedHashFormats(), protocol.DefaultAdvertisedKeyTypes(), nil, nil)
	if err != nil {
		return 0, err.Error(), false
	}
	if err := pc.writeEnvelope(ctx, auth); err != nil {
		return 0, "send authenticate: " + err.Error(), false
	}
	respBytes, err := pc.readFrame(ctx)
	if err != nil {
		// A refused authenticate is answered, then the session closes; a
		// read error here means no answer arrived at all.
		return 0, "no authenticate response: " + err.Error(), false
	}
	var resp entity.Envelope
	if err := ecf.Decode(respBytes, &resp); err != nil {
		return 0, "authenticate response does not decode: " + err.Error(), false
	}
	status, code, _, err := extractStatusAndCode(resp)
	if err != nil {
		return 0, err.Error(), false
	}
	return status, code, true
}

// Channel is the binding every PeerClient and every raw session probe dials
// (channel DRAFT 3 §4.3): ecs, the floor, unless the run names another.
// UseChannel sets it.
var Channel = session.ChannelECS

// ChannelUsage is the help text every go tool that dials a peer gives its
// -channel flag.
const ChannelUsage = "the channel binding every dial runs over: ecs (the floor, the default), tls13 (channel DRAFT 3 §4.2: TLS 1.3, X25519MLKEM768, ALPN entity-core/1, RFC 9266 exporter) or plain (§4.4: no confidentiality, accepted only by a peer started --accept-plain)"

// UseChannel sets the run's binding. Every go tool that dials a peer calls it
// once, after parsing its flags, so all of them share validate-peer's
// default. An unknown name is an error, never ecs.
func UseChannel(name string) error {
	switch name {
	case session.ChannelECS, session.ChannelPlain, session.ChannelTLS13:
	default:
		return fmt.Errorf("-channel %q: not a binding go dials (ecs, tls13, plain)", name)
	}
	Channel = name
	EnableSessionDefaults()
	return nil
}

// sessionClient runs the run's binding's initiator over conn.
func sessionClient(conn net.Conn) (*session.Conn, error) {
	switch Channel {
	case session.ChannelPlain:
		return session.PlainClient(conn)
	case session.ChannelTLS13:
		return session.TLS13Client(conn)
	}
	return session.Client(conn)
}

// sessionInitiate is sessionClient's exchange alone, for a probe that runs
// layer S itself. It returns the stream layer S reads and writes — conn
// itself, or for tls13 the TLS connection over it — and the channel.
func sessionInitiate(conn net.Conn) (net.Conn, session.Channel, error) {
	return sessionInitiateWith(conn, session.TLS13ClientConfig())
}

// sessionInitiateWith is sessionInitiate with tls13's client configuration
// supplied, so a probe can offer what a conformant initiator would not.
func sessionInitiateWith(conn net.Conn, tlsCfg *tls.Config) (net.Conn, session.Channel, error) {
	switch Channel {
	case session.ChannelPlain:
		ch, err := session.PlainInitiate(conn)
		return conn, ch, err
	case session.ChannelTLS13:
		tc := tls.Client(conn, tlsCfg)
		if err := tc.Handshake(); err != nil {
			return nil, session.Channel{}, err
		}
		ch, err := session.TLS13Channel(tc.ConnectionState())
		return tc, ch, err
	}
	offer, _ := session.EncodeOffer([]string{session.SuiteName})
	init, err := session.NewInitiator(offer, 0)
	if err != nil {
		return nil, session.Channel{}, err
	}
	m1, err := init.WriteM1()
	if err != nil {
		return nil, session.Channel{}, err
	}
	if _, err := conn.Write(session.EncodeFlight1(offer, m1)); err != nil {
		return nil, session.Channel{}, err
	}
	f2, err := session.ReadFlight2(conn, 1, false)
	if err != nil {
		return nil, session.Channel{}, err
	}
	s, err := init.ReadM2(f2.M2)
	if err != nil {
		return nil, session.Channel{}, err
	}
	return conn, s.Channel(), nil
}

// ExpectPlainRefused declares session_layer's plain_refused_unless_enabled
// row: the run knows the target was started without plain. Unset, the row is
// not declared — the validator cannot tell an enabled plain from a refused
// one by itself, so it never guesses.
var ExpectPlainRefused bool

// EnableSessionDefaults switches every PeerClient to the session.
// UseSession calls it.
func EnableSessionDefaults() {
	SessionMode = true
	EnableAudienceDefaults()
}

// EnableAudienceDefaults stamps S-5's audience onto every authored EXECUTE
// the validator builds, by hand or through a helper. Audience is a field of
// the signed request, required on every channel (§6.5), so it is stamped in
// both modes.
func EnableAudienceDefaults() {
	types.ExecuteDefaults = func(d *types.ExecuteData) {
		if d.Author.IsZero() {
			return
		}
		if d.Audience == "" {
			if pid, ok := capability.ExtractPeerStrict(d.URI); ok {
				d.Audience = string(pid)
			}
		}
		// Carried-request DRAFT 2 §3: over a binding that is not secure every
		// authored request is carried and must sign a deadline. A row that
		// drives its absence encodes without these defaults.
		if d.ExpiresAt == nil && SessionMode && !session.Secure(Channel) {
			d.ExpiresAt = protocol.RequestDeadline(capability.FreshnessNow())
		}
	}
}

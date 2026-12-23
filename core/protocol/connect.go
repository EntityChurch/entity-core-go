package protocol

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"reflect"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// ConnectionState tracks per-connection handshake progress.
type ConnectionState struct {
	Completed    bool
	Phase        string // "init", "awaiting_authenticate", "completed"
	RemotePeerID crypto.PeerID
	// HelloPeerID is the peer_id advertised in this connection's hello,
	// retained so handleAuthenticate can enforce §4.6's "MUST also verify
	// authenticate.peer_id == hello.peer_id for the same connection" — the
	// identity does not change mid-handshake. A mismatch is 401
	// identity_mismatch (§4.7 step-3 row). Empty until a hello is processed.
	HelloPeerID string
	OurNonce    []byte
	TheirNonce  []byte
	// GrantedCapability is the capability token granted during connection.
	GrantedCapability *entity.Entity
	// FrameBudget is the connection's configured maximum response frame
	// size in bytes. Zero means use wire.MaxFrameSize (16 MiB default).
	// Per CONTENT v3.6 Amendment 1 §6.2 / §4.2: implementations MUST
	// consult the connection's configured budget when constructing
	// responses; receivers serving system/content:get use this value to
	// frame-chunk responses (move overflow entities to `missing`).
	FrameBudget uint64
	// ActiveHashFormat is the connection's negotiated content_hash_format
	// per V7 v7.69 §4.5a — both peers MUST author every transmitted entity
	// under this format. Set on the responder side at handleHello after
	// the §4.5 intersection; mirrored to the initiator after it parses
	// the hello response. Zero (hash.AlgorithmSHA256, 0x00) is the v7.66
	// default and the floor pre-negotiation.
	ActiveHashFormat byte
	// ObservedAddress is the transport-layer source IP:port this peer
	// observed for the remote on THIS connection — the remote's public NAT
	// mapping, as seen from here. It is the narrow, NETWORK-scoped accept-side
	// fact EXTENSION-NETWORK §6.7.1 (observe-address) reflects back, and the
	// dial-back target §6.7.2 (check-reachability) proves. Set responder-side
	// at accept from the underlying net.Conn.RemoteAddr(); empty on
	// initiator-side and in-process states (no accepted transport source).
	//
	// It is a RESPONDER-SIDE fact with no durable home: per §6.7.1 MUST 2 it
	// MUST NOT be persisted to system/connection.address, a
	// system/peer/transport/* profile, or system/peer/status — every durable
	// address field in this spec is dialer-side dialable-endpoint state, and
	// an ephemeral source port written there routes nowhere yet reads as
	// dialable to §10. It is read from the live connection and returned; it is
	// never connection-state-of-record.
	ObservedAddress string

	// Initiator is true on the end that dialed this connection. It decides
	// §4.10(h)'s per-source limb for a connect:renew this end serves: at the
	// dialing end the source is the session's peer, not an address (core -M
	// Amendment 1 §9.4; RenewSource).
	Initiator bool

	// SessionBinding is the session's h (core post-0.8.3.25 S-1) when this
	// connection runs over an encrypted session, and nil on a plaintext
	// (nonce-handshake) connection. Session mode changes the connect
	// exchange (S-2); with SessionSecure it decides which requests are carried
	// (carried-request DRAFT 2 §3).
	SessionBinding []byte
	// SessionChannel names the channel binding SessionBinding came from
	// ("ecs"); a session proof's channel must match it (K-1).
	SessionChannel string
	// SessionSuite is the binding's own negotiated suite (empty for plain).
	SessionSuite string
	// SessionSecure is whether SessionChannel is a secure binding (C-1 to
	// C-4). False on plain, and on a state that never set it: then every
	// authored request must carry expires_at (carried-request DRAFT 2 §3),
	// which fails closed.
	SessionSecure bool
	// PreSession marks a connection of the library's pre-session path
	// (peer.WithSession(false)), which no CLI reaches and which is owed
	// deletion. It alone is exempt from the structure step's deadline
	// requirement (RequestStructureRefusal); every other state with no
	// SessionBinding — a POST, a carried admission — is unprotected, so a
	// new road fails closed.
	PreSession bool
	// RemoteIdentityHash is the authenticated peer's system/peer content
	// hash, set when authenticate succeeds: an EXECUTE whose author differs is
	// a carried request (carried-request DRAFT 2 §3).
	RemoteIdentityHash hash.Hash
	// HeldGrant is the initiator's grant to this peer, carried in its
	// session authenticate (S-4), verified: the capability this peer
	// originates with on the session, and its supporting entities.
	HeldGrant           *entity.Entity
	HeldGrantSupporting map[hash.Hash]entity.Entity
}

// EffectiveFrameBudget returns the configured FrameBudget when set,
// otherwise the wire-layer default (16 MiB).
func (s *ConnectionState) EffectiveFrameBudget() uint64 {
	if s != nil && s.FrameBudget > 0 {
		return s.FrameBudget
	}
	return defaultFrameBudget
}

// defaultFrameBudget mirrors wire.MaxFrameSize so the handler doesn't
// need to import wire (avoiding the dispatch → wire import direction).
const defaultFrameBudget uint64 = 16 * 1024 * 1024

// NewConnectionState creates initial connection state.
func NewConnectionState() *ConnectionState {
	return &ConnectionState{Phase: "init"}
}

// GrantResolver returns grants for a specific remote peer, or nil to fall through
// to static connectionGrants / DefaultConnectionGrants(). The remoteIdentityHash
// parameter is the content_hash of the remote peer's identity entity (computed
// from PeerData = peer_id + public_key + key_type) — passed so resolvers can
// look up tree state keyed by identity hash (e.g., agent-cert lookups by
// `attested = remoteIdentityHash` for the role extension's recognize-on-
// attestation policy mode per EXTENSION-ROLE §4.7).
type GrantResolver func(remotePeerID crypto.PeerID, remoteIdentityHash hash.Hash) []types.GrantEntry

// HandlerRegisteredFn reports whether a handler pattern is registered on
// this peer. Used by the §3 advertisement discipline check to filter out
// grants that reference unregistered handlers at connection time.
type HandlerRegisteredFn func(pattern string) bool

// AdvertisedScopeFn returns what this peer advertises it SERVES, as grant
// entries — the parent side of the §3 advertisement-discipline subset check
// (`EXTENSION-SIGNALING.md` §6.5 (b) Contents; arch 977667f).
//
// It is a function rather than a stored slice because handlers register
// throughout the builder and extensions register after the connect handler
// itself; evaluating at authenticate-time is what makes a late registration
// visible, exactly as the HandlerRegisteredFn closure did.
type AdvertisedScopeFn func() []types.GrantEntry

// ConnectHandler handles the system/protocol/connect path.
type ConnectHandler struct {
	// HelloIncluded, when set, adds entities to this peer's own session
	// hello's `included`, after its identity, proof and signature are in
	// place, given the proof. A conformance harness uses it to put a
	// candidate beside the honest one (§4.7, F170); nil in every peer.
	HelloIncluded     func(proof entity.Entity) []entity.Entity
	localKeypair      crypto.Keypair
	localPeerID       crypto.PeerID
	localIdentity     entity.Entity
	protocols         []string
	connectionGrants  []types.GrantEntry               // nil means use DefaultConnectionGrants()
	grantResolver     GrantResolver                    // nil means skip dynamic resolution
	handlerRegistered HandlerRegisteredFn              // nil means skip discipline check
	advertisedScope   AdvertisedScopeFn                // nil means skip the §3 subset filter
	debugLog          func(format string, args ...any) // nil → silent; v7.65 §5 wire-acceptance debug
	// renewAdmit is §4.10(h)'s handshake-rate counter, shared with the
	// transport accept path: S-6's connect:renew does a handshake's minting
	// work and "counts against it too". nil means no bound is wired (an
	// in-process handler); a peer with sessions always wires it.
	renewAdmit func(source string) bool

	// V7.69 §4.5 — what this peer advertises in hello negotiation.
	// hash_formats: preference-ordered list of content_hash_format strings
	// this peer can author/verify. First entry is the preferred format.
	// key_types: set of key_type strings this peer can verify signatures
	// for (NOT identity-bound; the peer's own key_type lives in
	// localKeypair). Both default to a derived set in DefaultAdvertisedSets
	// if NewConnectHandler does not get explicit overrides.
	advertisedHashFormats []string
	advertisedKeyTypes    []string

	// R6: granter-side idempotency anchor is now the per-peer session
	// entity at /{local}/system/peer/session/{remote}, written by
	// handleAuthenticate via WriteSessionEntity. The pre-R6 in-memory
	// (grantee, granter, grants) cache (mintedCaps map + mintedMu) was
	// removed when R6 landed — its role is fully subsumed by the session
	// entity, which additionally survives process restart on durable
	// stores.
}

// NewConnectHandler creates a connect handler.
func NewConnectHandler(kp crypto.Keypair, protocols []string) (*ConnectHandler, error) {
	identity, err := kp.IdentityEntity()
	if err != nil {
		return nil, err
	}
	if len(protocols) == 0 {
		protocols = []string{"entity-core/1.0"}
	}
	return &ConnectHandler{
		localKeypair:          kp,
		localPeerID:           kp.PeerID(),
		localIdentity:         identity,
		protocols:             protocols,
		advertisedHashFormats: DefaultAdvertisedHashFormats(),
		advertisedKeyTypes:    DefaultAdvertisedKeyTypes(),
	}, nil
}

// DefaultAdvertisedHashFormats returns the hash_formats list this peer
// advertises by default. Derived from entity.DefaultHashAlgorithm():
// when the peer is configured for SHA-384 it advertises [sha384, sha256]
// (prefers SHA-384, willing to negotiate down); when configured for
// SHA-256 it advertises [sha256] (matches the v7.66 spec default).
// SetAdvertisedHashFormats overrides this.
func DefaultAdvertisedHashFormats() []string {
	switch entity.DefaultHashAlgorithm() {
	case hash.AlgorithmSHA384:
		return []string{"ecfv1-sha384", "ecfv1-sha256"}
	default:
		return []string{"ecfv1-sha256"}
	}
}

// DefaultAdvertisedKeyTypes returns the key_types accept-set this peer
// advertises by default. Includes every key_type this impl can verify
// signatures for — currently Ed25519 (0x01) and Ed448 (0x02). Note:
// key_types is NOT identity-bound (the peer's own signing key_type is
// fixed in localKeypair); this list is the set of foreign key_types we
// can VERIFY (V7 v7.69 §4.5).
func DefaultAdvertisedKeyTypes() []string {
	return []string{
		crypto.KeyTypeString(crypto.KeyTypeEd25519),
		crypto.KeyTypeString(crypto.KeyTypeEd448),
	}
}

// SetAdvertisedHashFormats overrides the hello-advertised hash_formats.
// Preference order matters: first is preferred. Must include at least
// one format this peer implements; passing nil resets to
// DefaultAdvertisedHashFormats().
func (h *ConnectHandler) SetAdvertisedHashFormats(formats []string) {
	if formats == nil {
		h.advertisedHashFormats = DefaultAdvertisedHashFormats()
		return
	}
	h.advertisedHashFormats = formats
}

// SetAdvertisedKeyTypes overrides the hello-advertised key_types
// accept-set. nil resets to DefaultAdvertisedKeyTypes().
func (h *ConnectHandler) SetAdvertisedKeyTypes(kts []string) {
	if kts == nil {
		h.advertisedKeyTypes = DefaultAdvertisedKeyTypes()
		return
	}
	h.advertisedKeyTypes = kts
}

// hashFormatStringToAlgorithm maps the canonical hash_formats wire string
// to the algorithm byte. Returns 0xFF + false when the string is not
// supported by this impl.
func hashFormatStringToAlgorithm(s string) (byte, bool) {
	switch s {
	case "ecfv1-sha256":
		return hash.AlgorithmSHA256, true
	case "ecfv1-sha384":
		return hash.AlgorithmSHA384, true
	default:
		return 0xFF, false
	}
}

// firstMatchInOrder returns the first element of orderedList that also
// appears in acceptSet, or "" if there is no overlap. Per V7 v7.69 §4.5
// the "initiator's preference order" rule: the responder honors the
// first value the initiator lists that it also supports.
func firstMatchInOrder(orderedList []string, acceptSet []string) string {
	for _, v := range orderedList {
		for _, w := range acceptSet {
			if v == w {
				return v
			}
		}
	}
	return ""
}

// containsString reports whether s is in list.
func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// anyInBoth reports whether a and b share at least one element — a non-empty
// intersection. Used for §4.5 protocols negotiation (incompatible_protocol).
func anyInBoth(a, b []string) bool {
	for _, s := range a {
		if containsString(b, s) {
			return true
		}
	}
	return false
}

func (h *ConnectHandler) Name() string { return "connect" }

// SetConnectionGrants overrides the default connection grants.
func (h *ConnectHandler) SetConnectionGrants(grants []types.GrantEntry) {
	h.connectionGrants = grants
}

// SetDebugLog wires a debug-log sink for v7.65 §5 non-canonical wire
// acceptance and §6 lazy-canonicalization events. nil-safe; default silent.
func (h *ConnectHandler) SetDebugLog(fn func(format string, args ...any)) {
	h.debugLog = fn
}

// SetGrantResolver sets a dynamic grant resolver that is consulted before
// static connectionGrants. If the resolver returns nil, the handler falls
// through to connectionGrants or DefaultConnectionGrants().
func (h *ConnectHandler) SetGrantResolver(r GrantResolver) {
	h.grantResolver = r
}

// HandshakeExpiresAt is expires_at for a handshake-minted capability created at
// now (ms) with lifetime ms (HandshakeLifetime); nil lifetime → nil.
//
// A lifetime whose end is not representable bounds nothing and drops out
// (core -N Am. 1 §10.3, R-A5; §5.6 rule 3): every term of the minimum it came
// from — ttl_ms, the least max_delegation_ttl — is at least as long, and the
// entry's own expires_at never overflows (HandshakeLifetime turns it into
// what is left of it), so none of them bounds the token. It wrapped until
// 2026-12-10: a chain carrying max_delegation_ttl 2^64-1 gave the handshake
// token an expires_at before its created_at.
func HandshakeExpiresAt(now uint64, lifetime *uint64) *uint64 {
	lifetime = representableLifetime(now, lifetime)
	if lifetime == nil {
		return nil
	}
	exp := now + *lifetime
	return &exp
}

// representableLifetime is lifetime when now + lifetime is a uint64, else nil
// (the bound drops out; HandshakeExpiresAt).
func representableLifetime(now uint64, lifetime *uint64) *uint64 {
	if lifetime == nil || *lifetime > math.MaxUint64-now {
		return nil
	}
	return lifetime
}

// handshakeTokenLive reports whether a cached handshake token with expiresAt
// may be handed back under lifetime: none when none is due; otherwise more
// than half of it left and no more than all of it.
// ReusableHandshakeToken is §4.2's reuse rule over the one per-remote slot,
// minted_capability (§9.1 R6-a), which both halves of a handshake write: the
// token this peer last delivered to remoteIdentity, whether it was dialed
// (issueConnectionGrant) or dialed out (S-4's session grant). It returns that
// token and this peer's signature over it, ok, when it may be handed back:
// the same grants (ECF byte equality over the GrantEntry list) and the same
// delegation_caveats (core -N §4.4), live under
// the caller's lifetime and not minted under a clock since set back, minted
// under this connection's active format (§4.5a item 5), unrevoked, its
// issuance record held (-K), and the entity at this peer's own signature
// pointer this peer's signature over it (§3.5's read recipe). A token it does
// not hand back is left as it is: a mint revokes nothing (core -F F1).
func ReusableHandshakeToken(
	cs store.ContentStore,
	li store.LocationIndex,
	localPeerID crypto.PeerID,
	localIdentity entity.Entity,
	remoteIdentity hash.Hash,
	grants []types.GrantEntry,
	lifetime *uint64,
	caveats *types.DelegationCaveats,
	format byte,
	now uint64,
) (capEnt, sigEnt entity.Entity, ok bool) {
	mintedCap, has := ReadMintedCapability(cs, li, string(localPeerID), remoteIdentity)
	if !has {
		return entity.Entity{}, entity.Entity{}, false
	}
	cachedTok, err := types.CapabilityTokenDataFromEntity(mintedCap)
	if err != nil {
		return entity.Entity{}, entity.Entity{}, false
	}
	grantsMatch, _ := capGrantsEqual(cachedTok.Grants, grants)
	// Core -N §4.4: the same delegation_caveats too, so a carried depth
	// that changed with the entry takes effect.
	if grantsMatch {
		grantsMatch = caveatsEqual(cachedTok.DelegationCaveats, caveats)
	}
	// Core rev 10 S-7: the token's lifetime is the caller's
	// (HandshakeLifetime). A cached one is reused only while it matches: none
	// when none is due; otherwise more than half its lifetime remaining and
	// none beyond it, so a renewal extends a holder's authority and a
	// shortened ttl_ms takes effect. Nor is one minted under a clock since
	// set back: its created_at is ahead of now, and it is not yet valid.
	live := cachedTok.CreatedAt <= now && handshakeTokenLive(cachedTok.ExpiresAt, lifetime, now)
	// V7 v7.69 §4.5a item 5 — cap chains don't cross format boundaries. A
	// cached cap whose own content_hash format differs from this
	// connection's active format cannot be transmitted on it.
	formatMatches := mintedCap.ContentHash.Algorithm == format
	// A cached token its holder (or anyone entitled) has revoked is never
	// handed back (rev 9 S-7 — a case-(a) revoke of one's own handshake
	// token is the case).
	notRevoked := !li.Has(capability.RevocationPathFor(mintedCap.ContentHash))
	// Core -K (§4.2): handed back only while its issuance record is held —
	// without one this peer would refuse it when presented.
	recorded := capability.HoldsIssuanceRecord(li, mintedCap.ContentHash)
	if !(grantsMatch && live && formatMatches && notRevoked && recorded) {
		return entity.Entity{}, entity.Entity{}, false
	}
	// The entity at our own pointer is handed out only when it is our
	// signature over the cached token (§3.5's read recipe): the pointer is a
	// path like any other, and a covered write may have put anything there
	// (post-0.8.3.30 C; keystone G-K38-2). Anything else mints fresh.
	sigHash, sigOK := li.Get(types.InvariantSignaturePath(string(localPeerID), mintedCap.ContentHash))
	if !sigOK {
		return entity.Entity{}, entity.Entity{}, false
	}
	sig, stored := cs.Get(sigHash)
	if !stored || !capability.IsSignatureBy(sig, localIdentity, mintedCap.ContentHash) {
		return entity.Entity{}, entity.Entity{}, false
	}
	return mintedCap, sig, true
}

// caveatsEqual compares two delegation_caveats by their ECF bytes; absent
// equals absent only.
func caveatsEqual(a, b *types.DelegationCaveats) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	ab, aerr := ecf.Encode(a)
	bb, berr := ecf.Encode(b)
	return aerr == nil && berr == nil && string(ab) == string(bb)
}

func handshakeTokenLive(expiresAt, lifetime *uint64, now uint64) bool {
	lifetime = representableLifetime(now, lifetime) // as HandshakeExpiresAt mints
	if lifetime == nil {
		return expiresAt == nil
	}
	return expiresAt != nil && now+*lifetime/2 < *expiresAt && *expiresAt <= now+*lifetime
}

// PeerSourcePrefix marks a renew source that is a session's peer rather than
// an address (RenewSource): no address string a transport reports begins
// with it, so the two never share a per-source bucket.
const PeerSourcePrefix = "peer:"

// RenewSource is the source a connect:renew counts against in §4.10(h)'s
// per-source limb: at the responder, the address it accepted the session
// from; at the dialing end, the session's peer (core -M Amendment 1 §9.4:
// "at the dialing end, the per-source limb's source is the session's peer").
func RenewSource(cs *ConnectionState) string {
	if cs.Initiator {
		return PeerSourcePrefix + string(cs.RemotePeerID)
	}
	return cs.ObservedAddress
}

// SetRenewAdmit wires §4.10(h)'s counter; admit is handed RenewSource.
func (h *ConnectHandler) SetRenewAdmit(admit func(source string) bool) {
	h.renewAdmit = admit
}

// SetHandlerRegisteredFn wires the V7 v7.62 §3 "advertisement discipline"
// predicate: at authenticate-response build time, the resolved grant set is
// filtered so that any grant referencing a handler pattern NOT registered on
// this peer is dropped. Per §3, advertising an unbacked grant is non-
// conformant (the cross-peer 404_handler_not_found at dispatch breaks the
// contract the grant implies). Filtering at advertise time avoids the bogus
// promise rather than papering over the breakage.
//
// nil disables the check — the resolved grant set is delivered unmodified.
// The peer builder wires this with the dispatcher's registry.
func (h *ConnectHandler) SetHandlerRegisteredFn(fn HandlerRegisteredFn) {
	h.handlerRegistered = fn
}

// SetAdvertisedScopeFn supplies the served-scope the §3 advertisement filter
// checks assembled grants against. Wired by the peer builder from the handler
// registry; nil leaves the filter off.
func (h *ConnectHandler) SetAdvertisedScopeFn(fn AdvertisedScopeFn) {
	h.advertisedScope = fn
}

// Manifest returns the handler's self-description for the system tree.
func (h *ConnectHandler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: "system/protocol/connect",
		Name:    "connect",
		Operations: map[string]types.HandlerOperationSpec{
			// 0.8.3.26 §9.1: authenticate and renew. hello is the responder's
			// first frame, not an operation (§4.1); the plaintext transition
			// still answers it, but it is not advertised. ping is
			// EXTENSION-NETWORK's.
			"authenticate": {InputType: types.TypeAuthenticate, OutputType: types.TypeCapGrant},
			"renew":        {OutputType: types.TypeCapGrant},
			"ping":         {InputType: types.TypeNetworkPing, OutputType: types.TypeNetworkPong},
		},
	}
}

// RegisterTypes registers the connect types as landed 0.8.3.26 §3.8 defines
// them: the session's hello, authenticate and session-proof. The pre-session
// plaintext exchange (HelloData/AuthenticateData, with a nonce) is still
// spoken by a peer built WithSession(false), which only in-process tests do,
// but it is not what the spec defines, so it is not what this peer serves.
func (h *ConnectHandler) RegisterTypes(r *types.TypeRegistry) {
	r.ReflectType(types.TypeHello, reflect.TypeOf(types.SessionHelloData{}))
	r.ReflectType(types.TypeAuthenticate, reflect.TypeOf(types.SessionAuthenticateData{}))
	r.ReflectType(types.TypeSessionProof, reflect.TypeOf(types.SessionProofData{}))

	// Semantic type overrides for peer_id fields.
	r.OverrideField(types.TypeHello, "peer_id", types.FieldSpec{TypeRef: "system/peer-id"})
	r.OverrideField(types.TypeAuthenticate, "peer_id", types.FieldSpec{TypeRef: "system/peer-id"})
	r.OverrideField(types.TypeSessionProof, "peer_id", types.FieldSpec{TypeRef: "system/peer-id"})
}

// Handle processes connect operations (hello, authenticate, ping).
func (h *ConnectHandler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	// Core post-0.8.3.25 S-2: on a session the exchange has no hello request
	// (the responder's hello is its first frame) and authenticate carries a
	// session-proof instead of a nonce; renew (S-6) exists only on a session.
	var sessCS *ConnectionState
	if req.Context != nil {
		sessCS, _ = req.Context.ConnectionState.(*ConnectionState)
	}
	if cs := sessCS; cs != nil && cs.SessionBinding != nil {
		switch req.Operation {
		case "authenticate":
			return h.handleSessionAuthenticate(req, cs)
		case "renew":
			return h.handleRenew(req, cs)
		case "hello":
			return handler.NewErrorResponse(409, "connection_sequence_error", "on a session the responder's hello is its first frame; there is no hello request (S-2)")
		}
	}
	switch req.Operation {
	case "hello":
		return h.handleHello(ctx, req)
	case "authenticate":
		return h.handleAuthenticate(ctx, req)
	case "ping":
		return h.handlePing(req)
	default:
		// §4.7 / §6.5 (0.8.3.10): a well-formed connect operation this peer does
		// not implement is 501 unsupported_operation — the same disposition as any
		// unimplemented operation (supersedes PD-1g's 400 invalid_request). On the
		// wire this arm is unreachable (execute.go intercepts the same case ahead of
		// dispatch with the identical code); it is kept spec-consistent for a direct
		// in-process call. `unknown_operation` is a retired spelling (§3.3, MUST NOT emit).
		return handler.NewErrorResponse(501, "unsupported_operation", "connect operation not implemented: "+req.Operation)
	}
}

// handlePing is the responder side of the §5 application-level keepalive
// (EXTENSION-NETWORK §5.1): EXECUTE system/protocol/connect op "ping" with a
// system/network/ping params entity returns a system/network/pong echoing
// timestamp + sequence and stamping the responder's clock. Reaching this
// code at all is the liveness proof — the handler loop is dispatching, so
// the peer is protocol-responsive, not just TCP-alive (the distinction §5.1
// pins against transport-level WS pings). Sequencing (established
// connections only — the inverse gate of hello/authenticate) is enforced at
// the dispatch boundary via ValidateConnectionSequence.
func (h *ConnectHandler) handlePing(req *handler.Request) (*handler.Response, error) {
	if req.Params.Type != types.TypeNetworkPing {
		return handler.NewErrorResponse(400, "invalid_params",
			"ping params must be "+types.TypeNetworkPing+", got "+req.Params.Type)
	}
	var ping types.PingData
	if err := ecf.Decode(req.Params.Data, &ping); err != nil {
		return handler.NewErrorResponse(400, "invalid_params", "decode ping: "+err.Error())
	}
	return handler.NewResponse(200, types.TypeNetworkPong, types.PongData{
		Timestamp:  ping.Timestamp,
		Sequence:   ping.Sequence,
		ServerTime: uint64(time.Now().UnixMilli()),
	})
}

// helloTimestampIsUint reports whether the hello params carry a `timestamp`
// member that is present AND an unsigned integer (§4.7 step 4, 0.8.3.22). It
// decodes the params as a generic map so it can distinguish an absent member
// (false) and a present-but-wrong-type member (false) from a present uint (true)
// — the HelloData struct's bare uint64 field collapses "absent" and "present
// zero". A frame that does not decode as a map at all is also false (the caller
// returns 400 invalid_request either way).
func helloTimestampIsUint(data []byte) bool {
	var m map[string]cbor.RawMessage
	if err := ecf.Decode(data, &m); err != nil {
		return false
	}
	raw, ok := m["timestamp"]
	if !ok {
		return false
	}
	var ts uint64
	return cbor.Unmarshal(raw, &ts) == nil
}

func (h *ConnectHandler) handleHello(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	var helloDataIn types.HelloData
	helloDecoded := ecf.Decode(req.Params.Data, &helloDataIn) == nil
	if helloDecoded && helloDataIn.PeerID != "" && h.debugLog != nil {
		h.debugLog("v7.66 §4.4 surface 6: handleHello inbound peer_id=%s", helloDataIn.PeerID)
	}

	// §4.7 step 4 structure / §8.5 (0.8.3.14): both legs of hello are authored
	// under the FLOOR format ECFv1-SHA-256 (0x00) — the value every party must be
	// able to read before a format is negotiated (§4.5a item 1a precedent). A hello
	// authored under a format this peer SUPPORTS but that is not the floor is a
	// structural error whose remedy is "re-author at the floor" → 400 invalid_request.
	// An UNSUPPORTED format is step 1 unsupported_content_hash_format, caught at the
	// receive boundary before dispatch (hash.DigestLen == 0 for it there); it never
	// reaches here, so this arm fires only for the supported-non-floor case.
	if alg := req.Params.ContentHash.Algorithm; alg != hash.AlgorithmSHA256 && hash.DigestLen(alg) > 0 {
		return handler.NewErrorResponse(400, "invalid_request",
			fmt.Sprintf("hello MUST be authored under the floor format ECFv1-SHA-256 (0x00); got content_hash_format=0x%02x (§4.7 step 4, 0.8.3.14 §8.5)", alg))
	}

	// §4.7 step 4 (0.8.3.22) — hello.timestamp is a required member (§3.8) and
	// MUST be an unsigned integer; absent or non-uint is a structure error → 400
	// invalid_request. Its VALUE is informational: a responder MUST NOT refuse a
	// hello for the timestamp's value, including for clock skew (§4.6), so there is
	// no range/skew check here. §3.8's declarations define membership; the members
	// validated in this handler are illustrative. (A bare uint64 struct field
	// cannot distinguish an absent member from a present zero — both decode to 0 —
	// so presence and type are read from the params map directly.)
	if !helloTimestampIsUint(req.Params.Data) {
		return handler.NewErrorResponse(400, "invalid_request",
			"hello.timestamp is required and MUST be an unsigned integer (§4.7 step 4, §3.8, 0.8.3.22)")
	}

	// §4.7 step 4 — the rest of hello's structure: the params decode as the
	// declared type, `peer_id` and `nonce` are present, and `peer_id` decodes
	// (§7.4 decode_peer_id) → else 400 invalid_request. A peer_id that DECODES
	// but names no admitted key is step 7, below.
	//
	// Until 2026-10-06 none of these four arms existed: step 7 ran inside
	// `if Decode() == nil`, so a peer_id that did not decode — not Base58, a
	// truncated or non-minimal varint, an empty digest, key_type 0xFF (which go's
	// decoder refused) — and an ABSENT peer_id skipped every check and got
	// 200. authenticate still refused the connection (401 identity_mismatch:
	// no key derives such a value), so nothing authenticated; the refusal was
	// one step late, under the wrong code, after a nonce was issued. The probe
	// set never sent the input. A check that runs only when decoding succeeds
	// must REFUSE when it fails — TestHelloPeerIDMalformedCorpus drives every
	// shape at both operations.
	if !helloDecoded {
		return handler.NewErrorResponse(400, "invalid_request",
			"hello params do not decode as system/protocol/connect/hello (§4.7 step 4, §3.8)")
	}
	if helloDataIn.PeerID == "" {
		return handler.NewErrorResponse(400, "invalid_request",
			"hello.peer_id is required (§4.7 step 4, §3.8)")
	}
	if len(helloDataIn.Nonce) == 0 {
		return handler.NewErrorResponse(400, "invalid_request",
			"hello.nonce is required (§4.7 step 4, §3.8)")
	}
	if !crypto.DecodesAsPeerID(crypto.PeerID(helloDataIn.PeerID)) {
		return handler.NewErrorResponse(400, "invalid_request",
			"hello.peer_id does not decode as a peer-id (§4.7 step 4, §7.4 decode_peer_id)")
	}

	// V7 §4.5 protocols negotiation — two refusals, folded into
	// ENTITY-CORE-PROTOCOL 0.8.2.4 (SA-PY-31 / SA-PY-32, §4.7 rows 1/10):
	//
	//  1. absent or empty set → 400 invalid_request (FM-2e). §4.5 marks
	//     protocols Required with NO default; SA-PY-31 was ruled reading 2 —
	//     a peer that names no version has made no incompatible-VERSION claim,
	//     so an absent/empty list is a malformed request, not
	//     incompatible_protocol (arch's own row-10 argument, one row up). This
	//     arm is DORMANT: every cohort peer emits a non-empty list (go's own
	//     initiator defaults to entity-core/1.0 in CreateHelloExecute), so it
	//     refuses no conformant peer — safe to land incrementally, no flag day.
	//  2. non-empty set disjoint from ours → 400 incompatible_protocol
	//     (§4.7 row 1; the §8.4 identifiers, per SA-PY-32). This was the live
	//     gap: go echoed hello.protocols back and never checked it.
	//
	// go previously shipped reading 1 (absent → unconstrained); arch ruled
	// reading 2 because keystone's csharp/typescript peers already require the
	// field and pass conformance (L16), so reading 1 was never the cohort
	// position.
	if len(helloDataIn.Protocols) == 0 {
		return handler.NewErrorResponse(400, "invalid_request",
			"hello protocols is required and must be non-empty (V7 §4.5, SA-PY-31)")
	}
	if !anyInBoth(helloDataIn.Protocols, h.protocols) {
		return handler.NewErrorResponse(400, "incompatible_protocol",
			fmt.Sprintf("no common protocol version: initiator=%v responder=%v (V7 §4.5)",
				helloDataIn.Protocols, h.protocols))
	}

	// V7 v7.69 §4.5 — hash_formats: single-active-value negotiation.
	// Initiator's preference order, first match in responder's set is the
	// connection's active content_hash_format. Empty initiator set
	// defaults to ["ecfv1-sha256"] per the §4.5 default (v7.66 backward
	// compat: peers that don't advertise are treated as SHA-256-only).
	initiatorHashFormats := helloDataIn.HashFormats
	if len(initiatorHashFormats) == 0 {
		initiatorHashFormats = []string{"ecfv1-sha256"}
	}
	activeFormatString := firstMatchInOrder(initiatorHashFormats, h.advertisedHashFormats)
	if activeFormatString == "" {
		return handler.NewErrorResponse(400, "incompatible_hash_format",
			fmt.Sprintf("no common content_hash_format: initiator=%v responder=%v (V7 v7.69 §4.5)",
				initiatorHashFormats, h.advertisedHashFormats))
	}
	activeFormat, ok := hashFormatStringToAlgorithm(activeFormatString)
	if !ok {
		// firstMatchInOrder only returns strings we know we advertised,
		// so this should be unreachable — defensive.
		return handler.NewErrorResponse(400, "incompatible_hash_format",
			fmt.Sprintf("negotiated %q has no algorithm mapping", activeFormatString))
	}

	// V7 §4.7 step 7 (0.8.3.10/0.8.3.14) — key types, AFTER protocols (step 5)
	// and hash_formats (step 6). The peer_id's own key_type is a key-type fact,
	// not structure, so it is refused here, not at the top of the handshake:
	// reject unsupported peer_id key_types (accept the production allocations
	// Ed25519 0x01 and Ed448 0x02; reject the 0x03–0xEF reserved range, the
	// 0xF0–0xFE experimental range incl. the v7.66 §4 test stub 0xFE, and 0xFF
	// protocol-reserved). handleAuthenticate has the same check (§4.6 step 3).
	// Before 0.8.3.10 this ran before protocols/hash_formats (go's PD-era order),
	// which let a peer_id key-type fact outrank an incompatible protocol — a
	// cross-peer code divergence the total order closes.
	{
		// Step 4 above guarantees the peer_id decodes; the only Decode error left
		// is a well-formed code above 0xFF, which names no key → step 7.
		dec, derr := crypto.PeerID(helloDataIn.PeerID).Decode()
		if derr != nil {
			return handler.NewErrorResponse(400, "unsupported_key_type",
				fmt.Sprintf("hello peer_id names a key_type/hash_type code no version allocates: %v (§4.7 step 7)", derr))
		}
		switch dec.KeyType {
		case crypto.KeyTypeEd25519, crypto.KeyTypeEd448:
			// supported
		default:
			return handler.NewErrorResponse(400, "unsupported_key_type",
				fmt.Sprintf("this peer supports sign/verify for key_type=0x%02x (Ed25519) and 0x%02x (Ed448) only; received hello with key_type=0x%02x (§4.7 step 7, v7.67 §3)",
					crypto.KeyTypeEd25519, crypto.KeyTypeEd448, dec.KeyType))
		}
		// 0.8.3.21 — §1.5 admits ONE hash_type per key_type (the canonical
		// form): the SHA-256 form of an Ed25519 identity-canonical key is not a
		// peer-id. A peer_id whose hash_type is unallocated (0x02+), OR allocated
		// but not the canonical hash_type for its key_type, names a value this
		// version does not admit in the identity's construction — a key-type
		// fact, refused with the key types → 400 unsupported_key_type (§4.7
		// step 7), NOT invalid_request (kept for a peer_id that does not decode
		// at all) and NOT unsupported_content_hash_format (a peer_id is not a
		// content hash). This retired go's lenient 0.8.2.29 accept-and-
		// canonicalize-later policy, whose only stated purpose was backward
		// compatibility with implementations that do not exist and which was the
		// source of every peers defect since 0.8.2.29.
		canonHT, chErr := crypto.CanonicalHashType(dec.KeyType)
		if chErr != nil || dec.HashType != canonHT {
			return handler.NewErrorResponse(400, "unsupported_key_type",
				fmt.Sprintf("peer_id hash_type=0x%02x is not the one form §1.5 admits for key_type=0x%02x (canonical hash_type=0x%02x); the second peer-id spelling was removed in 0.8.3.21 (§4.7 step 7, §1.5)",
					dec.HashType, dec.KeyType, canonHT))
		}
		// 0.8.3.24 in_declared_form: the form fixes the digest length too
		// (PROPOSAL-POST-0.8.3.24 X-6, C-16). decode_peer_id checks no
		// form, so Base58(01 00 ‖ 33 B) decodes and reaches here; until
		// 2026-10-05 go completed hello with it.
		if !crypto.InDeclaredForm(dec.KeyType, dec.HashType, dec.Digest) {
			return handler.NewErrorResponse(400, "unsupported_key_type",
				fmt.Sprintf("peer_id digest is %d bytes, not the length §1.5's form fixes for key_type=0x%02x (§4.7 step 7, 0.8.3.24 in_declared_form)",
					len(dec.Digest), dec.KeyType))
		}
	}

	// V7 v7.69 §4.5 — key_types: accept-set with mutual-verifiability gate.
	// Each peer's own key_type MUST appear in the other's advertised set.
	// Initiator-advertised empty defaults to ["ed25519"] per §4.5 default.
	initiatorKeyTypes := helloDataIn.KeyTypes
	if len(initiatorKeyTypes) == 0 {
		initiatorKeyTypes = []string{"ed25519"}
	}
	ownKeyTypeString := crypto.KeyTypeString(h.localKeypair.KeyType)
	if !containsString(initiatorKeyTypes, ownKeyTypeString) {
		return handler.NewErrorResponse(400, "unsupported_key_type",
			fmt.Sprintf("responder's own key_type %q is not in initiator's key_types %v — mutual-verifiability violated (V7 v7.69 §4.5)",
				ownKeyTypeString, initiatorKeyTypes))
	}
	// Initiator's own key_type is reported on the wire via the peer_id
	// prefix (decoded above); if it's allocated (Ed25519 / Ed448) it is
	// in our accept-set by construction (DefaultAdvertisedKeyTypes covers
	// both), so the symmetric check is implicit. Custom-set deployments
	// using SetAdvertisedKeyTypes that omit one allocated type will
	// instead reject at the authenticate-side key_type switch.

	// Generate our nonce.
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	// Update connection state. ActiveHashFormat is the per-§4.5a authoring
	// format used by handleAuthenticate when minting cap + cap-signature
	// + the local identity entity for this connection's response.
	if cs, ok := req.Context.ConnectionState.(*ConnectionState); ok && cs != nil {
		cs.OurNonce = nonce
		cs.Phase = "awaiting_authenticate"
		cs.ActiveHashFormat = activeFormat
		cs.HelloPeerID = helloDataIn.PeerID // §4.6: bind authenticate.peer_id to this
	}

	helloData := types.HelloData{
		PeerID:      string(h.localPeerID),
		Nonce:       nonce,
		Protocols:   h.protocols,
		Timestamp:   uint64(time.Now().UnixMilli()),
		HashFormats: h.advertisedHashFormats,
		KeyTypes:    h.advertisedKeyTypes,
	}
	// Author the hello-response entity under the FLOOR (§4.7 / §8.5, 0.8.3.14:
	// both legs of hello). This read "under the negotiated active format
	// (v7.69 §4.5a item 1)" until 0.8.3.24's build: 0.8.3.14 superseded it, and
	// a responder that negotiated SHA-384 sent a non-floor hello. The active
	// format still governs every entity AFTER the hello (authenticate onward).
	rawHello, err := ecf.Encode(helloData)
	if err != nil {
		return nil, err
	}
	helloEntity, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypeHello, cbor.RawMessage(rawHello))
	if err != nil {
		return nil, err
	}

	return &handler.Response{
		Status: 200,
		Result: helloEntity,
	}, nil
}

func (h *ConnectHandler) handleAuthenticate(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	// §4.6 step 1 no-live-nonce arm, evaluated BEFORE step 0 (spec §4.6; 0.8.3.10).
	// An authenticate on a connection holding no live issued nonce — none issued
	// yet, or the issued one already consumed (§8.4) — is refused by the
	// connection's STATE (§4.7 step 3, which precedes step 4 structure and the
	// §4.6 steps). It answers 401 invalid_nonce whatever else it carries,
	// including an unsupported key_type or an absent nonce field.
	cs, _ := req.Context.ConnectionState.(*ConnectionState)
	if cs == nil || len(cs.OurNonce) == 0 {
		return handler.NewErrorResponse(401, "invalid_nonce", "no live issued nonce for this connection (hello must precede authenticate; the nonce is single-use, §4.6 Hardening / 0.8.3.14 §8.4)")
	}

	// §8.4 (0.8.3.14) — every admitted authenticate on a connection holding a
	// live nonce CONSUMES it, whether accepted or refused at any later step: one
	// proof attempt per issued challenge. Capture then clear the nonce NOW, so a
	// refusal below (absent field, bad key_type, nonce mismatch, bad signature,
	// identity mismatch) leaves the connection dead to the handshake — a second
	// authenticate is 401 invalid_nonce (the state arm above), a second hello is
	// 409 connection_sequence_error. A nonce never expires by time; a responder
	// bounds a half-open connection by closing it (§4.10), never by invalidating
	// the nonce on a connection it keeps open.
	issuedNonce := cs.OurNonce
	cs.OurNonce = nil

	// §4.7 step 4 structure — decode the params. A live-nonce authenticate that
	// does not decode is a structural error (the nonce is already consumed).
	var authenticateData types.AuthenticateData
	if err := ecf.Decode(req.Params.Data, &authenticateData); err != nil {
		// `invalid_authenticate` was emitted here until 2026-10-06. Neither spec
		// repo defines it, so under §3.3's default-code force it is an undefined
		// spelling and the status's default applies.
		return handler.NewErrorResponse(400, "invalid_request", "authenticate params do not decode (§4.7 step 4, §3.8)")
	}

	// §8.3 (0.8.3.14) — an absent nonce FIELD is structure (§4.7 step 4), whose
	// remedy is "send the field" → 400 invalid_request. This is reached only with
	// a live issued nonce (the no-live-nonce arm already returned), so it is
	// case 12's half-open shape; a missing field with no live nonce was settled by
	// state above. ("absent" in the invalid_nonce row means *no nonce issued*, not
	// an absent field — 0.8.3.14 §8.3.)
	if len(authenticateData.Nonce) == 0 {
		return handler.NewErrorResponse(400, "invalid_request", "authenticate is missing the required nonce field (§4.7 step 4, 0.8.3.14 §8.3)")
	}

	// §4.6 step 0 — unsupported key_type. This peer implements sign/verify for
	// the production-allocated key_types only — Ed25519 (0x01) and Ed448 (0x02,
	// v7.67 §3). Every other allocated/unallocated key_type returns `400
	// unsupported_key_type` at the handshake boundary rather than reaching
	// identity_mismatch. Step 0 is ordered AFTER the no-live-nonce state arm and
	// structure, and BEFORE the nonce-mismatch arm (which keeps its place after
	// step 0), the signature (step 2) and the identity binding (step 3).
	claimedPeerID := crypto.PeerID(authenticateData.PeerID)
	// §4.7 step 4 — an absent peer_id, or one decode_peer_id (§7.4) cannot
	// decode, is structure → 400 invalid_request, ahead of step 0. Until
	// 2026-10-06 step 0 ran inside `if Decode() == nil` and both shapes fell
	// through to step 3's 401 identity_mismatch (same defect as hello's; see
	// there). A well-formed code above 0xFF decodes and is step 0's.
	if authenticateData.PeerID == "" || !crypto.DecodesAsPeerID(claimedPeerID) {
		return handler.NewErrorResponse(400, "invalid_request",
			"authenticate.peer_id is absent or does not decode as a peer-id (§4.7 step 4, §7.4 decode_peer_id)")
	}
	var claimedKeyType byte
	dec, decErr := claimedPeerID.Decode()
	if decErr != nil {
		return handler.NewErrorResponse(400, "unsupported_key_type",
			fmt.Sprintf("authenticate peer_id names a key_type/hash_type code no version allocates: %v (§4.6 step 0)", decErr))
	}
	{
		claimedKeyType = dec.KeyType
		switch dec.KeyType {
		case crypto.KeyTypeEd25519, crypto.KeyTypeEd448:
			// supported
		default:
			return handler.NewErrorResponse(400, "unsupported_key_type",
				fmt.Sprintf("this peer supports sign/verify for key_type=0x%02x (Ed25519) and 0x%02x (Ed448) only; received 0x%02x (v7.66 §4.4 surface 6 / v7.67 §3)",
					crypto.KeyTypeEd25519, crypto.KeyTypeEd448, dec.KeyType))
		}
		// 0.8.3.21 — §1.5 admits ONE hash_type per key_type (the canonical form):
		// the SHA-256 form of an Ed25519 key is not a peer-id. A peer_id whose
		// hash_type is unallocated (0x02+), OR allocated but not the canonical form
		// for its key_type, names a value this version does not admit — a key-type
		// fact, refused with the key types → 400 unsupported_key_type (ordered at
		// §4.6 step 0's place, before step 3). This retired go's lenient 0.8.2.29
		// accept-and-canonicalize-later policy.
		canonHT, chErr := crypto.CanonicalHashType(dec.KeyType)
		if chErr != nil || dec.HashType != canonHT {
			return handler.NewErrorResponse(400, "unsupported_key_type",
				fmt.Sprintf("peer_id hash_type=0x%02x is not the one form §1.5 admits for key_type=0x%02x (canonical hash_type=0x%02x); the second peer-id spelling was removed in 0.8.3.21 (§4.6 step 0, §1.5)",
					dec.HashType, dec.KeyType, canonHT))
		}
		// 0.8.3.24 in_declared_form: the digest length too (X-6), as at hello.
		if !crypto.InDeclaredForm(dec.KeyType, dec.HashType, dec.Digest) {
			return handler.NewErrorResponse(400, "unsupported_key_type",
				fmt.Sprintf("peer_id digest is %d bytes, not the length §1.5's form fixes for key_type=0x%02x (§4.6 step 0, 0.8.3.24 in_declared_form)",
					len(dec.Digest), dec.KeyType))
		}
	}
	// §4.6 step 3 (the identity binding) runs AFTER step 2 (signature
	// verification), below — the step numbering is a normative ORDER (ruled
	// 2026-09-01-c). claimedPeerID / claimedKeyType are already decoded above.

	// 0.8.3.21 retired the v7.65 §5 wire-acceptance carve-out: a non-canonical
	// wire peer_id is no longer accepted-and-logged, it is refused 400
	// unsupported_key_type at step 0 above. §1.5 admits one form per key_type.

	// §4.6 step 1 nonce-mismatch arm, which keeps its place AFTER step 0 (spec
	// §4.6; 0.8.3.10). A live nonce exists and the presented one differs → 401
	// invalid_nonce. Compared against the nonce captured+consumed above.
	//
	// §4.6 proof-of-possession (SPEC-FINDING F12): the nonce echo binds the proof
	// to THIS connection's challenge, and the signature (step 2, below) proves the
	// connecting party holds the private key — not just knowledge of the (public)
	// identity. Failures are authentication-class → 401.
	if !bytes.Equal(authenticateData.Nonce, issuedNonce) {
		return handler.NewErrorResponse(401, "invalid_nonce", "authenticate nonce does not echo the issued hello nonce")
	}
	// Step 2, as the session handshake runs it: the signer is the identity
	// built from {public_key, key_type}, and any signature by it over the
	// authenticate that verifies suffices (§5.5 signature_verifies, 0.8.3.29
	// F159). This took the first signature over the target in map order and
	// then used ITS signer field, which nothing bound to the key, as the
	// connecting identity. Only the library's pre-session path reaches it.
	identity, err := types.PeerData{PublicKey: authenticateData.PublicKey, KeyType: authenticateData.KeyType}.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(401, "authentication_failed", "authenticate.public_key does not form an identity")
	}
	if !proofSignedBy(req.Context.Included, req.Params.ContentHash, identity.ContentHash, claimedKeyType, authenticateData.PublicKey) {
		return handler.NewErrorResponse(401, "authentication_failed", "no signature over the authenticate by the identity built from authenticate.public_key verifies")
	}

	// §4.6 step 3 — the identity binding, run AFTER step 2 per the normative
	// step order (ruled 2026-09-01-c). Step 2 proved possession of the private
	// key for authenticate.public_key; step 3 proves that key is the one the
	// claimed peer_id names. Ordering it last means an input that fails BOTH the
	// signature (step 2) and the binding (step 3) is reported as the step-2
	// authentication_failed, matching rust/py's numbered order — where before go
	// reached identity_mismatch first and diverged (§4.7 row 8).
	if !claimedPeerID.VerifyPublicKey(authenticateData.PublicKey) {
		return handler.NewErrorResponse(401, "identity_mismatch", "public key does not match peer_id")
	}

	// §4.6 "MUST also verify authenticate.peer_id == hello.peer_id for the same
	// connection" — the claimed identity does not change mid-handshake;
	// combined with step 3 above this binds the whole handshake to one key. A
	// mismatch is the §4.7 step-3 row → 401 identity_mismatch (same code as the
	// public-key binding, so the numbered order is preserved). Guarded on a
	// recorded hello peer_id: an authenticate that reached here passed the step-1
	// nonce check, so a hello was processed and HelloPeerID is set.
	if cs.HelloPeerID != "" && authenticateData.PeerID != cs.HelloPeerID {
		return handler.NewErrorResponse(401, "identity_mismatch",
			"authenticate.peer_id does not match the hello peer_id for this connection (§4.6)")
	}

	return h.issueConnectionGrant(req, cs, claimedPeerID, authenticateData.PublicKey, identity.ContentHash)
}

// issueConnectionGrant is the tail of a successful authenticate, shared by the
// nonce handshake and the session handshake (S-2): assemble the grant set for
// the authenticated identity, reuse or mint its connection capability (R3a),
// persist the session entity, and mark the connection established.
// remoteIdentityContentHash is the identity hash the proof's signature
// named — the authored hash, never a re-derivation (v7.69 §1.8).
func (h *ConnectHandler) issueConnectionGrant(req *handler.Request, cs *ConnectionState, claimedPeerID crypto.PeerID, publicKey []byte, remoteIdentityContentHash hash.Hash) (*handler.Response, error) {
	var err error
	// Create connection capability for the remote peer.
	// V7.69 §1.8 application — identity references. The connecting peer's
	// authored identity content_hash is carried on the wire as
	// signature.signer (just verified at §5.2 above). We MUST use that
	// authored hash directly and MUST NOT rebuild the identity entity and
	// rehash it under our local format. Under §4.5a both peers author
	// under the connection's active format, so the wire-authored hash IS
	// the canonical reference. Re-deriving would manufacture a second
	// content_hash for one identity (the v7.69 trigger bug).

	// The remote's wire peer_id (authenticateData.PeerID, canonical by step 0
	// — 0.8.3.21 retired the v7.65 §5 carve-out) is carried on the connection
	// for routing/display; the stored system/peer entity is {public_key,
	// key_type}, so the peer_id is not part of the entity's hashable basis.

	// Resolve grants: dynamic resolver → static overrides → defaults.
	// remoteIdentityContentHash is the connecting peer's `system/peer`
	// entity hash — what role / identity / quorum extensions key tree
	// state by (e.g., agent-cert lookups by `attested = remoteIdentityHash`
	// for the role extension's recognize-on-attestation policy mode).
	var policyStore store.ContentStore
	var policyIndex store.LocationIndex
	if req.Context != nil {
		policyStore, policyIndex = req.Context.Store, req.Context.LocationIndex
	}
	grants := h.AssembleInboundGrants(policyStore, policyIndex, claimedPeerID, remoteIdentityContentHash)
	// R3a idempotency, §9.1 R6-a form: read minted_capability from the
	// per-peer session entity at /{local}/system/peer/session/{remote}.
	// If the cached cap's resolved grants still match (ECF byte equality
	// over the GrantEntry list) and the cap is still live, reuse it —
	// same content hash on every handshake, no CreatedAt churn. On miss /
	// grant change / expiry, mint fresh and overwrite the entity in place
	// (§9.1 R6-e mint-fresh-overwrite). The session entity in the tree is
	// the authoritative idempotency anchor (in-memory mintedCaps deleted
	// in the pre-§9 R6 land; this is the §9.3 schema landing on top).
	//
	// The slot is held from this read to the write that names the new
	// token, so a concurrent authenticate or renew for this remote reads
	// what this one records and reuses it, and neither write loses the
	// other half of the session entity.
	defer LockSessionSlot(string(h.localPeerID), remoteIdentityContentHash)()
	// S-8: validity is judged on F, so the mint stamps by F.
	now := capability.FreshnessNow()
	// The lifetime is read AFTER now, on the same clock: S-15 turns the
	// entry's absolute expires_at into what is left of it at the moment
	// HandshakeLifetime reads the clock, and the token expires at now +
	// lifetime. Read before now, the time spent between (the lock above, the
	// -N chain resolution) let the token outlive its entry by that much.
	lifetime := h.HandshakeLifetime(policyStore, policyIndex, claimedPeerID, remoteIdentityContentHash)
	caveats := h.HandshakeCaveats(policyStore, policyIndex, claimedPeerID, remoteIdentityContentHash) // core -N §4.4
	var capEntity, capSigEntity entity.Entity
	// responseLocalIdentity is the local `system/peer` identity entity.
	//
	// Under §4.5a item 1a (v7.77) it needs no per-connection derivation at
	// all: the identity entity is authored at the ECFv1-SHA-256 floor
	// unconditionally, so the peer-startup-time h.localIdentity, a re-derive
	// under the connection's active format, and a re-derive matching a cached
	// cap's format are all the SAME BYTES. This used to fork three ways to
	// keep those forms lined up — the cached-cap path kept the startup form,
	// the fresh-mint path re-derived under cs.ActiveHashFormat — which is the
	// two-derivation-function shape item 1a exists to collapse.
	//
	// Note what stays true: the cap token and signature around it are still
	// authored under the connection's ACTIVE format (§4.5a item 1). Only the
	// identity entity is pinned. An active-format cap carrying a floor-form
	// Granter reference is the intended shape, not a cross-format leak.
	responseLocalIdentity := h.localIdentity
	var found bool
	if req.Context != nil && req.Context.Store != nil && req.Context.LocationIndex != nil {
		capEntity, capSigEntity, found = ReusableHandshakeToken(
			req.Context.Store, req.Context.LocationIndex, h.localPeerID, h.localIdentity,
			remoteIdentityContentHash, grants, lifetime, caveats, cs.ActiveHashFormat, now)
		// No re-derivation: under §4.5a item 1a the identity entity is
		// floor-authored whatever format the cached cap was minted under, so
		// h.localIdentity already lines up with the cached cap's Granter by
		// construction.
	}
	if !found {
		// §4.5a item 1a — the local identity entity is the floor-authored
		// one, full stop. This previously re-derived under
		// cs.ActiveHashFormat so cap.Granter and signature.Signer would name
		// the same identity-hash form as the hello-response had used; item 1a
		// makes that alignment automatic and network-wide instead of
		// per-connection, so the re-derive is removed rather than kept as a
		// no-op. h.localIdentity IS the value it would have produced.
		localIdEntityForConn := h.localIdentity
		responseLocalIdentity = localIdEntityForConn

		capToken := types.CapabilityTokenData{
			Grants:    grants,
			Granter:   types.SingleSigGranter(localIdEntityForConn.ContentHash),
			Grantee:   remoteIdentityContentHash,
			CreatedAt: now,
			Nonce:     capability.NewNonce(),
			ExpiresAt: HandshakeExpiresAt(now, lifetime),
			// Core -N §4.4: the depth the entry's minted_under chain leaves.
			DelegationCaveats: caveats,
		}
		capTokenRaw, ctErr := ecf.Encode(capToken)
		if ctErr != nil {
			return nil, ctErr
		}
		capEntity, err = entity.NewEntityFormat(cs.ActiveHashFormat, types.TypeCapToken, cbor.RawMessage(capTokenRaw))
		if err != nil {
			return nil, err
		}
		// A candidate that a marker names is already revoked. With -K's nonce
		// (Amendment 2) a fresh draw is distinct with overwhelming
		// probability, so a hit is redrawn, never stepped on the clock; a
		// candidate still marked after the bound is refused, never returned
		// (K-2: the step-back loop this replaces signed its last candidate
		// whatever it read). A marker read that fails is an error (S-2).
		if req.Context != nil && req.Context.LocationIndex != nil {
			marked := func() (bool, error) {
				_, ok, err := store.GetChecked(req.Context.LocationIndex, capability.RevocationPathFor(capEntity.ContentHash))
				return ok, err
			}
			for i := 0; ; i++ {
				hit, err := marked()
				if err != nil {
					return nil, err
				}
				if !hit {
					break
				}
				if i == 8 {
					return nil, fmt.Errorf("handshake: every candidate token is revoked")
				}
				capToken.Nonce = capability.NewNonce()
				if capTokenRaw, ctErr = ecf.Encode(capToken); ctErr != nil {
					return nil, ctErr
				}
				if capEntity, err = entity.NewEntityFormat(cs.ActiveHashFormat, types.TypeCapToken, cbor.RawMessage(capTokenRaw)); err != nil {
					return nil, err
				}
			}
		}

		// Sign the capability token. Algorithm string tracks the local
		// keypair's key_type (v7.67 §3 crypto-agility); the entity is
		// hashed under the connection's active format (v7.69 §4.5a).
		capSig := h.localKeypair.Sign(capEntity.ContentHash.Bytes())
		capSigData := types.SignatureData{
			Target: capEntity.ContentHash,
			Signer: localIdEntityForConn.ContentHash,

			Signature: capSig,
		}
		capSigRaw, csErr := ecf.Encode(capSigData)
		if csErr != nil {
			return nil, csErr
		}
		capSigEntity, err = entity.NewEntityFormat(cs.ActiveHashFormat, types.TypeSignature, cbor.RawMessage(capSigRaw))
		if err != nil {
			return nil, err
		}

		// Core -K K3 (§4.2, §5.1): the token is recorded before the response
		// leaves. With no record this peer would refuse it when presented, so
		// a mint that cannot write one fails, and nothing is delivered.
		if req.Context == nil || req.Context.Store == nil || req.Context.LocationIndex == nil {
			return nil, fmt.Errorf("%w: authenticate: no store to record the minted token in (§5.1)", ecerrors.ErrStorage)
		}
		// -29-h (K-29b-2, §4.2 "in the same step"): a mint that fails leaves
		// the granter as it was before it. Every binding this mint writes is
		// snapshotted first and put back on any failure after the record, so
		// no recorded token is orphaned (a leftover record is a token the
		// granter MAY later return, a second live one), and the replaced
		// token is revoked LAST, after every other write has landed, so a
		// refused mint never narrows the remote's authority. Content-store
		// puts are not undone: an unbound entity is no record and no slot.
		li := req.Context.LocationIndex
		undo := NewMintUndo(li)
		fail := func(err error) (*handler.Response, error) {
			undo.Rollback()
			return nil, err
		}

		if err := capability.RecordIssuance(req.Context.Store, undo.Bind(li.Set), capEntity); err != nil {
			return fail(fmt.Errorf("authenticate: %w", err))
		}

		// §9.1 R6-e: persist cap + cap-signature + the session entity's
		// minted_capability so the next handshake from this peer reuses
		// the same cap hash. WriteMintedSession is read-modify-write so
		// any held_capability already at this path (from a prior dialer-
		// side write where we were the dialer) is preserved.
		//
		// -39-B B1: the slot must name what was just recorded, or the next
		// mint cannot find it to revoke and CAP-4's withdrawal misses it. A
		// write that fails fails the mint, and nothing is delivered.
		if _, err := req.Context.Store.Put(capEntity); err != nil {
			return fail(fmt.Errorf("%w: authenticate: store the minted token: %v", ecerrors.ErrStorage, err))
		}
		if _, err := req.Context.Store.Put(capSigEntity); err != nil {
			return fail(fmt.Errorf("%w: authenticate: store the token's signature: %v", ecerrors.ErrStorage, err))
		}
		sigPath := types.InvariantSignaturePath(string(h.localPeerID), capEntity.ContentHash)
		// Written as bind(sigPath, …) so the signature-keep hygiene gate sees
		// this direct write and holds it by name (heldSignaturePathWrites).
		bind := undo.Bind(li.Set)
		if err := bind(sigPath, capSigEntity.ContentHash); err != nil {
			return fail(fmt.Errorf("%w: authenticate: bind the token's signature: %v", ecerrors.ErrStorage, err))
		}
		expiresAt := uint64(0)
		if capToken.ExpiresAt != nil {
			expiresAt = *capToken.ExpiresAt
		}
		undo.Snapshot(types.SessionPath(string(h.localPeerID), remoteIdentityContentHash))
		if _, err := WriteMintedSession(
			req.Context.Store,
			li,
			string(h.localPeerID),
			string(claimedPeerID),
			publicKey,
			remoteIdentityContentHash,
			capEntity,
			now,
			expiresAt,
		); err != nil {
			return fail(fmt.Errorf("%w: authenticate: record the token in the session slot: %v", ecerrors.ErrStorage, err))
		}

		// Core -F F1 (§4.2): a mint revokes nothing. The token the slot named
		// before this write stays live until it expires or is revoked, and
		// its issuance record stays: a withdrawal names it from the records
		// (capability.IssuedRootsFor), never from the slot.
		// Amendment 12 §A1/§A3: responder-side connected liveness write,
		// symmetric with the dialer's write at connection.go. Both ends
		// of a completed handshake (§6.2) publish a status entity for
		// the peer, so either end's subscriber sees a baseline before a
		// transport-error/keepalive-miss demotes it. Soft-fail
		// (observability-only, must not fail the handshake).
		_, _ = WritePeerStatus(
			req.Context.Store,
			req.Context.LocationIndex,
			string(h.localPeerID),
			remoteIdentityContentHash,
			types.PeerStatusData{
				PeerID:      string(claimedPeerID),
				Status:      types.PeerStatusConnected,
				ConnectedAt: now,
			},
		)
	}

	// Build capability grant result.
	grantData := types.CapabilityGrantData{
		Token: capEntity.ContentHash,
	}
	grantEntity, err := grantData.ToEntity()
	if err != nil {
		return nil, err
	}

	// Update connection state.
	cs.Completed = true
	cs.Phase = "completed"
	cs.RemotePeerID = claimedPeerID
	cs.GrantedCapability = &capEntity
	cs.RemoteIdentityHash = remoteIdentityContentHash

	// Return the grant entity as result, with supporting entities in Included.
	// responseLocalIdentity is the active-format local identity entity
	// (v7.69 §4.5a) — its ContentHash is what cap.Granter / capSig.Signer
	// reference, so it must be the entity placed in Included.
	return &handler.Response{
		Status: 200,
		Result: grantEntity,
		Included: map[hash.Hash]entity.Entity{
			responseLocalIdentity.ContentHash: responseLocalIdentity,
			capEntity.ContentHash:             capEntity,
			capSigEntity.ContentHash:          capSigEntity,
		},
	}, nil
}

// capGrantsEqual compares two GrantEntry lists for byte-level equivalence
// over their ECF deterministic encoding. Used by R3a (in its R6 form) to
// decide whether a cached session's cap-grants still match the grants
// resolved on this handshake. Mismatch ⇒ mint fresh; match ⇒ reuse the
// session's existing cap (idempotent hash).
func capGrantsEqual(a, b []types.GrantEntry) (bool, error) {
	aRaw, err := ecf.Encode(a)
	if err != nil {
		return false, err
	}
	bRaw, err := ecf.Encode(b)
	if err != nil {
		return false, err
	}
	if len(aRaw) != len(bRaw) {
		return false, nil
	}
	for i := range aRaw {
		if aRaw[i] != bRaw[i] {
			return false, nil
		}
	}
	return true, nil
}

// CreateHelloExecute creates a connect hello EXECUTE envelope. Populates
// hash_formats and key_types per V7 v7.69 §4.5 — preference-ordered list
// of formats this peer supports (derived from
// entity.DefaultHashAlgorithm()) and the accept-set of key_types this
// peer can verify (Ed25519 + Ed448).
func CreateHelloExecute(kp crypto.Keypair, protocols []string) (entity.Envelope, []byte, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return entity.Envelope{}, nil, err
	}

	if len(protocols) == 0 {
		protocols = []string{"entity-core/1.0"}
	}

	helloData := types.HelloData{
		PeerID:      string(kp.PeerID()),
		Nonce:       nonce,
		Protocols:   protocols,
		Timestamp:   uint64(time.Now().UnixMilli()),
		HashFormats: DefaultAdvertisedHashFormats(),
		KeyTypes:    DefaultAdvertisedKeyTypes(),
	}
	// §4.7 / §8.5 (0.8.3.14): both legs of hello are authored under the FLOOR,
	// ECFv1-SHA-256 — there is no active format yet. helloData.ToEntity() used
	// the process default, so a peer started --hash-type sha384 authored its
	// outbound hello at SHA-384 and every 0.8.3.14 responder (go's own included)
	// refused it 400 invalid_request: a go SHA-384 peer could not dial out from
	// 8a86a88 until this. The EXECUTE that carries it is floor-authored too: a
	// responder must be able to read the first frame before anything is
	// negotiated, and the floor is the one format every party supports.
	rawHello, err := ecf.Encode(helloData)
	if err != nil {
		return entity.Envelope{}, nil, err
	}
	helloEntity, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypeHello, cbor.RawMessage(rawHello))
	if err != nil {
		return entity.Envelope{}, nil, err
	}

	paramsRaw, err := ecf.Encode(helloEntity)
	if err != nil {
		return entity.Envelope{}, nil, err
	}

	execData := types.ExecuteData{
		RequestID: "connect-hello",
		URI:       connectPath,
		Operation: "hello",
		Params:    cbor.RawMessage(paramsRaw),
	}
	rawExec, err := ecf.Encode(execData)
	if err != nil {
		return entity.Envelope{}, nil, err
	}
	execEntity, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypeExecute, cbor.RawMessage(rawExec))
	if err != nil {
		return entity.Envelope{}, nil, err
	}

	return entity.NewEnvelope(execEntity, nil), nonce, nil
}

// NegotiateActiveHashFormat applies the V7 v7.69 §4.5 single-active-value
// rule to the initiator's advertised hash_formats and the responder's
// hello-response hash_formats. The responder's hello-response carries
// the responder's advertised set; the initiator (which knows its own
// preference order) re-runs the first-match-in-initiator-order intersection
// to confirm the active format, then uses it for authoring authenticate
// and signature entities (§4.5a item 1).
//
// initiatorPrefs is the initiator's own advertised list (preference order);
// responderAdvertised is the list carried back in the responder's hello.
// Returns the algorithm byte and the wire-string. An empty intersection
// yields ok=false; callers should fail the handshake with
// incompatible_hash_format.
func NegotiateActiveHashFormat(initiatorPrefs, responderAdvertised []string) (byte, string, bool) {
	// -41-A Z6: only an ABSENT list takes §4.5's default; a present [] is a
	// declared set that intersects nothing.
	if initiatorPrefs == nil {
		initiatorPrefs = []string{"ecfv1-sha256"}
	}
	if responderAdvertised == nil {
		responderAdvertised = []string{"ecfv1-sha256"}
	}
	match := firstMatchInOrder(initiatorPrefs, responderAdvertised)
	if match == "" {
		return 0, "", false
	}
	alg, ok := hashFormatStringToAlgorithm(match)
	if !ok {
		return 0, match, false
	}
	return alg, match, true
}

// CreateAuthenticateExecute creates a connect authenticate EXECUTE envelope.
// Backward-compat wrapper: uses entity.DefaultHashAlgorithm() as the active
// format. Per V7 v7.69 §4.5a, callers that performed the §4.5 negotiation
// SHOULD invoke CreateAuthenticateExecuteFormat with the negotiated
// active format instead.
func CreateAuthenticateExecute(kp crypto.Keypair, theirNonce []byte) (entity.Envelope, error) {
	return CreateAuthenticateExecuteFormat(kp, theirNonce, entity.DefaultHashAlgorithm())
}

// CreateAuthenticateExecuteFormat creates a connect authenticate EXECUTE
// envelope with every entity (identity, authenticate, signature) authored
// under activeFormat per V7 v7.69 §4.5a. The caller is responsible for
// extracting activeFormat from the hello-response via
// NegotiateActiveHashFormat applied to its own advertised list and the
// responder's hello.HashFormats.
func CreateAuthenticateExecuteFormat(kp crypto.Keypair, theirNonce []byte, activeFormat byte) (entity.Envelope, error) {
	// The identity entity is the ONE exception to this function's
	// "everything under activeFormat" rule: §4.5a item 1a pins `system/peer`
	// to the ECFv1-SHA-256 floor unconditionally. activeFormat still governs
	// the authenticate and signature entities below.
	identity, err := kp.IdentityEntity()
	if err != nil {
		return entity.Envelope{}, err
	}

	authenticateData := types.AuthenticateData{
		PeerID:    string(kp.PeerID()),
		PublicKey: kp.PublicKeyBytes(),
		KeyType:   crypto.KeyTypeString(kp.KeyType),
		Nonce:     theirNonce,
	}
	authRaw, err := ecf.Encode(authenticateData)
	if err != nil {
		return entity.Envelope{}, err
	}
	authenticateEntity, err := entity.NewEntityFormat(activeFormat, types.TypeAuthenticate, cbor.RawMessage(authRaw))
	if err != nil {
		return entity.Envelope{}, err
	}

	// Sign the authenticate entity. Algorithm string tracks the keypair's
	// key_type (v7.67 §3 crypto-agility); the entity is hashed under the
	// connection's active format (v7.69 §4.5a).
	sig := kp.Sign(authenticateEntity.ContentHash.Bytes())
	sigData := types.SignatureData{
		Target: authenticateEntity.ContentHash,
		Signer: identity.ContentHash,

		Signature: sig,
	}
	sigRaw, err := ecf.Encode(sigData)
	if err != nil {
		return entity.Envelope{}, err
	}
	sigEntity, err := entity.NewEntityFormat(activeFormat, types.TypeSignature, cbor.RawMessage(sigRaw))
	if err != nil {
		return entity.Envelope{}, err
	}

	paramsRaw, err := ecf.Encode(authenticateEntity)
	if err != nil {
		return entity.Envelope{}, err
	}

	execData := types.ExecuteData{
		RequestID: "connect-authenticate",
		URI:       connectPath,
		Operation: "authenticate",
		Params:    cbor.RawMessage(paramsRaw),
	}
	execRaw, err := ecf.Encode(execData)
	if err != nil {
		return entity.Envelope{}, err
	}
	execEntity, err := entity.NewEntityFormat(activeFormat, types.TypeExecute, cbor.RawMessage(execRaw))
	if err != nil {
		return entity.Envelope{}, err
	}

	return entity.NewEnvelope(execEntity, map[hash.Hash]entity.Entity{
		identity.ContentHash:  identity,
		sigEntity.ContentHash: sigEntity,
	}), nil
}

// AssembleInboundGrants returns the grant set this peer issues a remote peer
// that dials IN: the §4.4 SHOULD floor (dynamic resolver → static override →
// DefaultConnectionGrants), UNIONed with that peer's policy-table entry, then
// advertisement-filtered. It is the one grant assembly this peer performs, and
// it has exactly two callers:
//
//   - handleAuthenticate — the §6.6 handshake mint, acceptor → dialer;
//   - the §6.5 (b) reciprocal mint, dialer → acceptor, on a symmetric
//     rendezvous establishment.
//
// The second caller is why this is a method and not inline handshake code
// (arch f8f736a, Q2 contents ruling 2026-08-05). §6.5 (b) says the reciprocal
// grant is "the mirror of what an inbound dialer receives," and that names the
// grant an inbound dialer ACTUALLY receives — this assembled set — not the flat
// §4.4 floor. Minting the bare floor while an inbound dialer gets the assembled
// set gives the establishment whose whole justification is symmetry asymmetric
// authority: the reciprocal direction 403s on anything out-of-floor. Both Go
// and Rust shipped the flat floor; this is the fix.
//
// The mirror is symmetric CONSTRUCTION, not identical grant sets. Each peer
// runs its own assembly against the counterpart, so A→B and B→A differ exactly
// as A's and B's policy tables differ — correct, because authority is
// target-owned.
//
// store and index may be nil (in-process contexts with no tree): the policy
// union is then skipped and the result reduces to the floor, which is also what
// happens when the capability handler simply isn't installed — no policy
// entries exist, so the lookup misses.
func (h *ConnectHandler) AssembleInboundGrants(
	store store.ContentStore,
	index store.LocationIndex,
	remotePeerID crypto.PeerID,
	remoteIdentityHash hash.Hash,
) []types.GrantEntry {
	var grants []types.GrantEntry
	if h.grantResolver != nil {
		grants = h.grantResolver(remotePeerID, remoteIdentityHash)
	}
	if grants == nil && h.connectionGrants != nil {
		grants = h.connectionGrants
	}
	if grants == nil {
		grants = DefaultConnectionGrants()
	}
	// V7 v7.62 §8: policy-table consultation at authenticate-response.
	// Initial grant scope delivered to the remote is the UNION of the §4.4
	// SHOULD floor (whatever was resolved above) and any matching policy
	// entry at system/capability/policy/{caller_hex} (or `default`
	// fallback).
	//
	// Topology asymmetry (§8): handshake is UNION (initial grant builds
	// UP from nothing); runtime request is subset-validation (request
	// narrows DOWN from existing cap). Both consult the same policy
	// table — single source of truth, opposite assembly direction. The
	// reciprocal mint reuses this ONE union direction: there is no third,
	// reciprocal-only narrowing pass (Q2(b) — "MAY narrow by policy" was
	// dropped from §6.5 (b)). An operator wanting the reciprocal direction
	// narrower writes it as that peer's policy entry, in the one table.
	if store != nil && index != nil {
		if policyGrants, _ := readHandshakePolicyGrants(store, index, remoteIdentityHash, remotePeerID); len(policyGrants) > 0 {
			grants = append(append([]types.GrantEntry(nil), grants...), policyGrants...)
		}
	}
	// V7 v7.62 §3 advertisement discipline: drop any grant entry whose
	// `handlers.include` references a handler not registered on this peer.
	// Advertising an unbacked grant is non-conformant — the cross-peer
	// behavior is `404 handler_not_found` at the dispatch boundary, which
	// breaks the contract the grant implies. The peer builder wires
	// handlerRegistered with the dispatcher's registry. Q2(a) makes this
	// binding on the reciprocal mint too: it is inherent in "the grant an
	// inbound dialer would receive," and both impls were skipping it there.
	if h.advertisedScope != nil {
		grants = filterAdvertisedGrants(grants, h.advertisedScope(), h.localPeerID)
	}
	return grants
}

// filterAdvertisedGrants applies the §3 advertisement discipline to an assembled
// grant set: an entry is retained iff this peer's advertised served-scope COVERS
// it, and an uncovered entry is DROPPED, not narrowed.
//
// The matching rule is pinned (`EXTENSION-SIGNALING.md` §6.5 (b) Contents, arch
// 977667f): coverage is the **same four-axis `scope_subset` relation the chain
// already uses for attenuation** — handlers ∧ operations ∧ resources ∧ peers,
// entry ⊆ advertised — reached here through the very same `capability.IsAttenuated`
// the delegation walk calls. That identity is the whole point of the ruling and
// the reason this does not roll its own comparison: any second relation is a
// place where two impls can silently disagree.
//
// What this replaces was exactly such a second relation. Go used to check the
// HANDLERS axis only, by stripping a trailing `/*` and asking the registry
// whether the base pattern resolved. The ruling names that shape non-conformant:
// namespace-prefix-match and exact-op-match both split across the seam (one impl
// drops `system/tree:put` on `foo/bar` against an advertised `foo/*`, another
// keeps it), which is the latent interop bug the MUST forecloses. Operations and
// resources were not consulted at all, so a grant naming an operation this peer
// does not serve survived and produced its 404 at the dispatch boundary — the
// failure the discipline exists to prevent.
//
// An empty `advertised` means the peer published no served-scope. That is
// treated as "advertises nothing," so everything drops — deliberately, and
// deliberately fail-closed: the alternative (pass everything through when the
// scope is unknown) reinstates the unfiltered behavior precisely when we know
// least, and the peer builder always supplies a scope.
func filterAdvertisedGrants(grants []types.GrantEntry, advertised []types.GrantEntry, localPeerID crypto.PeerID) []types.GrantEntry {
	if len(grants) == 0 {
		return grants
	}
	out := make([]types.GrantEntry, 0, len(grants))
	for _, g := range grants {
		if !advertisedCovers(advertised, g, localPeerID) {
			continue
		}
		out = append(out, g)
	}
	return out
}

// advertisedCovers reports whether some advertised entry covers `g` under the
// chain's attenuation relation.
//
// Both sides canonicalize against the LOCAL peer-id: the advertised scope and
// the grant being minted are both authored by this peer, about its own
// namespace, so there is one granter here and not two (unlike a delegation
// walk, where parent and child have different granters — PR-8).
//
// The comparison is wrapped in a one-entry-each CapabilityTokenData so it runs
// through `capability.IsAttenuated` itself rather than a lookalike: `child ⊆
// parent` is exactly `entry ⊆ advertised`.
func advertisedCovers(advertised []types.GrantEntry, g types.GrantEntry, localPeerID crypto.PeerID) bool {
	// UNIVERSAL-GRANT CARVE-OUT — preserved deliberately, and routed.
	//
	// A peer's advertised served-scope is a finite set of registered handlers,
	// so NO union of advertised entries can cover a `handlers: ["*"]` claim.
	// Under the ruling's "uncovered entries drop, not narrow", a universal grant
	// is therefore deleted outright, and every open-access peer would hand its
	// counterparts exactly nothing.
	//
	// That is a consequence the ruling does not address — its worked example is
	// about a NARROWER mismatch (`system/tree:put` on `foo/bar` against an
	// advertised `foo/*`), which is the divergence the four-axis relation
	// genuinely closes. Applying "drop" to the universal case does not close a
	// divergence; it removes authority the peer demonstrably can serve, since a
	// `*` grant dispatched at a REGISTERED handler works and only 404s at an
	// unregistered one — the same outcome an absent grant produces, one layer
	// later.
	//
	// So the pre-existing carve-out stands until arch rules: bare `*` is backed
	// by construction, retained iff this peer serves anything at all. Every
	// non-universal entry goes through the ruled relation below. Filed at
	// docs/validation/spec-issues/ and routed — Rust has not hit this because
	// they discharge the discipline by construction rather than by filtering.
	if isUniversalHandlerClaim(g) {
		return len(advertised) > 0
	}
	for _, adv := range advertised {
		if coversFourAxes(adv, g, localPeerID) {
			return true
		}
	}
	return false
}

// coversFourAxes is the ruled relation, and it is exactly FOUR axes: handlers ∧
// operations ∧ resources ∧ peers, `entry ⊆ advertised`. Pattern semantics on
// each axis are the chain's own (`capability.MatchesPattern`, resources
// canonicalized via `capability.Canonicalize`) — that identity is what closes
// the prefix-vs-pattern divergence the ruling names.
//
// It deliberately does NOT run the full `capability.IsAttenuated`, though the
// ruling's phrase "the same scope_subset relation the chain uses" invites it.
// IsAttenuated additionally enforces exclude-inheritance, constraint and
// allowance attenuation, and expiry — the rest of a *delegation* check. Those
// have no meaning against an advertisement: an advertised scope is a statement
// about what this peer serves, not a parent capability, so it carries no
// constraints and no allowances. Running the full relation therefore fails any
// grant that HAS an allowance, since a child "adding an allowance key the parent
// does not have" is an attenuation violation — and it cost us the entire `query`
// category, whose v7.14 grant entries carry `constraints`/`allowances` by
// requirement. Four axes means four.
func coversFourAxes(advertised, g types.GrantEntry, localPeerID crypto.PeerID) bool {
	// handlers and resources are path-scope (§3.6): both canonicalize. handlers
	// was compared raw until 2026-10-05 (PROPOSAL-POST-0.8.3.24 §3).
	canon := func(s string) string { return capability.Canonicalize(s, localPeerID) }
	if !scopeCovered(g.Handlers.Include, advertised.Handlers.Include, canon) {
		return false
	}
	if !scopeCovered(g.Operations.Include, advertised.Operations.Include, nil) {
		return false
	}
	if !scopeCovered(g.Resources.Include, advertised.Resources.Include, canon) {
		return false
	}
	// The peers axis is optional on both sides. An advertisement that names no
	// peer scope constrains none, so anything the entry says is covered; an
	// entry that names none claims none.
	if g.Peers != nil && advertised.Peers != nil {
		if !scopeCovered(g.Peers.Include, advertised.Peers.Include, nil) {
			return false
		}
	}
	return true
}

// scopeCovered reports whether every pattern the entry claims is matched by some
// pattern the advertisement offers. canon, when non-nil, canonicalizes both
// sides before matching (handlers and resources are paths; operations is not).
func scopeCovered(entry, advertised []string, canon func(string) string) bool {
	for _, claimed := range entry {
		if canon != nil {
			claimed = canon(claimed)
		}
		matched := false
		for _, offered := range advertised {
			if canon != nil {
				offered = canon(offered)
			}
			if capability.MatchesPattern(claimed, offered) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// isUniversalHandlerClaim reports whether a grant entry claims the whole handler
// space — the one shape no finite advertised scope can cover.
func isUniversalHandlerClaim(g types.GrantEntry) bool {
	for _, pattern := range g.Handlers.Include {
		if pattern == "*" {
			return true
		}
	}
	return false
}

// handshakePolicyPathPrefix is the tree prefix the connect handler reads when
// unioning the §4.4 SHOULD floor with the capability handler's per-peer policy
// table. Mirrors ext/capability.PolicyPathPrefix verbatim — duplicated here
// rather than imported to keep core/protocol → ext/* import direction clean.
const handshakePolicyPathPrefix = "system/capability/policy"

// handshakePolicyFallbackSegment is the literal fallback path segment
// per V7 closeout F8 (renamed from "*" to "default"). Mirrors
// ext/capability.policyFallbackSegment.
const handshakePolicyFallbackSegment = "default"

// readHandshakePolicyGrants resolves the policy entry for a connecting peer
// via v7.64 dual-form resolution (PROPOSAL-V7-POLICY-DUAL-FORM-PRE-CONFIGURATION
// §2.5): hex → Base58 → `default`. Returns the matched entry's grants for
// unioning with the §4.4 SHOULD floor; nil when no policy applies.
//
// The connect handler resolves policy at AUTHENTICATE time when both the
// caller's identity hash (canonical) and Base58 PeerID are known. Operators
// who pre-policied under either form get matched at handshake.
//
// Canonicalization is NOT performed here — the connect handler runs as a
// read-only consumer of the policy table during handshake. The capability
// handler's lookupPolicy performs canonicalization on its own subsequent
// matches (in the request-time path); the handshake-time read at this site
// is satisfied by the resolution-only fallback.
// Takes the store and index directly rather than a *handler.HandlerContext:
// the §6.5 (b) reciprocal mint runs the same assembly on the DIALER side, where
// there is no inbound request and so no handler context to carry them.
func readHandshakePolicyGrants(store store.ContentStore, index store.LocationIndex, callerIdentityHash hash.Hash, callerPeerID crypto.PeerID) (grants []types.GrantEntry, exact bool) {
	entry, exact, ok, _ := readHandshakePolicyFor(store, index, callerIdentityHash, callerPeerID)
	if !ok {
		return nil, false
	}
	return entry.Grants, exact
}

// NamedByExactPolicyEntry reports whether an exact-match policy entry — by
// canonical hex or Base58 peer_id, never `default` — names the key. Core rev
// 10 §7: a root this peer mints names system/validate/ only for such a key.
func NamedByExactPolicyEntry(store store.ContentStore, index store.LocationIndex, identityHash hash.Hash, peerID crypto.PeerID) bool {
	_, exact, ok, live := readHandshakePolicyFor(store, index, identityHash, peerID)
	return ok && exact && live
}

// readHandshakePolicyFor is the policy entry the handshake consults for a
// caller: an exact match by canonical hex, then by Base58 peer_id, then the
// `default` entry (exact = false). ok is false when none is bound.
//
// An entry that is expired, or whose parent is expired or revoked, still
// matches: it is returned with no grants and live = false, so it suppresses
// `default` and grants nothing (0.8.3.26 §4.6, §6.2 configure; F98).
func readHandshakePolicyFor(store store.ContentStore, index store.LocationIndex, callerIdentityHash hash.Hash, callerPeerID crypto.PeerID) (entry types.CapabilityPolicyEntryData, exact, ok, live bool) {
	if store == nil || index == nil {
		return types.CapabilityPolicyEntryData{}, false, false, false
	}
	if !callerIdentityHash.IsZero() {
		if entry, ok, live := readHandshakePolicyEntry(store, index, hex.EncodeToString(callerIdentityHash.Bytes())); ok {
			return entry, true, true, live
		}
	}
	if len(callerPeerID) > 0 {
		if entry, ok, live := readHandshakePolicyEntry(store, index, string(callerPeerID)); ok {
			return entry, true, true, live
		}
	}
	if entry, ok, live := readHandshakePolicyEntry(store, index, handshakePolicyFallbackSegment); ok {
		return entry, false, true, live
	}
	return types.CapabilityPolicyEntryData{}, false, false, false
}

// HandshakeLifetime is how long what the handshake and connect:renew mint for
// a caller lives, in milliseconds; nil means no expires_at (rev 12 S-6). A
// token minted under a policy entry — exact match or `default` — carries that
// entry's ttl_ms (landed §5.6's rules, 0 included), and none when the entry
// sets none. What the floor alone grants is minted as landed §4.4 says: no
// expires_at.
func (h *ConnectHandler) HandshakeLifetime(store store.ContentStore, index store.LocationIndex, callerPeerID crypto.PeerID, callerIdentityHash hash.Hash) *uint64 {
	// A dead entry still matches, so its ttl_ms still binds what the floor
	// alone grants under it; its expires_at does not (B C-9: DeadPolicyEntry
	// has already dropped it, so the S-15 cap below reads only a live entry's).
	entry, _, ok, _ := readHandshakePolicyFor(store, index, callerIdentityHash, callerPeerID)
	if !ok {
		return nil
	}
	var ttl *uint64
	if entry.TTLMs != nil {
		t := *entry.TTLMs
		ttl = &t
	}
	// Rev 14 S-15: what is minted under an entry expires no later than the
	// entry. The lifetime is relative, so the entry's absolute bound becomes
	// what is left of it now.
	if entry.ExpiresAt != nil {
		now := capability.FreshnessNow() // the mint's clock (S-8)
		left := uint64(0)
		if *entry.ExpiresAt > now {
			left = *entry.ExpiresAt - now
		}
		if ttl == nil || left < *ttl {
			ttl = &left
		}
	}
	// Core -N §4.4: clamped within the least max_delegation_ttl of the
	// chain the live entry was minted under.
	return h.HandshakeCarry(store, index, callerPeerID, callerIdentityHash).ClampLifetime(ttl)
}

// HandshakeCarry is core -N's §4.4 sentence: a handshake (or renew)
// mint is bounded by the caveats of the chain its LIVE policy entry was
// minted under (§6.2 Mints at a caller's request, rule 4), read as §5.7
// mint_caveats gives that chain with the token in the child's place. So the
// token sits where the entry sits (CAVEAT-MINT-6: an entry configured under a
// leaf carrying max_delegation_depth 2 gives the handshake token 1): a hop is
// a holder, and a policy entry is held by no one (-N Am. 1 §10.2). The floor
// rides in the same token and is restricted with it. An entry with no
// minted_under (the peer's own configuration) imposes none; a dead entry
// bounds nothing it no longer grants. The ttl clamps the token, never the
// entry (-N Am. 1 §10.3).
//
// Where the chain DENIES a child — reachable only for an entry written with
// empty grants, which configure admits under any caveat (N-e) — the token
// carries max_delegation_depth 0 (-N Am. 1 §10.4, CAVEAT-MINT-7): the
// handshake is not a mint at a caller's request and cannot refuse, and a
// chain that denies outright is stricter than one with no hops left, so
// what it yields is no more delegable. The ttl clamp still binds. A chain
// that does not resolve is read the same way, fail closed.
func (h *ConnectHandler) HandshakeCarry(store store.ContentStore, index store.LocationIndex, callerPeerID crypto.PeerID, callerIdentityHash hash.Hash) capability.MintCarry {
	entry, _, ok, live := readHandshakePolicyFor(store, index, callerIdentityHash, callerPeerID)
	if !ok || !live || entry.MintedUnder == nil {
		return capability.MintCarry{}
	}
	zero := uint64(0)
	under, held := store.Get(*entry.MintedUnder)
	if !held {
		return capability.MintCarry{Depth: &zero}
	}
	carry, err := capability.MintCaveatsFor(under, capability.StoreResolver(store), capability.FreshnessNow())
	if err != nil {
		carry.Depth = &zero
	}
	return carry
}

// HandshakeCaveats is the delegation_caveats a handshake or renew token for
// the caller carries (HandshakeCarry): the depth that remains, or none.
func (h *ConnectHandler) HandshakeCaveats(store store.ContentStore, index store.LocationIndex, callerPeerID crypto.PeerID, callerIdentityHash hash.Hash) *types.DelegationCaveats {
	return h.HandshakeCarry(store, index, callerPeerID, callerIdentityHash).Caveats()
}

func readHandshakePolicyEntry(store store.ContentStore, index store.LocationIndex, pattern string) (entry types.CapabilityPolicyEntryData, ok, live bool) {
	path := handshakePolicyPathPrefix + "/" + pattern
	h, ok := index.Get(path)
	if !ok {
		return types.CapabilityPolicyEntryData{}, false, false
	}
	// An entry bound here that is not held, or that does not decode as a
	// policy entry, matches and grants nothing (core -F Amendment 3 F12): it
	// suppresses `default`, never falls back to it.
	ent, ok := store.Get(h)
	if !ok {
		return capability.UnreadablePolicyEntry(), true, false
	}
	entry, err := capability.DecodePolicyEntry(ent)
	if err != nil {
		return capability.UndecodablePolicyEntry(ent), true, false
	}
	if !capability.PolicyEntryLive(entry, store, index) {
		return capability.DeadPolicyEntry(entry), true, false
	}
	return entry, true, true
}

// DefaultConnectionGrants returns the default connection capability grants per §4.4.
// Each grant specifies which handlers it applies to, which resource paths those
// handlers can access, and which operations are allowed.
func DefaultConnectionGrants() []types.GrantEntry {
	return []types.GrantEntry{
		// Tree handler: read type definitions and handler manifests.
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"system/type/*", "system/handler/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		},
		// Capability handler: request capabilities.
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
			Resources:  types.CapabilityScope{Include: []string{}},
			Operations: types.CapabilityScope{Include: []string{"request"}},
		},
		// Network handler: observe-address (§6.7.1 / §6.7.4 network-reflect).
		// A broad default grant is reasonable — the op only echoes the source
		// address the peer itself observed (no amplification, leaks nothing not
		// already implied by connecting). Empty resource scope: the fact rides
		// from the connection, not a resource target. check-reachability
		// (§6.7.2 network-dialback) is deliberately NOT here — it is restricted,
		// granted only to peers a host is actively connecting with.
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/network"}},
			Resources:  types.CapabilityScope{Include: []string{}},
			Operations: types.CapabilityScope{Include: []string{"observe-address"}},
		},
	}
}

// ValidateConnectionSequence checks that the connection handshake operations
// are being called in the correct order.
func ValidateConnectionSequence(state *ConnectionState, operation string) error {
	switch operation {
	case "hello":
		if state.Completed {
			return ecerrors.ErrConnectionEstablished
		}
		// §4.7 out-of-order row (0.8.2.4): a SECOND hello mid-handshake (after
		// the first hello issued a nonce, before the connection completes) is an
		// operation the responder implements arriving in a state that forbids it
		// → 409 connection_sequence_error. Without this the second hello re-issues
		// a nonce and the state-conflict row is unreachable. The FIRST hello sees
		// Phase "init" and is allowed; a hello after completion is caught above
		// (connection_already_established, row 9).
		if state.Phase == "awaiting_authenticate" {
			return ecerrors.ErrConnectionSequence
		}
		return nil
	case "authenticate":
		if state.Completed {
			return ecerrors.ErrConnectionEstablished
		}
		if state.Phase != "awaiting_authenticate" {
			return fmt.Errorf("%w: expected hello first", ecerrors.ErrConnectionRequired)
		}
		return nil
	case "ping":
		// §5.1 keepalive is gated the INVERSE way from the handshake ops:
		// it probes an ESTABLISHED connection's protocol-level liveness, so
		// pre-handshake pings are rejected rather than riding the no-auth
		// connect window.
		if !state.Completed {
			return fmt.Errorf("%w: keepalive ping requires an established connection", ecerrors.ErrConnectionRequired)
		}
		return nil
	default:
		return fmt.Errorf("unknown connect operation: %s", operation)
	}
}

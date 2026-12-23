package peer

import (
	"encoding/json"
	"fmt"
	"log"
	"os"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// remoteEntry holds a remote peer registration for builder configuration.
type remoteEntry struct {
	peerID crypto.PeerID
	addr   string
}

// config holds peer construction parameters.
type config struct {
	keypair                *crypto.Keypair
	store                  store.ContentStore
	locationIndex          store.LocationIndex
	listenAddr             string
	handlers               []handlerEntry
	protocols              []string
	treeEventBuffer        int
	debugLog               *log.Logger
	connectionGrants       []types.GrantEntry
	grantResolver          protocol.GrantResolver
	treeEventSinks         []chan<- store.TreeChangeEvent
	treeEventSinkLoss      []func() // parallel to treeEventSinks; nil: the sink is not told of a loss
	namedSyncHooks         []store.NamedSyncHook
	preBindHooks           []store.NamedPreBindHook
	namedContentHooks      []store.NamedContentHook
	dispatchHooks          []handler.NamedDispatchHook
	wireHooks              []NamedWireHook
	helloIncluded          func(proof entity.Entity) []entity.Entity
	closeFuncs             []func()
	finalCloseFuncs        []func()
	remotes                []remoteEntry
	rootTracker            *tree.RootTracker
	contextFields          []store.ContextFieldRegistration
	identityBindingChecker protocol.IdentityBindingChecker
	keepaliveCfg           types.KeepaliveConfigData
	maxInboundConns        *int
	maxCascadeDepth        *uint64
	ownerIdentityHash      *hash.Hash
	seedPolicy             []SeedPolicyEntry
	session                bool
	acceptPlain            bool
	acceptTLS13            bool
}

// handlerEntry preserves WithHandler insertion order so type registration
// runs deterministically. ext/identity's RegisterTypes references Go
// structs from ext/attestation and ext/quorum; if their RegisterTypes
// hasn't run yet, the cross-package struct fields reflect as
// "unregistered struct type" and ReflectType silently fails (the error
// is discarded). Iteration order matters — a map produced intermittent
// failures (different types missing each peer restart).
type handlerEntry struct {
	pattern string
	h       handler.Handler
}

// Option configures a Peer during construction.
type Option func(*config)

// WithSession runs every TCP and WebSocket connection, in both directions,
// over a session (core post-0.8.3.25 S-1, S-2, S-12): a channel binding's
// exchange (ecs, or plain where the address names it and the listener
// accepts it), then the §1.6 frame stream inside transport messages, then the
// session-proof connect exchange. go's CLIs always turn it on. Off is the
// library's pre-session path, which no CLI reaches since --temporary-plaintext
// was deleted; it remains for in-process tests and is owed deletion.
func WithSession(on bool) Option {
	return func(c *config) { c.session = on }
}

// WithAcceptPlain lets this peer's listeners answer a plain open (channel
// DRAFT 3 §4.4 rule 3: accepted only by configuration). Off, a plain open is
// closed with no byte. It changes nothing this peer dials: a dial speaks
// plain only to an address that names it (PlainAddressScheme).
func WithAcceptPlain(on bool) Option {
	return func(c *config) { c.acceptPlain = on }
}

// WithAcceptTLS13 lets this peer's listeners answer a tls13 ClientHello
// (channel DRAFT 3 §4.2), beside ecs. Off, a ClientHello is closed with no
// byte. A dial speaks tls13 only to an address that names it.
func WithAcceptTLS13(on bool) Option {
	return func(c *config) { c.acceptTLS13 = on }
}

// WithIdentity sets the peer's keypair.
func WithIdentity(kp crypto.Keypair) Option {
	return func(c *config) {
		c.keypair = &kp
	}
}

// WithStore sets the peer's content store.
func WithStore(s store.ContentStore) Option {
	return func(c *config) {
		c.store = s
	}
}

// WithLocationIndex sets the peer's location index.
func WithLocationIndex(li store.LocationIndex) Option {
	return func(c *config) {
		c.locationIndex = li
	}
}

// WithListenAddr sets the TCP listen address.
func WithListenAddr(addr string) Option {
	return func(c *config) {
		c.listenAddr = addr
	}
}

// WithKeepaliveConfig sets the §2.3 keepalive parameters for the peer's
// outbound-pool ping loops (EXTENSION-NETWORK §5, Amendment 12 rung 2).
// Unset fields use the spec defaults (interval 30000 ms, timeout 10000 ms,
// max_missed 3 — §12.4 impl-defined; Go ships the documented defaults). The
// §B consumer latency envelope is interval_ms × max_missed + timeout_ms.
func WithKeepaliveConfig(cfg types.KeepaliveConfigData) Option {
	return func(c *config) {
		c.keepaliveCfg = cfg
	}
}

// WithMaxInboundConnections sets the V7 §4.10(c) concurrent-connection
// admission bound: once this many inbound connections are being served, the
// listener refuses further ones by closing them immediately (§4.10(c) permits
// `503 too_many_connections` OR a connection close; the close is chosen
// because the over-bound condition is reached before any request_id exists to
// correlate a coded frame to).
//
// n <= 0 disables self-limiting, which is conformant — §4.10(c) is a SHOULD
// with an explicit carve-out for peers that delegate admission to the layer
// below (systemd socket limits, a reverse proxy, the OS fd limit). Use it when
// something else genuinely owns admission; a bare `entity-peer` delegates to
// nothing, which is why the default is finite.
//
// The default (defaultMaxInboundConns) is a deployment choice, not a spec
// constant — §4.10 is explicit that "values are informative recommended
// defaults, not normative constants" and names none for (c). The contract it
// DOES impose is to enforce a finite declared bound and refuse cleanly while
// continuing to serve.
func WithMaxInboundConnections(n int) Option {
	return func(c *config) {
		c.maxInboundConns = &n
	}
}

// WithHandler registers a custom handler at the given pattern. Multiple
// WithHandler calls preserve order; type registration runs in insertion
// order so cross-extension struct field references resolve correctly.
func WithHandler(pattern string, h handler.Handler) Option {
	return func(c *config) {
		c.handlers = append(c.handlers, handlerEntry{pattern: pattern, h: h})
	}
}

// WithProtocols sets the supported protocol versions.
func WithProtocols(protocols []string) Option {
	return func(c *config) {
		c.protocols = protocols
	}
}

// WithTreeEventBuffer sets the buffer size for the tree events channel.
// Default is 256.
func WithTreeEventBuffer(size int) Option {
	return func(c *config) {
		c.treeEventBuffer = size
	}
}

// WithDebugLog enables debug protocol logging with the given logger.
// When nil (default), no debug output is produced.
func WithDebugLog(l *log.Logger) Option {
	return func(c *config) {
		c.debugLog = l
	}
}

// WithConnectionGrants overrides the default connection grants given to connecting peers.
// Use OpenAccessGrants() for full read/write access during testing.
func WithConnectionGrants(grants []types.GrantEntry) Option {
	return func(c *config) {
		c.connectionGrants = grants
	}
}

// WithGrantResolver sets a dynamic grant resolver that determines connection
// grants based on the remote peer's identity. If the resolver returns nil for
// a peer, the handler falls through to static connectionGrants or defaults.
func WithGrantResolver(r protocol.GrantResolver) Option {
	return func(c *config) {
		c.grantResolver = r
	}
}

// WithOwnerIdentity sets the principal-level owner-cap grantee per V7
// v7.74 Phase 2 §6.9a. The default (when this option is not supplied)
// is the peer's own identity hash — the key-holder is owner by
// construction. Override to a separate identity for multi-key /
// operator-administration models (--operator <id> equivalent).
func WithOwnerIdentity(identityHash hash.Hash) Option {
	return func(c *config) {
		h := identityHash
		c.ownerIdentityHash = &h
	}
}

// WithSeedPolicy declares additional startup-time capability policy
// entries per V7 v7.74 Phase 2 §6.9a. Entries materialize at L0
// alongside the self-owner seed entry at
// system/capability/policy/{Pattern} per v7.64 dual-form discipline.
//
// The self-owner entry is always materialized (see WithOwnerIdentity);
// this option adds operator / admin / reader / default entries on top.
// Existing entries at the bound path (e.g., from a persisted store)
// are NOT clobbered.
func WithSeedPolicy(entries []SeedPolicyEntry) Option {
	return func(c *config) {
		c.seedPolicy = append(c.seedPolicy, entries...)
	}
}

// WithSeedPolicyFromFile reads a JSON seed-policy file and appends its
// entries via WithSeedPolicy. CLI / config sugar that desugars to the
// builder per SDK-OPERATIONS §3.5.
//
// JSON shape — the KEYSTONE CANONICAL §6.9a schema
// (protocol-generator/shared/seed-policy/seed-policy.schema.json), the ONE
// cross-impl format go, rust, and python all read:
//
//	{
//	  "version": 1,
//	  "entries": [
//	    {
//	      "grantee": "abc123...",            // "self" | "default" | 66-char hex | Base58
//	      "grants":  [ { ...§3.6 grant... } ] // lowercase handlers/resources/operations
//	    }
//	  ]
//	}
//
// `self` entries are ignored (the peer-owner cap is materialized from --name).
// A per-identity hex grantee grants ONLY that peer, leaving unknown peers gated
// by the initial-grant policy — the admin-seeded-restrictive posture.
//
// This converged onto the keystone shape in 7887646; the earlier Go-only
// [{pattern,grants,ttl_ms,notes}] array is gone (no dual-read). Locked by
// core/peer/seed_policy_canonical_test.go.
func WithSeedPolicyFromFile(path string) Option {
	return func(c *config) {
		raw, err := os.ReadFile(path)
		if err != nil {
			panic(fmt.Errorf("WithSeedPolicyFromFile: read %s: %w", path, err))
		}
		// The keystone-owned canonical §6.9a seed-policy schema
		// (protocol-generator/shared/seed-policy/seed-policy.schema.json):
		//   {"version":1,"entries":[{"grantee":"<self|default|hex|base58>",
		//                            "grants":[<§3.6 grant-entry>...]}]}
		// Grant entries use the lowercase §3.6 field shape (handlers/resources/
		// operations with include/exclude) — matched by GrantEntry's json tags.
		var doc struct {
			Version int `json:"version"`
			Entries []struct {
				Grantee string             `json:"grantee"`
				Grants  []types.GrantEntry `json:"grants"`
			} `json:"entries"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			panic(fmt.Errorf("WithSeedPolicyFromFile: parse %s: %w", path, err))
		}
		if doc.Version != 1 {
			panic(fmt.Errorf("WithSeedPolicyFromFile: %s: unsupported version %d (schema requires version 1)", path, doc.Version))
		}
		// A grant's `constraints` and `allowances` (keystone seed-policy README
		// §3, `$defs/grant_data`, K-13h-1): an object of string keys whose
		// values are a string, an array of strings, or a boolean, mapped one to
		// one onto the CBOR map a grant entry carries. Anything else, null
		// included, refuses the file, naming the key: never coerced, never
		// dropped. (An absent constraint widens a grant; a null read as absent
		// would widen it silently.)
		var keys struct {
			Entries []struct {
				Grants []map[string]json.RawMessage `json:"grants"`
			} `json:"entries"`
		}
		if err := json.Unmarshal(raw, &keys); err != nil {
			panic(fmt.Errorf("WithSeedPolicyFromFile: parse %s: %w", path, err))
		}
		for i, e := range keys.Entries {
			for j, g := range e.Grants {
				for _, k := range []string{"constraints", "allowances"} {
					v, ok := g[k]
					if !ok {
						continue
					}
					m, err := seedGrantData(v)
					if err != nil {
						panic(fmt.Errorf("WithSeedPolicyFromFile: %s: entries[%d].grants[%d].%s: %w", path, i, j, k, err))
					}
					if k == "constraints" {
						doc.Entries[i].Grants[j].Constraints = m
					} else {
						doc.Entries[i].Grants[j].Allowances = m
					}
				}
			}
		}
		for _, e := range doc.Entries {
			// "self" is the peer-owner capability — materialized eagerly at
			// peer-init from the owner identity (WithOwnerIdentity), not from a
			// file. Skip it so a file entry cannot conflict with the self-owner
			// seed (keystone README §1, the §6.9a.0 minimum).
			if e.Grantee == "self" {
				continue
			}
			c.seedPolicy = append(c.seedPolicy, SeedPolicyEntry{
				Pattern: e.Grantee,
				Grants:  e.Grants,
			})
		}
	}
}

// seedGrantData is keystone's grant_data shape read into the CBOR map a grant
// entry carries: a JSON object of string keys whose values are a string, an
// array of strings (empty allowed), or a boolean. Anything else is an error
// naming the key: null, a number, a nested object, an array holding a
// non-string.
func seedGrantData(v json.RawMessage) (cbor.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(v, &obj); err != nil || obj == nil {
		return nil, fmt.Errorf("must be an object of string keys (keystone grant_data)")
	}
	out := make(map[string]any, len(obj))
	for key, raw := range obj {
		var str string
		var arr []json.RawMessage
		var b bool
		switch {
		case json.Unmarshal(raw, &str) == nil && len(raw) > 0 && raw[0] == '"':
			out[key] = str
		case json.Unmarshal(raw, &b) == nil && (string(raw) == "true" || string(raw) == "false"):
			out[key] = b
		case json.Unmarshal(raw, &arr) == nil && arr != nil:
			strs := make([]string, 0, len(arr))
			for _, el := range arr {
				var s string
				if len(el) == 0 || el[0] != '"' || json.Unmarshal(el, &s) != nil {
					return nil, fmt.Errorf("%q: an array holds only strings (keystone grant_data)", key)
				}
				strs = append(strs, s)
			}
			out[key] = strs
		default:
			return nil, fmt.Errorf("%q: %s is not a string, an array of strings, or a boolean (keystone grant_data; null and numbers are refused)", key, string(raw))
		}
	}
	enc, err := ecf.Encode(out)
	if err != nil {
		return nil, err
	}
	return cbor.RawMessage(enc), nil
}

// WithIdentityBindingChecker installs the EXTENSION-IDENTITY §12.3 / IA23
// cross-cut. Once wired, dispatch verifies (after V7 §5.5 chain validation)
// that incoming caps' grantee peers are bound to recognized identities via
// runtime-peer-attestations cached locally or embedded in the envelope. Nil
// (the default) preserves V7-only behavior.
func WithIdentityBindingChecker(checker protocol.IdentityBindingChecker) Option {
	return func(c *config) {
		c.identityBindingChecker = checker
	}
}

// WithNamedSyncHook registers a named synchronous hook on the
// NotifyingLocationIndex. Hooks run inline during writes, before the async
// channel emit. A non-200 return halts the cascade — remaining hooks are
// skipped. Consumer names appear in 207 partial-result responses.
func WithNamedSyncHook(name string, fn func(store.TreeChangeEvent) *store.ConsumerResult) Option {
	return func(c *config) {
		c.namedSyncHooks = append(c.namedSyncHooks, store.NamedSyncHook{Name: name, Fn: fn})
	}
}

// WithNamedSyncHookPattern is the pattern-filtered variant of WithNamedSyncHook.
// The hook only fires for events whose Path matches pattern (grammar: `*` for
// all, `prefix/*` for prefix match, or exact path — mirrors Python's
// `_pattern_matches`). Non-matching events skip the hook silently; it does
// not participate in the CascadeResult for that event.
//
// Use this when a consumer's responsibility is scoped to a known path family
// (e.g., a query-index that only cares about its own indexed prefix). Moves
// the prefix check from the consumer's fn body into the engine, so the
// registration site declares intent and the engine can skip the call entirely.
func WithNamedSyncHookPattern(name, pattern string, fn func(store.TreeChangeEvent) *store.ConsumerResult) Option {
	return func(c *config) {
		c.namedSyncHooks = append(c.namedSyncHooks, store.NamedSyncHook{Name: name, Pattern: pattern, Fn: fn})
	}
}

// WithPreBindHook registers a hook that runs before a binding commits
// (store.NamedPreBindHook): a keeper that keeps a statement's signature
// before the binding that makes the statement reachable (companion DRAFT 9
// item 6). The function it returns runs once the write has committed or
// failed.
func WithPreBindHook(name string, fn func(store.TreeChangeEvent) (after func())) Option {
	return func(c *config) {
		c.preBindHooks = append(c.preBindHooks, store.NamedPreBindHook{Name: name, Fn: fn})
	}
}

// WithNamedContentHook registers a named synchronous hook on the
// NotifyingContentStore. Hooks run inline during Put when a new entity hash
// enters the store. A non-200 return halts the cascade — remaining hooks are
// skipped. Consumer ordering per SYSTEM-COMPOSITION v1.2 section 2.2:
// persistence at position 0, query content indexes at position 1.
func WithNamedContentHook(name string, fn func(store.ContentStoreEvent) *store.ContentConsumerResult) Option {
	return func(c *config) {
		c.namedContentHooks = append(c.namedContentHooks, store.NamedContentHook{Name: name, Fn: fn})
	}
}

// WithBindingHook registers a parallel observation hook for binding events
// (location-index mutations) per GUIDE-INSPECTABILITY v1.1 §2.1 #2. This is
// an observe-only alias for WithNamedSyncHook: the signature drops the
// *ConsumerResult return so the hook cannot accidentally halt the cascade —
// which is the right shape for inspect consumers that just want to observe.
//
// Use WithNamedSyncHook directly if your hook participates in the cascade
// pipeline (query index, history recorder, root tracker, etc.) and may
// legitimately halt with a non-200 result. Use this alias for pure
// observation (BindingStream / inspect tooling) where halting is a bug.
//
// Same fire site, same TreeChangeEvent fact-tuple: (Path, PeerID, Hash,
// PreviousHash, ChangeType ∈ {Created, Modified, Deleted}, Context.CascadeDepth).
// Maps to v1.1 §2.1 #2's (path, kind, hash, prior_hash, timestamp, cascade_depth?).
// Timestamp is observer-stamped on receipt (same as ContentStream).
func WithBindingHook(name string, fn func(store.TreeChangeEvent)) Option {
	return WithNamedSyncHook(name, func(evt store.TreeChangeEvent) *store.ConsumerResult {
		fn(evt)
		return nil
	})
}

// WithBindingHookPattern is the pattern-filtered variant of WithBindingHook.
// Same grammar as WithNamedSyncHookPattern; same observe-only semantics as
// WithBindingHook (hook cannot halt the cascade).
func WithBindingHookPattern(name, pattern string, fn func(store.TreeChangeEvent)) Option {
	return WithNamedSyncHookPattern(name, pattern, func(evt store.TreeChangeEvent) *store.ConsumerResult {
		fn(evt)
		return nil
	})
}

// WithWireHook registers a parallel observation hook at the wire I/O
// boundary per GUIDE-INSPECTABILITY v1.1 §2.1 #7. Fires once per envelope
// crossing the network boundary — post-decode for inbound (so the hook
// sees both the raw frame bytes and the decoded root type / request_id),
// post-write for outbound (after the frame is committed to the socket).
//
// Security note: the FrameBytes field carries the full CBOR envelope as
// it traveled on the wire, including capability tokens, signatures, and
// payload entities. A wire recorder hooked here observes raw authority
// material; operator policy on recording-sink access is load-bearing per
// the security addendum to the v1.1 review.
//
// Hook fires on the wire hot path. Snapshot the fields you need (copying
// FrameBytes if you need to retain it) and return. Sync; runs inside the
// connection's read goroutine for inbound or under writeMu for outbound.
func WithWireHook(name string, fn WireEventFn) Option {
	return func(c *config) {
		c.wireHooks = append(c.wireHooks, NamedWireHook{Name: name, Fn: fn})
	}
}

// WithDispatchHook registers a parallel observation hook at the
// dispatcher↔handler boundary per GUIDE-INSPECTABILITY v1.1 §2.1 #3. The
// hook fires twice per dispatch: once at entry (before the handler body
// runs) and once at exit (after it returns, before the response envelope is
// built). Fires for both wire-entry dispatches and handler-from-handler
// local dispatches.
//
// Observation-only: the hook fn receives the event by value and cannot
// influence the dispatch flow. Do NOT spawn entity writes from inside the
// hook — that would recurse through content/binding hooks and risk cascade
// blowup. Out-of-band sinks (ring buffer, channel, log) are the right
// pattern per v1.1 §4.1.
//
// Hooks fire on the dispatch hot path. Snapshot the fields you need and
// return; do NOT retain references to the event or its hash-typed fields'
// underlying entities. To inspect the response body, read it from the
// content store via the ResponseHash.
//
// Handshake-path dispatches (the AUTHENTICATE / CONNECT flow before the
// connection state is established) do NOT fire this hook — those aren't
// handler-body invocations in the cross-impl-comparable sense (synthesis
// §3.4 / Python P4 baseline). The wire hook surface (when added) covers
// handshake observation.
func WithDispatchHook(name string, fn handler.DispatchEventFn) Option {
	return func(c *config) {
		c.dispatchHooks = append(c.dispatchHooks, handler.NamedDispatchHook{Name: name, Fn: fn})
	}
}

// WithSessionHelloIncluded adds what fn returns to this peer's session hello's
// `included` (protocol.ConnectHandler.HelloIncluded). It exists for the
// conformance harness, which plants a second candidate identity beside the
// honest one to see which the initiator keeps (§4.7, post-0.8.3.29 F170).
func WithSessionHelloIncluded(fn func(proof entity.Entity) []entity.Entity) Option {
	return func(c *config) { c.helloIncluded = fn }
}

// WithTreeEventSink registers an additional consumer of tree change events.
// Events are copied to all registered sinks via fan-out. Use for extensions
// that consume the emit pathway (subscription, history, compute, etc.).
//
// **Contract**: the caller MUST drain `sink` (or close the peer to release
// the fan-out goroutine). The fan-out send is NON-blocking, per sink
// (fanOut): a sink whose buffer is full LOSES the event, counted in
// FanOutStats and logged only under the debug log, and nothing replays it.
// So size the sink for the largest burst its consumer must not miss: one
// tree write is often two or more events (the path and its history head),
// and a REVISION pull binds every file it brings in one burst. A consumer
// that cannot tolerate a loss must also have a way to recover from one.
func WithTreeEventSink(sink chan<- store.TreeChangeEvent) Option {
	return WithTreeEventSinkReportingLoss(sink, nil)
}

// WithTreeEventSinkReportingLoss is WithTreeEventSink for a consumer that
// recovers from a loss: onLoss runs each time an event this sink would have
// received is lost, whether its own buffer was full (fanOut) or the head of
// the pipeline was (the notifying index's emit). It runs on the emitting
// goroutine, inside a tree write, so it MUST NOT block and MUST NOT write to
// the store: set a flag and wake the consumer. HOST-FILESYSTEM Am. 14 A14-2:
// a consumer that cannot show it received every tree change reconciles from
// state, and a drop is detected.
func WithTreeEventSinkReportingLoss(sink chan<- store.TreeChangeEvent, onLoss func()) Option {
	return func(c *config) {
		c.treeEventSinks = append(c.treeEventSinks, sink)
		c.treeEventSinkLoss = append(c.treeEventSinkLoss, onLoss)
	}
}

// WithMaxCascadeDepth overrides the system cascade-depth refusal threshold
// (store.DefaultMaxCascadeDepth, 32). A write whose effective cascade depth
// reaches this value is refused — the binding does not commit. This is the
// bound that terminates a cross-peer subscription cycle (writes propagating
// A→B→C→D→A) before it runs unbounded. Mainly useful for tests that want a
// tight, deterministic loop guard and for operators tuning a topology with
// known sync-chain depth.
func WithMaxCascadeDepth(depth uint64) Option {
	return func(c *config) {
		c.maxCascadeDepth = &depth
	}
}

// WithRootTracker attaches an incremental trie-root tracker to the tree
// handler so snapshot operations over tracked prefixes return the maintained
// root without rebuilding (EXTENSION-TREE v3.8 §3.4). The tracker must also
// be registered as a sync hook via WithNamedSyncHook and wired with the
// peer's location index after construction.
func WithRootTracker(t *tree.RootTracker) Option {
	return func(c *config) {
		c.rootTracker = t
	}
}

// WithContextField registers an extension-contributed context field
// (SYSTEM-COMPOSITION section 1.5). Fields are validated during peer
// construction — core field name conflicts and duplicates are rejected.
func WithContextField(reg store.ContextFieldRegistration) Option {
	return func(c *config) {
		c.contextFields = append(c.contextFields, reg)
	}
}

// WithCloseFunc registers a function called during Peer.Close().
// Used by extensions to clean up resources (cancel engine contexts, etc.).
func WithCloseFunc(fn func()) Option {
	return func(c *config) {
		c.closeFuncs = append(c.closeFuncs, fn)
	}
}

// WithFinalCloseFunc registers fn to run last in Close: after every close func,
// the async-dispatch pool's join, and every connection's teardown. It is where
// the store closes. A store closed as an ordinary close func closes under the
// pool's in-flight jobs and under whatever a later close func still stops
// (W-25c-4: a second open of the same sqlite file then answers SQLITE_BUSY).
func WithFinalCloseFunc(fn func()) Option {
	return func(c *config) {
		c.finalCloseFuncs = append(c.finalCloseFuncs, fn)
	}
}

// WithRemotePeer registers a remote peer's transport address at construction
// time. The address is stored in the tree at system/peer/transport/{peer_id_hex}/primary
// per EXTENSION-NETWORK §6.5.1a. Connections are established lazily on first use.
func WithRemotePeer(peerID crypto.PeerID, addr string) Option {
	return func(c *config) {
		c.remotes = append(c.remotes, remoteEntry{peerID: peerID, addr: addr})
	}
}

// OpenAccessGrants returns grants that give full access to all handlers,
// resources, and operations. Use for development/testing only.
//
// Includes a separate query grant entry with explicit constraints and
// allowances per PROPOSAL-CAPABILITY-GRANT-ALLOWANCES (v7.14) so both
// the constraint and allowance pathways are exercised in open-access mode.
// Constraints: wildcard type_scope. Allowances: content_store scope with
// content_store_types (companion DRAFT 3 §1.2: the types a content-store
// query returns without a path are an allowance), reached only by naming
// `scope: "content_store"` (QUERY 1.13): a query naming no scope is a tree
// query here, as under any grant.
func OpenAccessGrants() []types.GrantEntry {
	// General wildcard grant — covers all handlers/ops/resources/peers.
	// Resources include both "*" (canonicalizes to /{local}/* — local
	// namespace) and "/*/*" (cross-peer wildcard — any peer's subtree). The
	// cross-peer pattern is required for test scenarios that pre-bind
	// signatures into auxiliary signers' namespaces (per EXTENSION-IDENTITY
	// §8 V7 invariant pointer pattern: /{signer_peer_id}/system/signature/...).
	//
	// Peers is an EXPLICIT wildcard. Under 0.8.2.19 E1 the peers dimension
	// (Dimension 4) is checked on outbound sub-dispatch, and an ABSENT peers
	// field defaults to {include:[local]} — so leaving it off silently made
	// this development "open access" grant local-only for cross-peer dispatch,
	// which is not open access. A declared wildcard must be wildcard in every
	// dimension or it lies (workbench-go AP63: an "open access" fixture that
	// stops covering a dimension deletes that dimension from every suite that
	// uses it, and each keeps passing on everything else).
	general := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"*", "/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Peers:      &types.CapabilityScope{Include: []string{"*"}},
	}

	// Query-specific grant — exercises both constraint and allowance pathways.
	queryConstraintData := types.QueryConstraintsData{
		TypeScope: &types.CapabilityScope{Include: []string{"*"}},
	}
	constraintRaw, err := ecf.Encode(queryConstraintData)
	if err != nil {
		return []types.GrantEntry{general}
	}

	queryAllowanceData := types.QueryAllowancesData{
		Scope:             "content_store",
		ContentStoreTypes: &types.CapabilityScope{Include: []string{"*"}},
	}
	allowanceRaw, err := ecf.Encode(queryAllowanceData)
	if err != nil {
		return []types.GrantEntry{general}
	}

	queryGrant := types.GrantEntry{
		Handlers:    types.CapabilityScope{Include: []string{"system/query"}},
		Resources:   types.CapabilityScope{Include: []string{"*"}},
		Operations:  types.CapabilityScope{Include: []string{"find", "count"}},
		Constraints: cbor.RawMessage(constraintRaw),
		Allowances:  cbor.RawMessage(allowanceRaw),
	}

	// Query grant first — more specific, will match query requests before
	// the general wildcard. CheckPermission returns first matching entry.
	return []types.GrantEntry{queryGrant, general}
}

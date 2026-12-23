// Command entity-peer runs an Entity Core V7 peer server.
//
// It wires the core protocol library with every ext handler and serves EXECUTE
// traffic over TCP, with optional HTTP-live, WebSocket, and HTTP-poll serving
// listeners. This is the reference peer the conformance suite and the
// cross-implementation interop drives run against. See CLAUDE.md for the flag
// reference; flags like --files, --http-poll-addr, and --publish-root gate
// specific validate-peer categories.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"strconv"

	"go.entitychurch.org/entity-core-go/cmd/internal/config"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	extcapability "go.entitychurch.org/entity-core-go/ext/capability"
	"go.entitychurch.org/entity-core-go/ext/clock"
	"go.entitychurch.org/entity-core-go/ext/compute"
	"go.entitychurch.org/entity-core-go/ext/conformance"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/continuation"
	"go.entitychurch.org/entity-core-go/ext/discovery"
	discoverymdns "go.entitychurch.org/entity-core-go/ext/discovery/mdns"
	"go.entitychurch.org/entity-core-go/ext/handlers"
	"go.entitychurch.org/entity-core-go/ext/history"
	"go.entitychurch.org/entity-core-go/ext/hostfilesystem"
	"go.entitychurch.org/entity-core-go/ext/hostprocess"
	"go.entitychurch.org/entity-core-go/ext/httplive"
	"go.entitychurch.org/entity-core-go/ext/identity"
	"go.entitychurch.org/entity-core-go/ext/inbox"
	extnetwork "go.entitychurch.org/entity-core-go/ext/network"
	"go.entitychurch.org/entity-core-go/ext/publishedroot"
	"go.entitychurch.org/entity-core-go/ext/query"
	"go.entitychurch.org/entity-core-go/ext/quorum"
	"go.entitychurch.org/entity-core-go/ext/registry"
	"go.entitychurch.org/entity-core-go/ext/registry/localname"
	"go.entitychurch.org/entity-core-go/ext/registry/peerissued"
	"go.entitychurch.org/entity-core-go/ext/relay"
	relaypeer "go.entitychurch.org/entity-core-go/ext/relay/peerwiring"
	"go.entitychurch.org/entity-core-go/ext/revision"
	"go.entitychurch.org/entity-core-go/ext/role"
	"go.entitychurch.org/entity-core-go/ext/signaling"
	signalingnode "go.entitychurch.org/entity-core-go/ext/signaling/node"
	storagesubstitutehttp "go.entitychurch.org/entity-core-go/ext/storagesubstitutehttp"
	storagesubstitutesources "go.entitychurch.org/entity-core-go/ext/storagesubstitutesources"
	"go.entitychurch.org/entity-core-go/ext/subscription"
	typeext "go.entitychurch.org/entity-core-go/ext/type"
	constrainth "go.entitychurch.org/entity-core-go/ext/type/constraint"

	"github.com/fxamacker/cbor/v2"
)

// filesEventBuffer is the host-filesystem reverse write's tree-event sink.
const filesEventBuffer = 16384

func main() {
	name := flag.String("name", "", "peer name from ~/.entity/peers/{name}/ (persistent identity + grants)")
	addr := flag.String("addr", "", "TCP listen address (overrides config.toml)")
	debug := flag.Bool("debug", false, "enable debug protocol logging")
	acceptTLS13 := flag.Bool("accept-tls13", true, "answer a tls13 ClientHello on this peer's listeners (channel DRAFT 3 §4.2: TLS 1.3, X25519MLKEM768 only, ALPN entity-core/1, binding value = the RFC 9266 exporter). A secure binding, served beside ecs by default; false closes a ClientHello with no byte. A dial speaks tls13 only to an address that names it (tls13://host:port).")
	hostProcess := flag.Bool("host-process", false, "install EXTENSION-HOST-PROCESS at host/process: this peer starts programs, as the account it runs as, for a caller whose grant names host/process and the program literally. That is remote code execution for every such grant, and a shell is this peer's whole authority (its key is readable by the account). Off by default; installing is the owner's act")
	var hostProcessGrants stringsFlag
	var hostFilesystemGrants stringsFlag
	var filesExclude stringsFlag
	flag.Var(&filesExclude, "files-exclude", "EXTENSION-HOST-FILESYSTEM §8.4: keep a path (it holds a /) or a name pattern (`.ssh`, `*.pem`) out of every root: refused, never listed, never watched. Repeatable")
	filesExcludeOwnState := flag.Bool("files-exclude-own-state", true, "EXTENSION-HOST-FILESYSTEM §8.4: put this peer's own state (~/.entity and its store) on the exclusion list. On by default; =false serves it through any root that contains it")
	flag.Var(&hostFilesystemGrants, "host-filesystem-grant", "grant one peer EXTENSION-HOST-FILESYSTEM on this peer, as <PEER_ID>=<ROOT>[,<ROOT>…]: every operation over each named root. Repeatable. A §6.9a seed entry for that peer, merged with any -host-process-grant for it")
	flag.Var(&hostProcessGrants, "host-process-grant", "grant one peer EXTENSION-HOST-PROCESS on this peer, as <PEER_ID>=<PROGRAM>[,<PROGRAM>…][:terminal]: every operation over that peer's own processes, the programs by absolute path (13.3 allowances.programs), :terminal to let spawn open one and to read the grantee's own terminals (get and subscribe over host/process/<PEER_ID>/* and host/process-output/<PEER_ID>/*, one entry per handler; Am. 8 19.4). Repeatable; requires -host-process. A §6.9a seed entry for that peer, so it reaches the caller in the connection grant this peer signs at the handshake; as any seed entry it is written only where none is bound. The same flag as rust's --host-process-grant")
	acceptPlain := flag.Bool("accept-plain", false, "answer a plain open on this peer's listeners (channel DRAFT 3 §4.4): the session with NO confidentiality — paths, operations and identities cross in the clear; identity, declarations, authority and requests stay signed. Off, a plain open is closed with no byte. ecs, the floor, is always served. A dial speaks plain only to an address that names it (plain://host:port).")
	openAccess := flag.Bool("open-access", false, "[DEPRECATED in v7.74; removed in v7.75] grant full access to connecting peers (degenerate seed policy default → *). Migrate to --seed-policy / WithSeedPolicy.")
	seedPolicyFile := flag.String("seed-policy-file", "", "path to a seed-policy JSON file in the KEYSTONE CANONICAL format ({\"version\":1,\"entries\":[{\"grantee\":\"<self|default|hex|base58>\",\"grants\":[<§3.6 grant>...]}]}) — protocol-generator/shared/seed-policy/seed-policy.schema.json, per V7 v7.74 §6.9a; the v7.75 replacement for --open-access. Seeds system/capability/policy/{grantee} entries at L0. A per-identity hex grantee grants ONLY that peer, so unknown peers stay gated by the initial-grant policy — the posture a recognize-on-attest gating check needs. `self` entries are ignored (the peer-owner cap is materialized from --name).")
	readyFile := flag.String("ready-file", "", "write JSON {addr, peer_id} to this file when ready")
	filesEventBufferFlag := flag.Int("files-event-buffer", filesEventBuffer, "EXTENSION-HOST-FILESYSTEM: the reverse write's tree-event buffer. A full buffer loses events, the loss is detected and the roots are reconciled from state (Am. 14 A14-2); a small value forces that, for HFS-26")
	filesEventDropModified := flag.Int("files-event-drop-modified", 0, "TEST FAULT INJECTION (HFS-26): the reverse write loses the first N events that modify a file under a root, reported as a loss as the core reports one; 0 drops none")
	filesRoot := flag.String("files", "", "EXTENSION-HOST-FILESYSTEM: expose a directory as root `name` (format: name:/path); its tree prefix is host/filesystem/{name}/. A grant naming host/filesystem literally is still needed to reach it (-host-filesystem-grant)")
	publishDescriptors := flag.Bool("publish-descriptors", false, "DOMAIN-LOCAL-FILES v1.3 §10.5 V3: when set, the --files root is configured with publish_descriptors=true so file reads write `system/content/descriptor/{hash}` entities into the local tree. Arms local_files.v3_descriptor_publish_exercised.")
	historyFlag := flag.String("history", "", "enable history recording (format: pattern[:max_depth], e.g. \"*:1000\" or \"project/*\")")
	clockTickMs := flag.Uint64("clock-tick-ms", 0, "enable periodic clock tick emission every N ms (EXTENSION-CLOCK §2.5 tick_interval; 0 = disabled, the spec default). Writes system/clock/tick/latest, which subscribers watch via system/clock/tick/*")
	storage := flag.String("storage", "memory", "storage backend: memory (default) or sqlite")
	storagePath := flag.String("storage-path", "", "sqlite database path (default ~/.entity/peers/{name}/peer.db when --name is set)")
	substituteAllowHTTP := flag.Bool("substitute-allow-http", false, "allow http:// (not just https://) URLs in the storage-substitute chain (insecure; testing only)")
	httpAddr := flag.String("http-addr", "", "additional HTTP listen address (e.g. :9003); empty disables. Live http POST is fenced: every POST is answered 501 unsupported_operation (core §4.0; NETWORK §6.5.2c gives it no handshake), and no live http profile is advertised. Mount http-poll on it with --http-poll-mount-on-live")
	httpPath := flag.String("http-path", "/entity", "URL path the HTTP-live listener accepts POSTs at (when --http-addr set)")
	wsAddr := flag.String("ws-addr", "", "additional WebSocket-live listen address (e.g. :9004); empty disables. Each binary WS message carries one length-prefixed ECF envelope per NETWORK §6.5.2b + §6.5.2c L864.")
	wsPath := flag.String("ws-path", "/ws", "URL path the WebSocket listener accepts upgrades at (when --ws-addr set)")
	kaIntervalMs := flag.Uint64("keepalive-interval-ms", 0, "EXTENSION-NETWORK §2.3 keepalive interval_ms for the §5.4 outbound ping loops (0 = spec default 30000). Short values (e.g. 1500) make the suspect→disconnected escalation observable in seconds — pair with validate-peer -keepalive-envelope-ms for the liveness harness.")
	kaTimeoutMs := flag.Uint64("keepalive-timeout-ms", 0, "EXTENSION-NETWORK §2.3 keepalive timeout_ms per ping (0 = spec default 10000)")
	kaMaxMissed := flag.Uint64("keepalive-max-missed", 0, "EXTENSION-NETWORK §2.3 consecutive misses before the disconnected/keepalive-miss demotion (0 = spec default 3)")
	// Chunk E serving-mode flags. impl plan §3.
	httpPollAddr := flag.String("http-poll-addr", "", "Chunk E: isolated HTTP poll listener address (e.g. :9201); GET /content/{hex(H)}. Mutually exclusive with --http-poll-mount-on-live.")
	httpPollMountOnLive := flag.Bool("http-poll-mount-on-live", false, "Chunk E: mount poll routes on the live HTTP listener (Posture 2). Requires --http-addr. Mutually exclusive with --http-poll-addr.")
	httpPollPrefix := flag.String("http-poll-prefix", "/poll", "Chunk E: URL prefix for poll routes when mounted on live listener (default /poll); ignored on isolated port.")
	serveNamespace := flag.String("serve-namespace", "", "Chunk E: content-namespace scope (e.g. system/content/public). Serves H iff bound at NAMESPACE/{hex(H)} in tree. Mutually exclusive with --serve-scope-whole-store / --serve-closure-root.")
	serveWholeStore := flag.Bool("serve-scope-whole-store", false, "Chunk E: DEBUG OPT-IN — serve every H in local content-store. Operator owns T2/T3 consequence (ruling §1.3). Logs startup warning.")
	serveClosureRoot := flag.Bool("serve-closure-root", false, "EXTENSION-NETWORK §6.5.6 Amendment 10: scope served set to the transitive trie-node closure reachable from the local peer's current system/peer/published-root. Pairs with --publish-root so a consumer's signed-root hash-chain walk does not 404 on a CHAMP interior node. Mutually exclusive with --serve-namespace / --serve-scope-whole-store.")
	serveCapScope := flag.String("serve-cap-scope", "", "EXTENSION-NETWORK Amendment 5 §5A: serve under a CapTokenScope minted from INCLUDE[,INCLUDE...][:EXCLUDE[,EXCLUDE...]] resource patterns (get on system/tree + system/content), evaluated by the SAME capability.CheckPathPermission the live-EXECUTE surface uses. Bare patterns canonicalize against this peer (self-granted serve_scope). Mutually exclusive with the other --serve-* scopes.")
	keyType := flag.String("key-type", "ed25519", "ephemeral keypair algorithm: ed25519 (default) | ed448. Ignored when --name selects a persistent identity (algorithm comes from the on-disk PEM header).")
	hashType := flag.String("hash-type", "sha256", "content_hash_format used for entities this peer authors: sha256 (default, 0x00) | sha384 (0x01). Received entities verify under their claimed algorithm regardless (v7.67 §2.3 format-code interpretation).")
	validate := flag.Bool("validate", false, "enable GUIDE-CONFORMANCE §7a test handlers (system/validate/echo + system/validate/dispatch-outbound) for validate-peer probing. OFF by default — these handlers expose §6.13(a)/§6.13(b) for black-box wire attestation and MUST NOT be on in production (dispatch-outbound originates outbound).")
	signalingNode := flag.Bool("signaling-node", false, "EXTENSION-SIGNALING §4/§5: serve the system/signaling rendezvous node (offer/collect/advertise) — the opaque per-key blob store for NAT-introduction and the §7 punch. OFF by default; the caller's grant must cover system/signaling:{offer,collect,advertise} (use --open-access or a seed policy). Endpoint advertised is --addr.")
	reflectionEndpoints := flag.String("reflection-endpoint", "", "EXTENSION-SIGNALING §4.5.1 (v1.1): comma-separated RFC 7064 STUN URI(s) (stun:host[:port] / stuns:host[:port], non-hierarchical — no //) for this node's OWN §9.3 reflection listener(s), published in `advertise`'s top-level reflection_endpoints. Set ONLY if this deployment actually serves §9.3 reflection (co-located reflector per GUIDE-REFERENCE-DEPLOYMENT). Requires --signaling-node. Empty (default) advertises no reflection. Each URI is validated at startup and emitted verbatim — a browser hands them to RTCIceServer.urls as-is.")
	publishRoot := flag.Bool("publish-root", false, "PROPOSAL-PEER-MANIFEST-STATIC-HANDSHAKE §4 (LOCKED): on every tree-root change, mint a signed system/peer/published-root pointer at system/peer/published-root/{peer_id_hex}, bind its signature at the invariant-pointer, and serve it as MANIFEST_GET's body via the http-poll listener. Requires a serving-mode posture (--http-poll-addr or --http-poll-mount-on-live) to be reachable on the wire; produces the entity unconditionally so other consumers can read it from the local tree.")
	publishPrefix := flag.String("publish-prefix", publishedroot.PrefixForLocalPeer, "EXTENSION-TREE §3.3a: the subtree --publish-root commits to, and the `prefix` the published root declares. Keys in the published trie are relative to this, and the served closure covers only what is under it. The prefix is an upper BOUND on scope, NOT a completeness claim (§3.3a): a publisher MAY declare a broad prefix and publish only a subset under it, and a consumer MUST NOT read the prefix as \"every binding under it is present\". Narrowing the prefix (the common deployment) narrows what CAN be published; it is not the mechanism for choosing WHICH bindings are — that is the caller's binding set (tree.BuildTrie). Three admissible shapes (§3.3): a peer-relative subtree (\"system/\", the default; \"system/content/\" to publish only shareable content), the peer-qualified \"/{peer_id}/\" (this peer's whole namespace), or \"/\" (the universal tree — every peer-id this peer holds). MUST end with \"/\". Entity content hashes are path-independent, so narrowing the prefix changes which entities are reachable, never their hashes; the trie ROOT does change, because keys are relative to the prefix.")
	discoveryAnnounce := flag.String("discovery-announce", "", "EXTENSION-DISCOVERY §3: announce self on the mDNS backend (`_entity-core._udp.local.`). Value is the transport profile_ref to advertise (the {profile-id} under system/peer/transport/{peer}/...). Empty disables. Requires --addr (TCP profile) or --http-addr (HTTP-live profile) to provide a reachable port.")
	inboxRelayRegistry := flag.String("inbox-relay-registry", "", "EXTENSION-RELAY §3.5 REGISTRY-served inbox-relay decl chain: comma-separated peer-ids to consult (in order) before the local-tree fallback. Each registry peer must have a published transport profile in this peer's tree so the remote tree:get can dial. Empty disables (local-tree only).")
	relayStoreRetentionMs := flag.Uint64("relay-store-retention-ms", 0, "EXTENSION-RELAY §8.1 (v1.3) — Mode-S retention CEILING in milliseconds. A :put whose store-entry.expires_at exceeds now+ceiling (or is null) is CLAMPED to the ceiling, never refused. 0 = no ceiling (hold to the entry's own expires_at). When set, also advertise it as limits.max_retention_ms (§4.1).")
	relayMaxStorageBytes := flag.Uint64("relay-max-storage-bytes", 0, "EXTENSION-RELAY §8.2 (v1.3) — Mode-S relay-wide store bound in bytes. A :put that would push the live total over the bound is REFUSED with storage_full/507; the relay MUST NOT evict an accepted entry to make room. 0 = unbounded. When set, also advertise it as limits.max_storage_bytes (§4.1). This is the operator knob the storage-full conformance row requires.")
	peerIssuedRegistry := flag.String("peer-issued-registry", "", "PROPOSAL-PEER-ISSUED-REGISTRY-BACKEND §2 — pin one or more peer-issued registries (comma-separated, each `peer_id@tree_url_prefix`). The peer-id MUST be identity-multihash form (ed25519) so the receiver can derive the registry's pinned key. URL prefix is the http-poll TreeURLPrefix the registry serves at; allow http:// requires --substitute-allow-http. Empty disables (no peer-issued backend registered). The substrate IS opt-in / default-off per handoff §1.1 — a common peer's footprint is unchanged.")
	issuerPolicyMode := flag.String("issuer-policy-mode", "", "EXTENSION-REGISTRY §6a.9 — run this peer as a peer-issued live registry. Value selects the issuer-policy mode: `open` (any layer-1-valid request is signed; first-come-first-serve), `allowlist` (requires --issuer-policy-allowlist), `manual` (requests queue as pending_review). Empty disables — the register-request handler is not wired and publishers must use the curated `registry-issue-binding` CLI. `domain-control` is rejected (deferred per §6a.10).")
	issuerPolicyAllowlist := flag.String("issuer-policy-allowlist", "", "EXTENSION-REGISTRY §6a.9.1 — comma-separated target_peer_ids permitted to register when --issuer-policy-mode=allowlist. Ignored in other modes.")
	issuerPolicyNameConstraints := flag.String("issuer-policy-name-constraints", "", "EXTENSION-REGISTRY §6a.9.1 — POSIX glob narrowing which names this registry will issue (e.g. \"*.lab\"). Empty = no constraint.")
	issuerPolicyDefaultTTL := flag.Duration("issuer-policy-default-ttl", 0, "EXTENSION-REGISTRY §6a.9.1 — TTL the registry signs when register-request omits requested_ttl. REQUIRED for a live registry post-CAP-D11 (a null default_ttl can only mint unresolvable bindings); MUST NOT exceed --issuer-policy-max-ttl (§6a.9, v1.11).")
	issuerPolicyMaxTTL := flag.Duration("issuer-policy-max-ttl", 0, "EXTENSION-REGISTRY §6a.9 (v1.11) — issuer-side TTL ceiling. REQUIRED for a live registry: a resolved binding ttl above it is CLAMPED (not refused). This is operator hygiene; the load-bearing ceiling is the RESOLVER's own clamp (§6a.4). Zero disables the seed of a live policy — set it whenever --issuer-policy-mode is non-empty.")
	flag.Parse()

	// Wire --hash-type into the process-global authoring default before
	// any entity construction happens (peer startup mints identity / clock
	// state under whatever default is set here).
	switch *hashType {
	case "sha256":
		entity.SetDefaultHashAlgorithm(hash.AlgorithmSHA256)
	case "sha384":
		entity.SetDefaultHashAlgorithm(hash.AlgorithmSHA384)
	default:
		log.Fatalf("--hash-type: unsupported algorithm %q (supported: sha256, sha384)", *hashType)
	}

	// Validate Chunk E flag combinations per impl plan §3 before
	// constructing the peer.
	pollEnabled, pollErr := validateChunkEFlags(*httpAddr, *httpPollAddr, *httpPollMountOnLive, *serveNamespace, *serveWholeStore, *serveClosureRoot, *serveCapScope)
	if pollErr != nil {
		log.Fatalf("serving-mode flags: %v", pollErr)
	}

	var opts []peer.Option
	var staticResolver protocol.GrantResolver

	if *name != "" {
		namedOpts, listenAddr, sr := loadNamedPeer(*name)
		opts = append(opts, namedOpts...)
		staticResolver = sr
		// Use config.toml listen_addr as default, --addr overrides.
		if *addr == "" {
			*addr = listenAddr
		}
	}

	// Ephemeral mode: generate keypair if no --name given. --key-type picks
	// the algorithm (v7.67 §3 crypto-agility).
	if *name == "" {
		ktByte, ok := crypto.KeyTypeByte(*keyType)
		if !ok {
			log.Fatalf("--key-type: unsupported algorithm %q (supported: ed25519, ed448)", *keyType)
		}
		kp, err := crypto.GenerateForKeyType(ktByte)
		if err != nil {
			log.Fatalf("generate keypair (%s): %v", *keyType, err)
		}
		opts = append(opts, peer.WithIdentity(kp))
	}

	if *addr == "" {
		*addr = ":9002"
	}

	var cs store.ContentStore
	var li store.LocationIndex
	var sqliteStore *store.SqliteStore

	switch *storage {
	case "", "memory":
		cs = store.NewMemoryContentStore()
		li = store.NewMemoryLocationIndex()
	case "sqlite":
		path := *storagePath
		if path == "" {
			if *name == "" {
				log.Fatalf("--storage=sqlite requires --storage-path or --name")
			}
			home, err := os.UserHomeDir()
			if err != nil {
				log.Fatalf("home dir: %v", err)
			}
			peerDir := home + "/.entity/peers/" + *name
			if err := os.MkdirAll(peerDir, 0700); err != nil {
				log.Fatalf("mkdir %s: %v", peerDir, err)
			}
			path = peerDir + "/peer.db"
		}
		s, err := store.NewSqliteStore(path)
		if err != nil {
			log.Fatalf("open sqlite at %s: %v", path, err)
		}
		sqliteStore = s
		cs = s.ContentStore()
		li = s.LocationIndex()
		log.Printf("Storage: sqlite at %s", path)
	default:
		log.Fatalf("unknown --storage %q (supported: memory, sqlite)", *storage)
	}

	var debugLog *log.Logger
	if *debug {
		debugLog = log.New(os.Stderr, "[debug] ", log.Ltime|log.Lmicroseconds)
	}

	opts = append(opts,
		peer.WithListenAddr(*addr),
		peer.WithStore(cs),
		peer.WithLocationIndex(li),
	)

	if debugLog != nil {
		opts = append(opts, peer.WithDebugLog(debugLog))
	}
	// Every TCP and WebSocket connection runs the session (operator,
	// 2026-10-13). Its binding is ecs unless the dial's address names
	// another; a listener serves ecs and tls13, and plain only when its
	// operator enabled it (§4.4).
	opts = append(opts, peer.WithSession(true), peer.WithAcceptPlain(*acceptPlain), peer.WithAcceptTLS13(*acceptTLS13))
	if *acceptPlain {
		log.Printf("WARNING: --accept-plain: this peer also answers plain, the session with no confidentiality (channel DRAFT 3 §4.4)")
	}
	if *openAccess {
		opts = append(opts, peer.WithConnectionGrants(peer.OpenAccessGrants()))
		log.Printf("WARNING: --open-access is DEPRECATED in v7.74 (V7 Phase 2 §6.9a / §3.7) and will be REMOVED in v7.75. Migrate to a declared seed policy (peer.WithSeedPolicy / peer.WithSeedPolicyFromFile). The flag is the degenerate seed policy default → *.")
	}
	if *seedPolicyFile != "" {
		opts = append(opts, peer.WithSeedPolicyFromFile(*seedPolicyFile))
	}
	if len(hostProcessGrants) > 0 && !*hostProcess {
		log.Fatalf("-host-process-grant requires -host-process (the grant names a handler this peer would not serve)")
	}
	if len(hostProcessGrants)+len(hostFilesystemGrants) > 0 {
		seeds, err := hostBridgeSeeds(hostProcessGrants, hostFilesystemGrants)
		if err != nil {
			log.Fatalf("%v", err)
		}
		opts = append(opts, peer.WithSeedPolicy(seeds))
	}

	// Wire query extension: index maintainer + sync hook + handler.
	queryMaintainer := query.NewIndexMaintainer(cs)
	queryHandler := query.NewHandler(
		queryMaintainer.TypeIndex(),
		queryMaintainer.ReverseHashIndex(),
		queryMaintainer.PathLinkIndex(),
		cs,
	)

	// Wire system extensions: clock + inbox + continuation + subscription + query.
	clockH := clock.NewHandler()

	// system/network handler (EXTENSION-NETWORK §3–§4, Amendment 12 rung 3):
	// the maintain-peer reconnect lifecycle over the ambient liveness floor.
	// Bound to the peer after construction (needs keypair + dispatcher).
	networkH := extnetwork.NewHandler()
	if debugLog != nil {
		networkH.SetDebugLog(debugLog)
	}

	engine := subscription.NewEngine(cs, li, debugLog)
	engineCtx, cancelEngine := context.WithCancel(context.Background())

	// Wire history extension: recorder (sync hook) + handler.
	// Recorder needs localPeerID which isn't available yet — it will be set
	// after peer construction. We create a placeholder and wire it below.
	historyRecorder := history.NewRecorder(cs, "", debugLog)
	historyHandler := history.NewHandler(cs, historyRecorder)

	// Wire trie-root tracker (EXTENSION-TREE v3.8 §3.4.1a). Same lifecycle as
	// the history recorder: construct now, wire peer ID + location index after
	// peer construction, then Load() to scan tracking-configs and perform an
	// initial build for each enabled prefix.
	rootTracker := tree.NewRootTracker(cs, "", debugLog)

	// Wire auto-version emit consumer (EXTENSION-REVISION §6.1, position 7).
	// Hook order matters: must fire AFTER rootTracker (reads the settled tracked
	// root) and strictly BEFORE any async TreeEventSink (subscription at
	// position 8 observes settled head+version).
	autoVersioner := revision.NewAutoVersioner(cs, rootTracker, debugLog)

	// PROPOSAL-PEER-MANIFEST-STATIC-HANDSHAKE §4: when --publish-root is set,
	// mint a signed system/peer/published-root on every root-tracker write.
	// The publisher is constructed pre-peer.New so its OnTreeChange hook can
	// register via WithNamedSyncHook; the location-index + keypair land
	// post-construction via SetupAuthority. Without authority the hook
	// no-ops.
	var publisher *publishedroot.Publisher
	if *publishRoot {
		// §3.3a: the declared prefix is load-bearing for every consumer, so a
		// malformed one is a startup error rather than something to normalize
		// quietly. An empty prefix is also rejected by RootTracker itself
		// (reloadConfigsLocked drops prefix == ""), which would leave the
		// publisher watching a root that never advances.
		if strings.TrimSpace(*publishPrefix) == "" {
			log.Fatalf("--publish-prefix must not be empty (use \"/\" for the universal tree, or a subtree like \"system/\")")
		}
		publisher = publishedroot.NewPublisher(cs, rootTracker, *publishPrefix, debugLog)
	}

	// Wire compute extension: engine (reactive mode) + handler.
	computeEngine := compute.NewEngine(cs, li, debugLog)
	computeH := compute.NewHandler(computeEngine)

	// Wire handlers handler — the system/handler register/unregister
	// extension. Authority (peer keypair + identity for grant signing)
	// is wired in via SetupAuthority after peer construction.
	handlersH := handlers.NewHandler()

	// Wire capability handler — V7 §6.2 request/delegate/revoke. Closes
	// the advertised-but-unregistered gap caught by Godot G1 / arch
	// ruling RULING-CAPABILITY-HANDLER-ADVERTISEMENT. Authority
	// wired post-construction via SetupAuthority (same pattern as
	// handlersH).
	capabilityH := extcapability.NewHandler()

	// Storage-substitute chain — orchestrator threads into content's miss-
	// resolver (STORAGE-SUBSTITUTE-SOURCES); a per-source-type handler is
	// registered separately (here: system/substitute/http for http-poll).
	// On a content miss, the orchestrator walks system/substitute-source
	// entries for the claimed source peer (set via WithClaimedSource on
	// ctx) and dispatches try-requests; successful fetches land via
	// content:ingest.
	//
	// Strict §2.4 posture: Ed25519SignatureVerifier rejects entries
	// lacking a valid signature by source_peer_id at the V7 §3.5 invariant
	// signature path. Skip reasons surface via ConsultResult.LastError so
	// validate-peer + cohort interop see "signature_invalid: …" instead
	// of an opaque NotFound. The operator-prompt-to-consume-anyway flow
	// (use-without-verification trust override) is flagged as an
	// architectural question on the cross-impl handoff — not wired here.
	//
	// Cap gate: tightened per RULING-NAMED-CAPABILITY-MAPPING
	// to (handler=system/substitute/sources, op=consult) + fail closed.
	substituteOrchestrator := storagesubstitutesources.New(
		storagesubstitutesources.WithSignatureVerifier(
			storagesubstitutesources.NewSignatureVerifier(),
		),
	)

	// Wire the identity stack per EXTENSION-IDENTITY v3.3 substrate split:
	// EXTENSION-ATTESTATION (signed-graph substrate) + EXTENSION-QUORUM
	// (K-of-N node primitive) + EXTENSION-IDENTITY (convention layer).
	//
	// Each handler exposes a sync hook:
	//   - attestation/index-maintainer: maintains attesting/attested/kind/
	//     supersedes indexes per §5.7 / §9.1 invariants I1-I5.
	//   - quorum/cache-invalidator: invalidates the current_signer_set
	//     cache when validated quorum-update / quorum-publish attestations
	//     arrive per §4.2.1 (TV-QF12-QF15).
	//   - identity/process-attestation: runs IdentityVerifyCert against
	//     identity-context attestations entering the local tree at
	//     system/identity/{internal,public,relationships/*}/cert/...;
	//     fail-closed unbinds the path on validation failure per §6.8.
	//
	// Identity's first configure goes through identity.Startup (L0 path,
	// peer-owner authority) before any cross-peer calls. Until then,
	// identity ops requiring peer-config return 503 service_unavailable.
	attH := attestation.NewHandler()
	quorumH := quorum.NewHandler()
	identityH := identity.NewHandler()
	roleH := role.NewHandler()
	revisionH := revision.NewHandler()

	// EXTENSION-REGISTRY v1.0 — meta-resolver + local-name backend. The
	// meta-resolver dispatches `:resolve` per §4.1 (pin → dispatch filter
	// → chain → fail-closed); the local-name backend implements the four §6.5
	// ops + Resolve. localnameH.SetupStore + registryH.RegisterBackend run
	// post-peer-construction.
	localnameH := localname.NewHandler()
	registryH := registry.NewHandler()
	registryH.SetLogger(registry.NewLogger(0, nil))

	// EXTENSION-REGISTRY §6a.9 — peer-issued live-registration handler.
	// Default-off: when --issuer-policy-mode is empty, the Issuer is not
	// wired and the registry runs curated-only (§6a.8 — operator signs by
	// hand via registry-issue-binding). When the flag is set, the handler
	// is registered now (pre-Build) and its keypair is installed
	// post-Build via SetupAuthority — same lifecycle as handlers /
	// capability / role.
	var peerIssuedIssuer *peerissued.Issuer
	var peerIssuedSeedEntries []peer.SeedPolicyEntry
	if *issuerPolicyMode != "" {
		policy, err := buildIssuerPolicy(*issuerPolicyMode, *issuerPolicyAllowlist, *issuerPolicyNameConstraints, *issuerPolicyDefaultTTL, *issuerPolicyMaxTTL)
		if err != nil {
			log.Fatalf("--issuer-policy-mode: %v", err)
		}
		// §6a.9.2 store-first [MUST]: the flag is a SEED for the
		// system/registry/issuer-policy entity, not a parallel source read at
		// request time. SeedPolicy writes it post-Build (below), so
		// get-issuer-policy reports the mode this peer is actually running.
		peerIssuedIssuer = peerissued.NewIssuerForSetup(peerissued.WithSeedPolicy(policy))

		grants := issuerSeedGrants(*openAccess)
		switch policy.Mode {
		case types.IssuerPolicyModeOpen, types.IssuerPolicyModeManual:
			entry := peer.SeedPolicyDefault(grants)
			entry.Notes = "§6a.9 issuer-policy=" + policy.Mode + " — broad register-request grant"
			peerIssuedSeedEntries = append(peerIssuedSeedEntries, entry)
		case types.IssuerPolicyModeAllowlist:
			for _, pidStr := range policy.Allowlist {
				entry := peer.SeedPolicyForPeerID(crypto.PeerID(pidStr), grants)
				entry.Notes = "§6a.9 issuer-policy=allowlist — narrow register-request grant"
				peerIssuedSeedEntries = append(peerIssuedSeedEntries, entry)
			}
		}
	}

	// EXTENSION-DISCOVERY v1.0 — substrate + mDNS v1 backend. SetupStore
	// (the OOB binder over store + location-index) + backend wiring run
	// post-peer-construction so the binder sees the real store. The v1
	// floor (§4.1) "local peer can scan + announce on its own network"
	// is satisfied by the v7.74 §6.9a self-owner seed-policy entry
	// (which grants `*` over the local namespace) — no extra default
	// grant is needed beyond that.
	discoveryH := discovery.NewHandler()

	// EXTENSION-RELAY v1.0 — substrate (Mode F + Mode S). SetupStore
	// (with the local Base58 peer-id) runs post-peer-construction. The
	// OutboundDispatcher seam is left at its default (noop returning
	// ErrDestinationUnreachable) — this is the conservative Mode-S-only
	// posture per §10.1 ("a deployment MAY enable any subset of modes");
	// every :forward goes straight to §6.2.1 fallback until a real
	// dispatcher is wired. The §5.5 self-poll default grant is per-peer
	// install via relay.SelfPollSeedGrants(peerID); the v7.74 §6.9a
	// self-owner seed-policy entry already grants the LOCAL peer `*` on
	// the local namespace, so the local peer's own :poll works out-of-
	// box; broader inter-peer self-poll grants are operator-deployed.
	relayH := relay.NewHandler()

	opts = append(opts,
		peer.WithRootTracker(rootTracker),
		peer.WithContextField(store.ContextFieldRegistration{
			Name:     "clock",
			TypeName: types.TypeClockState,
			Owner:    "system/clock",
		}),
		peer.WithNamedSyncHook("query/index-maintainer", queryMaintainer.OnTreeChange),
		peer.WithNamedSyncHook("clock/advancement", clockH.OnTreeChange),
		peer.WithNamedSyncHook("history/recorder", historyRecorder.OnTreeChange),
		peer.WithNamedSyncHook("tree/root-tracker", rootTracker.OnTreeChange),
		peer.WithNamedSyncHook("revision/auto-version", autoVersioner.OnTreeChange),
		peer.WithNamedSyncHook("compute/reactive", computeEngine.OnTreeChange),
		peer.WithNamedSyncHook("subscription/notification", engine.OnTreeChange),
		peer.WithNamedSyncHook("attestation/index-maintainer", attH.OnTreeChange),
		peer.WithNamedSyncHook("quorum/cache-invalidator", quorumH.OnTreeChange),
		peer.WithNamedSyncHook("identity/process-attestation", identityH.OnTreeChange),
		peer.WithNamedSyncHook("substitute/keep-source-signature", storagesubstitutesources.KeepHook(cs)),
		// The receiving side keeps a synced statement's signatures before the
		// binding that makes it reachable (companion DRAFT 9 items 6 and 22).
		peer.WithPreBindHook("quorum/keep-before-bind", quorumH.KeepBeforeBind),
		peer.WithPreBindHook("identity/keep-before-bind", identityH.KeepBeforeBind),
		peer.WithPreBindHook("substitute/keep-before-bind", storagesubstitutesources.KeepBeforeBindHook(cs)),
		peer.WithNamedSyncHook("role/exclusion-sweep", roleH.OnTreeChange),
		peer.WithHandler("system/query", queryHandler),
		peer.WithHandler("system/history", historyHandler),
		peer.WithHandler("system/clock", clockH),
		peer.WithHandler("system/inbox", func() *inbox.Handler {
			h := inbox.NewHandler()
			if debugLog != nil {
				h.SetDebugLog(debugLog)
			}
			return h
		}()),
		peer.WithHandler("system/continuation", continuation.NewHandler()),
		peer.WithHandler(extnetwork.HandlerPattern, networkH),
		peer.WithHandler("system/subscription", subscription.NewHandler(engine)),
		peer.WithHandler("system/revision", func() *revision.Handler {
			// Wire AV reference so version-transcription ops (merge,
			// fast-forward, checkout, cherry-pick, revert) acquire the
			// per-prefix mutex during binding-apply, preventing the
			// phantom-deletion-marker race per F10 part 7.
			revisionH.SetAutoVersioner(autoVersioner)
			return revisionH
		}()),
		peer.WithHandler("system/compute", computeH),
		peer.WithHandler("system/content", content.NewHandler(
			content.WithMissResolver(substituteOrchestrator),
		)),
		peer.WithHandler(storagesubstitutehttp.HandlerPattern,
			storagesubstitutehttp.NewHandler(
				storagesubstitutehttp.WithAllowHTTP(*substituteAllowHTTP),
			)),
		peer.WithHandler("system/handler", handlersH),
		peer.WithHandler("system/capability", capabilityH),
		// Core §6.2 (C DRAFT 4 item 3c): this peer hosts handlers that keep
		// signatures, so it hosts system/signature:keep.
		peer.WithHandler(protocol.SignatureHandlerPattern, protocol.NewSignatureHandler()),
		peer.WithHandler("system/attestation", attH),
		peer.WithHandler("system/quorum", quorumH),
		peer.WithHandler("system/identity", identityH),
		peer.WithHandler("system/role", roleH),
		// EXTENSION-REGISTRY v1.0 — meta-resolver + local-name backend.
		peer.WithHandler(registry.HandlerPattern, registryH),
		peer.WithHandler(localname.HandlerPattern, localnameH),
		// EXTENSION-DISCOVERY v1.0 — substrate (mDNS backend registered
		// post-construction).
		peer.WithHandler(discovery.HandlerPattern, discoveryH),
		// EXTENSION-REGISTRY §6a.9 — peer-issued live-registration handler.
		// Default-off; only registered when --issuer-policy-mode is set.
		// SetupAuthority(p.Keypair()) wires the signing key post-build.
	)
	if peerIssuedIssuer != nil {
		opts = append(opts, peer.WithHandler(peerissued.IssuerHandlerPattern, peerIssuedIssuer))
		if len(peerIssuedSeedEntries) > 0 {
			opts = append(opts, peer.WithSeedPolicy(peerIssuedSeedEntries))
		}
	}
	opts = append(opts,
		// EXTENSION-RELAY v1.0 — substrate (Mode F + Mode S). SetupStore
		// called post-construction; noop OutboundDispatcher (default) so
		// every :forward exercises §6.2.1 fallback.
		peer.WithHandler(relay.HandlerPattern, relayH),
		// EXTENSION-TYPE v1.1 — type handler + standard constraint handler.
		peer.WithHandler("system/type", typeext.NewHandler()),
		peer.WithHandler("system/type/constraint", constrainth.NewHandler()),
		peer.WithCloseFunc(cancelEngine),
		// Wait for the subscription delivery shards before the store closes
		// under them (W-23b-1): the cancel above only asks them to stop.
		peer.WithCloseFunc(func() {
			stopCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			if err := engine.Stop(stopCtx); err != nil {
				log.Printf("subscription delivery did not stop within 5s: %v", err)
			}
		}),
		// The same for the clock's tick loop (W-25c-4): a tick mid-write
		// when the store closes is the SQLITE_BUSY a restart then reads.
		peer.WithCloseFunc(func() {
			stopCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			if err := clockH.Stop(stopCtx); err != nil {
				log.Printf("clock ticks did not stop within 5s: %v", err)
			}
		}),
	)

	// Publisher hook fires AFTER rootTracker (RT writes the new trie root,
	// then the publisher signs+binds the system/peer/published-root pointing
	// at that root). Order is position-7-or-later in the sync-hook cascade.
	if publisher != nil {
		opts = append(opts, peer.WithNamedSyncHook("publishedroot/publisher", publisher.OnTreeChange))
	}

	// GUIDE-CONFORMANCE §7a conformance test handlers — runtime opt-in.
	// OFF by default; --validate flips them on so validate-peer can
	// black-box probe §6.13(a) resolve→dispatch + §6.13(b)/§6.11 outbound
	// seam over the wire. dispatch-outbound originates outbound EXECUTE,
	// which MUST NOT be a standing dialer in production — hence
	// off-by-default. A default peer 404s system/validate/echo so an
	// absence-is-honest SKIP fires on the validator side.
	if *validate {
		opts = append(opts,
			peer.WithHandler(conformance.PatternEcho, conformance.NewEchoHandler()),
			peer.WithHandler(conformance.PatternDispatchOutbound, conformance.NewDispatchOutboundHandler()),
			peer.WithHandler(conformance.PatternRecord, conformance.NewRecordHandler()),
		)
		log.Printf("Conformance handlers enabled (--validate): %s + %s + %s (§7a opt-in)",
			conformance.PatternEcho, conformance.PatternDispatchOutbound, conformance.PatternRecord)
	}
	// EXTENSION-SIGNALING §4/§5 rendezvous node — runtime opt-in. OFF by default
	// (a peer is a signaling CLIENT by default; only a deployed introducer serves
	// the node). Endpoint advertised is the peer's listen addr. Authority is the
	// caller's grant over system/signaling — seed it (--open-access / seed policy)
	// or offer/collect/advertise return capability_denied.
	if *signalingNode {
		nodeOpts := []signalingnode.Option{signalingnode.WithEndpoint(*addr)}
		// §4.5.1: advertise this node's own §9.3 reflection listener(s). Validate
		// the pinned RFC 7064 form at startup and fail loudly — a malformed URI
		// throws in a browser's RTCPeerConnection rather than degrading, so a bad
		// operator value must never reach the wire.
		if uris := splitCSV(*reflectionEndpoints); len(uris) > 0 {
			for _, u := range uris {
				if err := signaling.ValidateReflectionEndpoint(u); err != nil {
					log.Fatalf("--reflection-endpoint: %v", err)
				}
			}
			nodeOpts = append(nodeOpts, signalingnode.WithReflectionEndpoints(uris...))
			log.Printf("Signaling node advertising %d reflection endpoint(s) (§4.5.1): %s", len(uris), strings.Join(uris, ", "))
		}
		opts = append(opts, peer.WithHandler(signaling.HandlerPattern,
			signalingnode.New(nodeOpts...)))
		log.Printf("Signaling rendezvous node enabled (--signaling-node): %s (EXTENSION-SIGNALING §4/§5)", signaling.HandlerPattern)
	} else if *reflectionEndpoints != "" {
		log.Fatalf("--reflection-endpoint requires --signaling-node (§4.5.1 publishes on the node's advertise)")
	}
	if sqliteStore != nil {
		// Final: after every close func (local files' watchers among them),
		// the async pool's join and the connections (W-25c-4).
		opts = append(opts, peer.WithFinalCloseFunc(func() {
			if err := sqliteStore.Close(); err != nil {
				log.Printf("WARNING: sqlite close: %v", err)
			}
		}))
	}

	// Wire local files handler unconditionally so persisted root configs
	// can rehydrate via filesH.Load() on restart per GUIDE-RESTART-AND-
	// PERSISTENCE §3 (A.6). The --files flag adds an additional explicit
	// root after Load runs.
	filesH := hostfilesystem.NewHandler(debugLog)
	// The operator's exclusion list (EXTENSION-HOST-FILESYSTEM §8.4, Am. 3
	// 14.2): -files-exclude entries, plus this peer's own state as a ready
	// entry unless -files-exclude-own-state=false. Every peer this binary
	// runs keeps its keys, grants and store under ~/.entity, and an explicit
	// --storage-path may sit elsewhere. Asked for and not placeable, the list
	// stays undeclared and every root is refused: the operator's setting is
	// never silently dropped.
	if exclude, err := filesExclusions(filesExclude, *filesExcludeOwnState, *storagePath); err != nil {
		log.Printf("WARNING: host/filesystem serves no root: %v", err)
	} else if err := filesH.SetExclusions(exclude...); err != nil {
		log.Fatalf("host/filesystem exclusion list: %v", err)
	}
	var hostProcH *hostprocess.Handler
	if *hostProcess {
		hostProcH = hostprocess.NewHandler(debugLog)
		opts = append(opts,
			peer.WithHandler(hostprocess.HandlerPattern, hostProcH),
			peer.WithCloseFunc(func() { _ = hostProcH.Close() }),
		)
	}
	// The reverse write's sink. The core drops an event for a sink whose
	// buffer is full, and a lost event cannot be replayed, because the
	// reverse write admits a file's bytes for the writer the event names
	// (§16.1). So a loss is reported (HOST-FILESYSTEM Am. 14 A14-2): the
	// handler reconciles its roots from state, and a write it finds is
	// pending for no writer until its path is written again. The buffer is
	// the SHOULD beside that MUST: a pull binds a file in about two events
	// (the path and its history head), disk-sync's bulk mode lost 137 of 300
	// at 256, and 16384 (3 MiB) holds a pull of several thousand.
	if *filesEventBufferFlag < 0 {
		log.Fatalf("-files-event-buffer %d: a buffer is not negative", *filesEventBufferFlag)
	}
	filesEvents := make(chan store.TreeChangeEvent, *filesEventBufferFlag)
	var filesSink chan<- store.TreeChangeEvent = filesEvents
	if *filesEventDropModified > 0 {
		filesSink = dropModifiedFileEvents(filesEvents, *filesEventDropModified, filesH.NoteEventsLost)
		log.Printf("host-filesystem: TEST FAULT INJECTION: the first %d file modifications are lost to the reverse write (HFS-26)", *filesEventDropModified)
	}
	opts = append(opts,
		peer.WithHandler(filesH.Manifest().Pattern, filesH),
		peer.WithTreeEventSinkReportingLoss(filesSink, filesH.NoteEventsLost),
		// HOST-FILESYSTEM §5.3: a pending reverse write runs when its bytes
		// enter the store, and the store's own put hook is the signal.
		peer.WithNamedContentHook("host-filesystem-pending", filesH.ContentStored),
		peer.WithCloseFunc(func() { _ = filesH.Close() }),
	)

	// §2.3 keepalive overrides (zero-valued fields keep the spec defaults —
	// KeepaliveConfigData's Effective* accessors handle the nil case).
	if *kaIntervalMs > 0 || *kaTimeoutMs > 0 || *kaMaxMissed > 0 {
		var kcfg types.KeepaliveConfigData
		if *kaIntervalMs > 0 {
			kcfg.IntervalMs = kaIntervalMs
		}
		if *kaTimeoutMs > 0 {
			kcfg.TimeoutMs = kaTimeoutMs
		}
		if *kaMaxMissed > 0 {
			kcfg.MaxMissed = kaMaxMissed
		}
		opts = append(opts, peer.WithKeepaliveConfig(kcfg))
	}

	p, err := peer.New(opts...)
	if err != nil {
		log.Fatalf("create peer: %v", err)
	}

	// Wire clock advancement after peer construction (needs store, identity).
	clockH.SetupAdvancement(
		p.Store(), p.LocationIndex(), string(p.PeerID()), p.Identity().ContentHash, debugLog)

	// Bind the network handler to the peer (EnsureConnected/evict seams +
	// self-authored lifecycle subscribe/advance).
	networkH.Bind(p)
	if hostProcH != nil {
		hostProcH.Bind(p.Store(), p.LocationIndex(), p.PeerID(), p.Identity().ContentHash)
		// §5.4: a process somebody watches is not idle.
		hostProcH.SetWatchProbe(engine.Watching)
		log.Printf("host/process installed: programs run for a grant whose allowances name them (EXTENSION-HOST-PROCESS Am. 5 16.4)")
	}

	// Wire compute engine after peer construction (needs peer ID + notifying index).
	computeEngine.SetLocalPeerID(string(p.PeerID()))
	computeEngine.SetOwnCodeIdentity(p.Identity().ContentHash) // its own grant is verified under it
	computeEngine.SetLocationIndex(p.LocationIndex())
	computeEngine.RebuildDependencyIndex()

	// Wire entity-native handler dispatch (V7 §3.7, §6.6).
	// When dispatch resolves a handler with expression_path, it evaluates the
	// compute expression instead of calling compiled code.
	p.Dispatcher().EvaluateExpression = computeH.EvaluateAtPath

	// Wire handlers handler authority (V7 §6.2 / spec-gap-handler-grant-authority §S1).
	// register signs each emitted grant with the peer's keypair so dispatch-time
	// validation per V7 §6.8 can verify granter chain to local peer.
	handlersH.SetupAuthority(p.Keypair(), p.Identity())
	capabilityH.SetupAuthority(p.Keypair(), p.Identity())

	// Wire the identity stack (attestation + quorum + identity) per
	// EXTENSION-IDENTITY v3.3.
	attH.SetupStore(p.Store(), p.LocationIndex(), p.PeerID())
	quorumH.SetupStore(p.Store(), p.LocationIndex(), p.PeerID())
	quorumH.SetupAttestation(attH)

	// Identity handler: authority for cap issuance + substrate dependencies.
	// SetupSubstrate also registers the identity-resolved signer-resolution
	// mode against the quorum handler's resolver hook per §6.1.
	identityH.SetupAuthority(p.Keypair(), p.Identity())
	identityH.SetupStore(p.Store(), p.LocationIndex(), p.PeerID())
	if err := identityH.SetupSubstrate(attH, quorumH); err != nil {
		log.Fatalf("identity SetupSubstrate failed: %v", err)
	}

	// Wire role handler authority + store. Required before any role op
	// (assign / re-derive / delegate / define) can issue role-derived
	// caps. Per EXTENSION-ROLE v1.5 §4 / §5.1.
	roleH.SetupAuthority(p.Keypair(), p.Identity())
	roleH.SetupStore(p.Store(), p.LocationIndex(), p.PeerID())

	// Revision handler authority: a peer-root apply arms a standing
	// capability for its own completion, signed by the peer (kept-version
	// §3n.1). Unwired, an interrupted peer-root apply completes nothing.
	revisionH.SetupAuthority(p.Keypair(), p.Identity())

	// EXTENSION-REGISTRY: wire the local-name backend's store + connect it
	// to the meta-resolver as the `local-name` chain entry. The meta-resolver
	// looks up backends by (kind, id); we register as id="" so a
	// resolver-config entry with BackendID empty or "local" matches.
	localnameH.SetupStore(p.Store(), p.LocationIndex(), p.PeerID(), nil)
	registryH.RegisterBackend(localnameH)

	// PROPOSAL-PEER-ISSUED-REGISTRY-BACKEND §2.1 — register one
	// peerissued.Backend per --peer-issued-registry spec. The Backend is
	// trust logic; the http-poll Reader is one transport binding (the v1
	// demo wire, SUBSTITUTE §7 Mode S). A future RemoteExecute reader
	// (live socket) would slot in here unchanged. Default-off: when the
	// flag is empty, nothing is registered and the chain has no
	// peer-issued entry to consult.
	if *peerIssuedRegistry != "" {
		if err := wirePeerIssuedRegistries(*peerIssuedRegistry, *substituteAllowHTTP, registryH); err != nil {
			log.Fatalf("--peer-issued-registry: %v", err)
		}
	}

	// EXTENSION-REGISTRY §6a.9 — install the registry's signing keypair on
	// the Issuer registered above. The Issuer's keypair is THIS peer's
	// keypair; the running registry IS the peer, so a register-request
	// landing here is signed by the same key the receiver-side backend
	// verifies against.
	if peerIssuedIssuer != nil {
		if err := peerIssuedIssuer.SetupAuthority(p.Keypair()); err != nil {
			log.Fatalf("peerissued.SetupAuthority: %v", err)
		}
		// §6a.9.2: arm the registry by writing the policy entity. Does not
		// overwrite an operator-authored or previously-set policy — a flag
		// arms an unarmed registry, it does not silently revert one.
		if err := peerIssuedIssuer.SeedPolicy(p.Store(), p.LocationIndex()); err != nil {
			log.Fatalf("peerissued.SeedPolicy: %v", err)
		}
		log.Printf("EXTENSION-REGISTRY §6a.9: peer-issued live registration ACTIVE (mode=%s)", *issuerPolicyMode)
	}

	// EXTENSION-DISCOVERY: wire the OOB binder over the peer's store +
	// location-index, then register the mDNS v1 backend. The mDNS
	// ProfileResolver reads the announce port off the runtime TCP /
	// HTTP-live addrs (parsed from the listen-addr flags so we don't
	// need to round-trip through the type-registry to resolve a port).
	// If --discovery-announce is set, we call :announce against the
	// resolved profile_ref once the peer is ready (after the
	// initial-handshake wiring below). Failure here is non-fatal — the
	// mDNS layer logs the issue; user can still :scan via dispatch.
	discoveryH.SetupStore(discovery.NewPeerBinder(p.Store(), p.LocationIndex()).ForPeer(p.Store(), p.LocationIndex(), p.PeerID(), p.Identity().ContentHash))
	relayH.SetupStore(string(p.PeerID()))
	// EXTENSION-RELAY §8.1/§8.2 (v1.3): the Mode-S store bounds. Both default
	// to 0 (no ceiling / unbounded). --relay-max-storage-bytes is the operator
	// knob the §8.2 storage-full conformance row needs to reach the bound.
	if *relayStoreRetentionMs > 0 {
		relayH.SetRelayStoreRetention(*relayStoreRetentionMs)
	}
	if *relayMaxStorageBytes > 0 {
		relayH.SetMaxStorageBytes(*relayMaxStorageBytes)
	}
	// EXTENSION-RELAY §3.1.1 production wiring: install the OutboundDispatcher
	// over the peer's connection pool + the §3.5 InboxRelayResolver backed
	// by the local tree (V7 §5.2 signature-verifying — forged-redirection
	// defense). With these installed:
	//   - terminal-hop :forward dispatches the inner EXECUTE to the destination
	//     over the established outbound transport (RemoteExecute);
	//   - intermediate-hop :forward forwards system/relay:forward to next_hop
	//     with the inner entity riding the included set;
	//   - §6.2.1 fallback still fires when the destination has no live session
	//     and no resolvable transport profile (ErrDestinationUnreachable).
	relayH.SetDispatcher(relaypeer.New(p))
	// §3.5 resolver: when --inbox-relay-registry names one or more registry
	// peers, consult them in order (remote tree:get) BEFORE falling back to
	// the local-tree resolver. Empty list → local-tree only (the previous
	// behavior). The remote resolver applies the same V7 §5.2 sig-verify
	// + forged-redirection defense as the local-tree resolver.
	registries := splitCSV(*inboxRelayRegistry)
	if len(registries) == 0 {
		relayH.SetInboxRelayResolver(relaypeer.NewTreeInboxRelayResolver(p))
	} else {
		relayH.SetInboxRelayResolver(relaypeer.Chain(
			relaypeer.NewRemoteTreeInboxRelayResolver(p, registries...),
			relaypeer.NewTreeInboxRelayResolver(p),
		))
	}
	// EXTENSION-RELAY §4.1 (v1.3): when a §8 store bound is enforced, the
	// relay MUST publish it as limits.max_retention_ms / max_storage_bytes in
	// its own signed advertise, so a sender or an inbox-relay-choosing peer can
	// read the ceiling before depending on it. The signing seam lives here (the
	// peer holds the keypair), not in the handler. Non-fatal: enforcement is
	// already active from the setters above; a publish failure leaves the bound
	// unadvertised — a discovery gap, not an enforcement one.
	if relayH.HasStoreBounds() {
		if _, err := relaypeer.PublishSelfAdvertise(p, relayH); err != nil {
			log.Printf("relay self-advertise (§4.1) failed: %v", err)
		}
	}
	// The TCP addr is resolved LAZILY, at announce time, because the
	// configured value may be a wildcard port. `--addr 127.0.0.1:0` is the
	// norm (peer-manager always uses it), and capturing that string here
	// announced "port 0" over mDNS — an advertisement no peer can dial.
	// p.Addr() carries the actually-bound address, but only after the
	// listener is up; the resolver runs long after, so reading it here is
	// both correct and the only reachable moment.
	mdnsResolver := makeMDNSProfileResolver(func() string {
		if a := p.Addr(); a != nil {
			return a.String()
		}
		return *addr
	}, *httpAddr)
	mdnsBackend := discoverymdns.New(string(p.PeerID()), mdnsResolver)
	// Registered below, once every tree hook is wired: registering starts
	// the mDNS watcher, which binds discovered peers into the tree at once.

	// Wire AUTHENTICATE-time role-aware grant resolver (EXTENSION-ROLE
	// §4.7 / RA-6 — recognize-on-attestation policy mode). The resolver
	// composes:
	//   1. static-grants resolver (per-peer-ID overrides from grants.toml,
	//      already installed via WithGrantResolver if a grants.toml was
	//      loaded — pulled out via SetGrantResolver(nil) below to chain),
	//   2. role-policy resolver (consults system/role/initial-grant-policy
	//      and synthesizes default_role grants for recognized peers).
	//
	// Order: static FIRST so explicit per-peer overrides win over policy.
	// Unconfigured peers (no static override) fall through to policy
	// dispatch (deny / allow / recognize-on-attestation).
	policyDeps := role.PolicyResolverDeps{
		Store:          p.Store(),
		Locations:      p.LocationIndex(),
		LocalPeerID:    p.PeerID(),
		AttestationIdx: attH.Index(),
		Quorum:         quorumH,
	}
	if debugLog != nil {
		policyDeps.DebugLog = func(format string, args ...any) { debugLog.Printf(format, args...) }
	}
	policyResolver := role.NewPolicyGrantResolver(policyDeps)
	if staticResolver != nil {
		// Compose static (already wired pre-construction) + policy.
		// NewPolicyGrantResolver returns role.GrantResolverFunc which is
		// a structural match for protocol.GrantResolver.
		staticAdapter := role.GrantResolverFunc(staticResolver)
		composed := role.ChainGrantResolvers(staticAdapter, policyResolver)
		p.SetGrantResolver(protocol.GrantResolver(composed))
	} else {
		p.SetGrantResolver(protocol.GrantResolver(policyResolver))
	}

	// Wire identity binding checker (EXTENSION-IDENTITY §12.3 / IA23).
	// PolicyAllowAnyAttestedAgent accepts caps whose grantee is the attested
	// peer of any live identity-cert (function=agent or function=controller).
	// V7-only peers without any identity-certs still work because configure
	// must run before the binding-check has anything to check; until then,
	// dispatched ops requiring binding lookup fail closed.
	bindingChecker := identity.NewBindingChecker(
		p.Store(), p.LocationIndex(), attH, identity.PolicyAllowAnyAttestedAgent)
	p.Dispatcher().IdentityBindingChecker = bindingChecker

	// Wire dispatcher's local identity hash so it can verify handler grants
	// (spec-gap-handler-grant-authority §S2).
	p.Dispatcher().LocalIdentityHash = p.Identity().ContentHash

	// Wire subscription engine after peer construction.
	engine.SetLocationIndex(p.LocationIndex())
	engine.SetOwnCodeIdentity(p.Identity().ContentHash) // its own grant is verified under it
	engine.Load(p.PeerID())
	engine.Deliver = subscription.MakeDeliveryFunc(
		p.Keypair(), p.Identity(), p.Store(), p.LocationIndex(), p.Dispatcher(),
	)

	// Start the subscription engine delivery loop (async network delivery).
	engine.StartDelivery(engineCtx)

	// Seed system/clock/config from --clock-tick-ms. Without this the tick
	// surface is unreachable: nothing else in the tooling writes clock config,
	// so a peer could never be told to tick and the capability would ship
	// switched off with no switch. Merges into any existing config rather than
	// replacing it, so setting a tick interval cannot silently reset the
	// peer's clock mode.
	if *clockTickMs > 0 {
		cfg := types.ClockConfigData{Mode: types.DefaultClockMode}
		if existing, ok := p.LocationIndex().Get("system/clock/config"); ok {
			if ent, ok := p.Store().Get(existing); ok {
				if prev, err := types.ClockConfigDataFromEntity(ent); err == nil {
					cfg = prev
				}
			}
		}
		interval := *clockTickMs
		cfg.TickInterval = &interval
		cfgEntity, err := cfg.ToEntity()
		if err != nil {
			log.Fatalf("create clock config entity: %v", err)
		}
		cfgHash, err := p.Store().Put(cfgEntity)
		if err != nil {
			log.Fatalf("store clock config entity: %v", err)
		}
		if err := p.LocationIndex().Set("system/clock/config", cfgHash); err != nil {
			log.Fatalf("bind clock config: %v", err)
		}
		log.Printf("Clock: tick_interval=%dms (mode %q)", interval, cfg.Mode)
	}

	// Start periodic clock tick emission (EXTENSION-CLOCK §2.5/§2.8). No-ops
	// unless the peer has tick_interval configured. Started AFTER the
	// subscription engine, so the first tick already has somewhere to fan out
	// to — a tick emitted before delivery is running would be a write nobody
	// is listening for, which is exactly the "did my timer fire?" confusion
	// this surface exists to remove.
	clockH.StartTicking(engineCtx)

	// Wire history recorder after peer construction (needs peer ID + location index).
	historyRecorder.SetLocalPeerID(string(p.PeerID()), p.Identity().ContentHash)
	historyRecorder.SetLocationIndex(p.LocationIndex())
	if *historyFlag != "" {
		pattern, maxDepth, err := parseHistoryFlag(*historyFlag)
		if err != nil {
			log.Fatalf("parse --history flag: %v", err)
		}
		cfg := types.HistoryConfigData{
			Pattern: pattern,
			Enabled: true,
		}
		if maxDepth > 0 {
			cfg.MaxDepth = &maxDepth
		}
		cfgEntity, err := cfg.ToEntity()
		if err != nil {
			log.Fatalf("create history config entity: %v", err)
		}
		cfgHash, err := p.Store().Put(cfgEntity)
		if err != nil {
			log.Fatalf("store history config entity: %v", err)
		}
		p.LocationIndex().Set("system/history/config/cli", cfgHash)
		log.Printf("History: enabled for pattern %q", pattern)
	}
	historyRecorder.Load()

	// Wire root tracker after peer construction.
	rootTracker.SetLocalPeerID(string(p.PeerID()), p.Identity().ContentHash)
	rootTracker.SetLocationIndex(p.LocationIndex())
	rootTracker.Load()

	// Wire auto-versioner after peer construction. Must follow rootTracker.Load
	// so that cached tracked roots are available to early firings.
	autoVersioner.SetLocalPeerID(string(p.PeerID()), p.Identity().ContentHash)
	autoVersioner.SetLocationIndex(p.LocationIndex())
	autoVersioner.Load()

	// Rebuild extension in-memory indexes from persisted tree state.
	// Required for persistent storage backends (sqlite): OnTreeChange only
	// fires for runtime mutations, and seed-time Set is idempotent-suppressed
	// when the binding is unchanged, so indexes seeded only via OnTreeChange
	// would otherwise start empty after cold restart. Harmless on memory
	// backends where the tree is empty at start anyway.
	// See DESIGN-SQLITE-PERSISTENCE.md §4.3.
	attH.Load()
	queryMaintainer.Rebuild(p.LocationIndex())

	// Wire published-root publisher authority AFTER rootTracker has its
	// location-index set + has loaded existing configs. SetupAuthority
	// installs a system/tree/tracking-config for the publisher's prefix so
	// the RootTracker starts maintaining a root; the tree-change cascade
	// from that write reaches the publisher's hook → initial publish. The
	// MANIFEST_GET route then serves the bound entity.
	if publisher != nil {
		if err := publisher.SetupAuthority(p.LocationIndex(), p.Keypair(), p.Identity(), true); err != nil {
			log.Fatalf("publishedroot SetupAuthority failed: %v", err)
		}
	}

	// Wire local files handler after peer construction (needs store, location index).
	// StartReverseWrite is unconditional — both restart-rehydrated roots
	// (via Load) and explicit --files roots share the same reverse-write
	// pump that bridges tree mutations back to the filesystem.
	filesH.StartReverseWrite(engineCtx, filesEvents, p.Store(), p.LocationIndex(), string(p.PeerID()))
	// Rehydrate any persisted root configs (system/config/host/filesystem/*)
	// and restart their fsnotify watchers. No-op on a fresh peer; idempotent
	// on re-runs. GUIDE-RESTART-AND-PERSISTENCE §3 / A.6.
	if err := filesH.Load(engineCtx, p.Store(), p.LocationIndex(), p.Identity().ContentHash); err != nil {
		log.Printf("WARNING: host-filesystem Load failed: %v", err)
	}
	if *filesRoot != "" {
		rootName, rootPath, err := parseFilesFlag(*filesRoot)
		if err != nil {
			log.Fatalf("parse --files flag: %v", err)
		}
		cfg := hostfilesystem.RootConfigData{
			FilesystemRoot:     rootPath,
			PublishDescriptors: *publishDescriptors,
		}
		if err := filesH.AddRoot(rootName, cfg, p.Store(), p.LocationIndex()); err != nil {
			log.Fatalf("add files root: %v", err)
		}
		if err := filesH.StartWatching(engineCtx, rootName, p.Store(), p.LocationIndex(), p.Identity().ContentHash); errors.Is(err, hostfilesystem.ErrRootNotCovered) {
			log.Printf("WARNING: %v", err)
		} else {
			if err != nil {
				log.Printf("WARNING: failed to start file watcher: %v", err)
			} else {
				log.Printf("File watcher started for %s", rootName)
			}
			log.Printf("host/filesystem: root %s → %s (tree prefix: %s)", rootName, rootPath, hostfilesystem.RootPrefix(rootName))
		}
	}

	// The mDNS watcher starts here, after every tree hook is wired. Its
	// first browse binds discovered peers into the tree, firing the history
	// recorder and root tracker; started at construction it raced their
	// SetLocalPeerID and read a torn string (a SIGSEGV at startup, on any LAN
	// where another peer answers within the window).
	discoveryH.RegisterBackend(mdnsBackend)

	log.Printf("Peer ID: %s", p.PeerID())
	log.Printf("Listening on %s", *addr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// EXTENSION-DISCOVERY §3.0.1 rule 2: candidates the watcher stops seeing
	// are reaped once their grace window passes. A departed peer sends
	// nothing, so this sweep — not the observe path — is what removes it.
	// Started after RegisterBackend above, so every reap's tree hook is wired.
	discoveryH.StartReaper(ctx, discovery.DefaultReapInterval)

	// Graceful shutdown on SIGINT/SIGTERM: drain every session first (§4.0),
	// so a request outstanding at a caller ends as not admitted (503
	// session_closing, then CLOSE) rather than outcome unknown, bounded by
	// the drain deadline. A second signal closes at once.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		log.Printf("Received %v, draining sessions, then shutting down...", sig)
		drainCtx, stopDrain := context.WithCancel(context.Background())
		go func() {
			select {
			case sig := <-sigCh:
				log.Printf("Received %v again, shutting down without waiting for the drain", sig)
				stopDrain()
			case <-drainCtx.Done():
			}
		}()
		p.Drain(drainCtx)
		stopDrain()
		cancel()
		p.Close()
	}()

	ready := make(chan struct{})
	go func() {
		<-ready
		log.Printf("Ready to accept connections")
		if *readyFile != "" {
			info := fmt.Sprintf(`{"addr":"%s","peer_id":"%s"}`, p.Addr(), p.PeerID())
			if err := os.WriteFile(*readyFile, []byte(info), 0644); err != nil {
				log.Printf("WARNING: failed to write ready file: %v", err)
			}
		}
		// EXTENSION-NETWORK §6.5.1: self-publish reachable transport
		// profiles at system/peer/transport/{own_identity_hex}/ so the
		// transport_family.r3_profile_enum_membership probe (and remote
		// dispatchers per Amendment 8) can read this peer's profile
		// surface without the validator stuffing a synthetic fixture.
		// Profile id "primary" carries the TCP listener. Live http is
		// fenced, so no "primary-http" profile is published.
		publishSelfTransportProfiles(p)
		// EXTENSION-DISCOVERY: kick off mDNS announce now that the
		// listeners are up. Non-fatal — multicast may be unavailable on
		// the host network; user can still :scan / :announce explicitly.
		if *discoveryAnnounce != "" {
			if err := mdnsBackend.Announce(ctx, *discoveryAnnounce); err != nil {
				log.Printf("WARNING: discovery announce on %q failed: %v", *discoveryAnnounce, err)
			} else {
				log.Printf("Discovery: announced profile %q via mDNS (%s)",
					*discoveryAnnounce, discoverymdns.ServiceType)
			}
		}
	}()

	// Chunk D + E: optional HTTP listeners alongside TCP.
	//
	// Two postures (impl plan §2):
	//   1. Isolated port — live (POST) and poll (GET) on separate
	//      listeners. Clean abstraction; CDN-friendly.
	//   2. Same listener — POST live + GET poll route-demux'd on one
	//      port via ComposedHandler (G2 bless).
	//
	// pollEnabled was validated above; pollScope below is non-nil iff
	// Chunk E serving-mode is on.
	var pollScope httplive.ScopePredicate
	if pollEnabled {
		var scopeErr error
		pollScope, scopeErr = makeChunkEScopePredicate(p, publisher, *serveNamespace, *serveWholeStore, *serveClosureRoot, *serveCapScope)
		if scopeErr != nil {
			log.Fatalf("serve scope: %v", scopeErr)
		}
		switch {
		case *serveCapScope != "":
			log.Printf("Serving mode: cap-token scope (NETWORK Amendment 5 §5A) — gated by capability.CheckPathPermission against serve_scope %q", *serveCapScope)
		case *serveClosureRoot:
			log.Printf("Serving mode: closure-of-signed-root (NETWORK §6.5.6 Amendment 10) — content gated by transitive trie-node closure of system/peer/published-root")
		case *serveWholeStore:
			log.Printf("Serving mode: whole-store (debug)")
		case *serveNamespace != "":
			log.Printf("Serving mode: namespace %q", *serveNamespace)
		}
		if *serveWholeStore {
			log.Printf("WARNING: --serve-scope-whole-store enabled. " +
				"Any hash held in this peer's content-store is publicly fetchable. " +
				"Operator is responsible for T2/T3 mitigation per arch ruling §1.3.")
		}
		if *serveClosureRoot && !*publishRoot {
			log.Printf("WARNING: --serve-closure-root set without --publish-root. " +
				"The closure scope derives from the local published-root head; without " +
				"--publish-root no head exists and the served set is empty until one is published.")
		}
	}

	if *httpAddr != "" {
		httpSrv := httplive.NewServer(p.Dispatcher())

		if *httpPollMountOnLive {
			// Posture 2 — POST live + GET poll on the same listener.
			pollH := httplive.NewPollHandler(*httpPollPrefix, p.Store(), p.LocationIndex(), pollScope, p.PeerID())
			if publisher != nil {
				pollH.ManifestProvider = func() *entity.Entity {
					e, ok := publisher.Current()
					if !ok {
						return nil
					}
					return e
				}
			}
			composed := &httplive.ComposedHandler{
				LiveServer: httpSrv,
				LivePath:   *httpPath,
				Poll:       pollH,
			}
			log.Printf("HTTP listener on %s (POST %s fenced: 501 | GET %s/... poll)",
				*httpAddr, *httpPath, *httpPollPrefix)
			go runHTTPListener(ctx, *httpAddr, composed, "http-live+poll")
		} else {
			log.Printf("HTTP listener on %s%s (POST fenced: every POST is answered 501 unsupported_operation)", *httpAddr, *httpPath)
			go func() {
				if err := httpSrv.ListenAndServe(ctx, *httpAddr, *httpPath); err != nil && ctx.Err() == nil {
					log.Printf("WARNING: http-live listener: %v", err)
				}
			}()
		}
	}

	if *wsAddr != "" {
		log.Printf("WebSocket-live listener on %s%s (NETWORK §6.5.2b)", *wsAddr, *wsPath)
		go func() {
			if err := p.ListenWebSocketReady(ctx, *wsAddr, *wsPath, nil); err != nil && ctx.Err() == nil {
				log.Printf("WARNING: ws-live listener: %v", err)
			}
		}()
	}

	if *httpPollAddr != "" {
		// Posture 1 — isolated port for serving-mode GET routes.
		pollH := httplive.NewPollHandler("", p.Store(), p.LocationIndex(), pollScope, p.PeerID())
		if publisher != nil {
			pollH.ManifestProvider = func() *entity.Entity {
				e, ok := publisher.Current()
				if !ok {
					return nil
				}
				return e
			}
		}
		log.Printf("HTTP-poll listener on %s (Amendment 5 routes: /content/{hex}, /manifest, /{peer_id}/{path}.bin|.list, /peers.list)", *httpPollAddr)
		go runHTTPListener(ctx, *httpPollAddr, pollH, "http-poll")
	}

	if err := p.ListenReady(ctx, ready); err != nil && ctx.Err() == nil {
		log.Fatalf("listen: %v", err)
	}

	log.Printf("Shut down complete")
}

// loadNamedPeer loads persistent identity and grants from ~/.entity/peers/{name}/.
// Returns the per-peer static grant resolver separately (rather than baked into
// opts via WithGrantResolver) so the caller can chain it with the role-extension's
// policy resolver post-construction; see the SetGrantResolver wiring in main().
func loadNamedPeer(name string) (opts []peer.Option, listenAddr string, staticResolver protocol.GrantResolver) {
	// Load keypair.
	kp, err := crypto.LoadPeerKeypair(name)
	if err != nil {
		log.Fatalf("load peer keypair %q: %v", name, err)
	}
	opts = append(opts, peer.WithIdentity(kp))
	log.Printf("Loaded identity for peer %q: %s", name, kp.PeerID())

	// Load config.toml (optional — only for listen_addr).
	cfg, err := config.LoadPeerConfig(name)
	if err != nil {
		log.Printf("No config.toml for peer %q (using defaults): %v", name, err)
	} else {
		listenAddr = cfg.Peer.ListenAddr
	}

	// Load grants.toml (optional — enables identity-aware access control).
	gf, err := config.LoadGrants(name)
	if err != nil {
		log.Printf("No grants.toml for peer %q (using default grants): %v", name, err)
	} else {
		staticResolver = gf.BuildGrantResolver()
		log.Printf("Grant groups: %s", gf.Summary())
	}

	return opts, listenAddr, staticResolver
}

// parseFilesFlag parses the --files flag value in "name:/path:tree/prefix/" format.
// parseFilesFlag reads -files name:/path. A root carries no prefix: its tree
// prefix is host/filesystem/{name}/ by construction (EXTENSION-HOST-FILESYSTEM
// §2.5), so a third part is refused rather than ignored.
func parseFilesFlag(value string) (name, fsPath string, err error) {
	name, fsPath, ok := strings.Cut(value, ":")
	if !ok || name == "" || fsPath == "" {
		return "", "", fmt.Errorf("expected format name:/path, got %q", value)
	}
	if strings.Contains(fsPath, ":") {
		return "", "", fmt.Errorf("-files %q: a root names no tree prefix (it is host/filesystem/%s/); expected name:/path", value, name)
	}
	if err := hostfilesystem.ValidRootName(name); err != nil {
		return "", "", fmt.Errorf("-files %q: %w", value, err)
	}
	return name, fsPath, nil
}

// validateChunkEFlags enforces the impl plan §3 flag combination rules.
// Returns (pollEnabled, error). Serving-mode is OFF when both
// --http-poll-addr and --http-poll-mount-on-live are unset.
func validateChunkEFlags(httpAddr, httpPollAddr string, httpPollMountOnLive bool, serveNamespace string, serveWholeStore, serveClosureRoot bool, serveCapScope string) (bool, error) {
	pollAddrSet := httpPollAddr != ""
	mountSet := httpPollMountOnLive
	scopeSet := (serveNamespace != "") || serveWholeStore || serveClosureRoot || (serveCapScope != "")

	// (1) Serving disabled unless one of poll-addr / mount-on-live.
	if !pollAddrSet && !mountSet {
		if scopeSet {
			return false, fmt.Errorf("--serve-namespace / --serve-scope-whole-store / --serve-closure-root / --serve-cap-scope set without --http-poll-addr or --http-poll-mount-on-live")
		}
		return false, nil
	}
	// (2) Mutually exclusive listener selection.
	if pollAddrSet && mountSet {
		return false, fmt.Errorf("--http-poll-addr and --http-poll-mount-on-live are mutually exclusive (pick one posture per impl plan §2)")
	}
	// (3) mount-on-live requires --http-addr.
	if mountSet && httpAddr == "" {
		return false, fmt.Errorf("--http-poll-mount-on-live requires --http-addr (live listener) to be set")
	}
	// (4) Exactly one scope source.
	scopeCount := 0
	if serveNamespace != "" {
		scopeCount++
	}
	if serveWholeStore {
		scopeCount++
	}
	if serveClosureRoot {
		scopeCount++
	}
	if serveCapScope != "" {
		scopeCount++
	}
	if scopeCount > 1 {
		return false, fmt.Errorf("--serve-namespace, --serve-scope-whole-store, --serve-closure-root, and --serve-cap-scope are mutually exclusive")
	}
	if scopeCount == 0 {
		return false, fmt.Errorf("serving-mode requires a scope: --serve-namespace NAMESPACE, --serve-scope-whole-store, --serve-closure-root, or --serve-cap-scope SPEC")
	}
	if serveCapScope != "" {
		if _, _, err := parseCapScopeSpec(serveCapScope); err != nil {
			return false, err
		}
	}
	return true, nil
}

// parseCapScopeSpec parses a --serve-cap-scope value of the form
// "INCLUDE[,INCLUDE...][:EXCLUDE[,EXCLUDE...]]" into include/exclude pattern
// slices. An empty include set is an error (a serve_scope covering nothing
// serves nothing, which is never the intent).
func parseCapScopeSpec(spec string) (include, exclude []string, err error) {
	incPart := spec
	excPart := ""
	if i := strings.IndexByte(spec, ':'); i >= 0 {
		incPart = spec[:i]
		excPart = spec[i+1:]
	}
	splitCSV := func(s string) []string {
		var out []string
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	include = splitCSV(incPart)
	exclude = splitCSV(excPart)
	if len(include) == 0 {
		return nil, nil, fmt.Errorf("--serve-cap-scope requires at least one include pattern (got %q)", spec)
	}
	return include, exclude, nil
}

// makeChunkEScopePredicate constructs the appropriate ScopePredicate
// for the configured flags. Caller guarantees validateChunkEFlags
// has returned pollEnabled=true.
func makeChunkEScopePredicate(p *peer.Peer, publisher *publishedroot.Publisher, namespace string, wholeStore, closureRoot bool, capScopeSpec string) (httplive.ScopePredicate, error) {
	if capScopeSpec != "" {
		include, exclude, err := parseCapScopeSpec(capScopeSpec)
		if err != nil {
			return nil, err
		}
		// Self-granted serve_scope cap: granter is this peer, so bare patterns
		// canonicalize against p.PeerID() (§5.5/PR-8). CheckPathPermission reads
		// the passed granterPeerID for canonicalization, not cap.Granter, so the
		// token needs no signature — it is trusted config, not a presented
		// credential.
		// Handlers "*": the serve_scope spans both the tree and content read
		// faces, evaluated with HandlerPattern "*" (cap_scope.go). A specific
		// handler set would fail scopeContains("*", …); the read set is
		// bracketed by Resources + Operations[get], not by the handler.
		capData := types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"*"}},
				Resources:  types.CapabilityScope{Include: include, Exclude: exclude},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			}},
		}
		return httplive.CapTokenScope{
			Cap:            capData,
			HandlerPattern: "*",
			LocalPeerID:    p.PeerID(),
			GranterPeerID:  p.PeerID(),
			Index:          p.LocationIndex(),
		}, nil
	}
	if wholeStore {
		return httplive.WholeStoreScope{}, nil
	}
	if closureRoot {
		sc := &httplive.ClosureScope{
			Store:       p.Store(),
			Index:       p.LocationIndex(),
			LocalPeerID: string(p.PeerID()),
		}
		if publisher != nil {
			// One source of truth: the scope must be built for exactly the
			// head MANIFEST_GET serves, or a consumer can be handed a
			// manifest whose signature the scope does not admit.
			sc.Head = func() (hash.Hash, bool) {
				e, ok := publisher.Current()
				if !ok || e == nil {
					return hash.Hash{}, false
				}
				return e.ContentHash, true
			}
		}
		return sc, nil
	}
	return httplive.NamespaceScope{
		Index:     p.LocationIndex(),
		Namespace: namespace,
	}, nil
}

// runHTTPListener spins up an http.Server on addr serving handler.
// Shuts down cleanly on ctx cancellation. Used for both Posture 1
// isolated poll listener and Posture 2 composed listener.
func runHTTPListener(ctx context.Context, addr string, handler http.Handler, label string) {
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed && ctx.Err() == nil {
			log.Printf("WARNING: %s listener: %v", label, err)
		}
	}
}

// makeMDNSProfileResolver builds a discoverymdns.ProfileResolver that
// maps profile_ref strings to (port, transport-protocol-names) for the
// mDNS announce. v1 supports two well-known refs derived from runtime
// flags: "tcp" → the --addr listener; "http-poll" → the --http-addr
// listener (when present). Unknown refs error.
//
// This keeps the announce path independent of EXTENSION-NETWORK profile
// resolution at peer-startup time; once the peer's persistence has its
// own system/peer/transport/{peer}/{profile-id} bindings, a future
// resolver can read those directly.
func makeMDNSProfileResolver(tcpAddr func() string, httpAddr string) discoverymdns.ProfileResolver {
	return func(profileRef string) (int, []string, error) {
		switch profileRef {
		case "tcp":
			port, err := portFromAddr(tcpAddr())
			if err != nil {
				return 0, nil, fmt.Errorf("mdns profile tcp: %w", err)
			}
			return port, []string{"tcp"}, nil
		case "http-poll":
			if httpAddr == "" {
				return 0, nil, fmt.Errorf("mdns profile http-poll: --http-addr not configured")
			}
			port, err := portFromAddr(httpAddr)
			if err != nil {
				return 0, nil, fmt.Errorf("mdns profile http-poll: %w", err)
			}
			return port, []string{"http-poll"}, nil
		default:
			return 0, nil, fmt.Errorf("mdns: %w %q (v1 backend supports: tcp, http-poll)", discovery.ErrUnknownProfileRef, profileRef)
		}
	}
}

// portFromAddr extracts the port from a "host:port" or ":port" listen-
// address string.
func portFromAddr(addr string) (int, error) {
	if addr == "" {
		return 0, fmt.Errorf("empty addr")
	}
	idx := strings.LastIndexByte(addr, ':')
	if idx < 0 {
		return 0, fmt.Errorf("addr %q missing ':port'", addr)
	}
	p, err := strconv.Atoi(addr[idx+1:])
	if err != nil {
		return 0, fmt.Errorf("addr %q port parse: %w", addr, err)
	}
	if p <= 0 || p > 65535 {
		return 0, fmt.Errorf("addr %q port out of range: %d", addr, p)
	}
	return p, nil
}

// parseHistoryFlag parses the --history flag value in "pattern[:max_depth]" format.
func parseHistoryFlag(value string) (pattern string, maxDepth uint64, err error) {
	parts := strings.SplitN(value, ":", 2)
	pattern = parts[0]
	if pattern == "" {
		return "", 0, fmt.Errorf("empty history pattern")
	}
	if pattern == "**" {
		pattern = "*"
	}
	if len(parts) == 2 {
		maxDepth, err = strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			return "", 0, fmt.Errorf("invalid max_depth %q: %w", parts[1], err)
		}
	}
	return pattern, maxDepth, nil
}

// publishSelfTransportProfiles writes the local peer's reachable transport
// profile entries into its own tree under
// system/peer/transport/{own_identity_hex}/{profile-id}. The TCP profile
// publishes whenever the peer is listening (always true in the binary's
// runtime path); the HTTP profile publishes when --http-addr is configured.
//
// Best-effort: errors are logged at WARNING and do not abort startup. The
// transport_family.r3_profile_enum_membership probe + remote dispatchers
// per EXTENSION-NETWORK Amendment 8 read these entries; cohort parity is
// what the arch Bucket A action requested.
func publishSelfTransportProfiles(p *peer.Peer) {
	ownHash, err := types.ComputePeerIdentityHashFromPeerID(p.PeerID())
	if err != nil {
		log.Printf("WARNING: self-publish transport profile: identity hash: %v", err)
		return
	}
	prefix := "system/peer/transport/" + types.PeerIdentityHashHex(ownHash) + "/"

	if a := p.Addr(); a != nil {
		ent := selfTCPProfileEntity(string(p.PeerID()), a.String())
		if err := putAt(p, prefix+"primary", ent); err != nil {
			log.Printf("WARNING: self-publish TCP profile: %v", err)
		}
	}
	// No live `http` profile: live http is fenced (arch
	// ROUTING-2026-11-16-h §2 item 3), and a peer does not advertise what
	// it cannot serve.
}

func selfTCPProfileEntity(peerID, addr string) entity.Entity {
	data := types.TCPProfileData{
		PeerID:        peerID,
		TransportType: "tcp",
		Endpoint:      types.TransportEndpointURL{URL: "tcp://" + addr},
		SupportedOps:  []string{types.OpExecute},
		Freshness:     "live",
		NonceRequired: true,
		CapFlow:       "both",
		AdvertisedAt:  uint64(time.Now().UnixMilli()),
	}
	raw, _ := ecf.Encode(data)
	ent, _ := entity.NewEntity(types.TypePeerTransportTCP, cbor.RawMessage(raw))
	return ent
}

func putAt(p *peer.Peer, path string, ent entity.Entity) error {
	h, err := p.Store().Put(ent)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if err := p.LocationIndex().Set(path, h); err != nil {
		return fmt.Errorf("location-index Set %s: %w", path, err)
	}
	return nil
}

// wirePeerIssuedRegistries parses the --peer-issued-registry CSV spec
// ("<peer_id>@<tree_url_prefix>[,...]"), builds a peerissued.Backend per
// entry, and registers each with the meta-resolver. Each entry needs:
//   - an identity-multihash peer-id (ed25519); SHA-256-form peer-ids need
//     the public key out-of-band and are rejected for v1.
//   - an http-poll TreeURLPrefix the registry serves at.
//
// The http-poll Reader is the v1 demo wire (SUBSTITUTE §7 Mode S). Per
// handoff §1.1 the backend itself is transport-agnostic — swapping in a
// live-socket Reader is one line and the trust logic does not change.
func wirePeerIssuedRegistries(spec string, allowHTTP bool, registryH *registry.Handler) error {
	for _, entry := range splitCSV(spec) {
		at := strings.IndexByte(entry, '@')
		if at <= 0 || at == len(entry)-1 {
			return fmt.Errorf("entry %q: want `<peer_id>@<tree_url_prefix>`", entry)
		}
		pidStr := strings.TrimSpace(entry[:at])
		urlPrefix := strings.TrimSpace(entry[at+1:])

		pub, keyType, ok := crypto.DerivePeerFromPeerID(crypto.PeerID(pidStr))
		if !ok {
			return fmt.Errorf("peer %q: peer-id is not identity-multihash form (SHA-256 form requires out-of-band public key; not supported in v1)", pidStr)
		}
		registryPeer, err := types.PeerData{
			PublicKey: pub,
			KeyType:   crypto.KeyTypeString(keyType),
		}.ToEntity()
		if err != nil {
			return fmt.Errorf("peer %q: build identity entity: %w", pidStr, err)
		}

		// httplive.Outbound dial profile. ContentURLPrefix is set EXPLICITLY
		// — it used to be left empty and derived as `<tree>/content` by
		// EffectiveContentURLPrefix, which was the one call site in this repo
		// relying on that derivation.
		//
		// The derivation was removed 2026-08-13: EXTENSION-SUBSTITUTE §2.2
		// pins `content_url_prefix` as REQUIRED with no default and calls an
		// impl that derives it "non-conformant." The value below is the same
		// URL the derivation produced, so behaviour against a fixture
		// registry is unchanged — the difference is that the commitment is
		// now STATED by the thing that knows it (this flag builds the profile
		// for a registry we were handed a single prefix for) instead of
		// guessed by the consumer, which is exactly the distinction §2.2 is
		// protecting for the split-host deployment case.
		profile := types.HTTPPollProfileData{
			PeerID:        pidStr,
			TransportType: "http-poll",
			Endpoint: types.TransportEndpoint{
				TreeURLPrefix:    urlPrefix,
				ContentURLPrefix: strings.TrimRight(urlPrefix, "/") + "/content",
				ContentLayout:    types.ContentLayoutFlat,
			},
			SupportedOps: []string{types.OpTreeGet, types.OpContentGet},
		}
		outOpts := []httplive.OutboundOption{
			httplive.WithPinnedIdentity(registryPeer),
		}
		if allowHTTP {
			outOpts = append(outOpts, httplive.WithOutboundAllowHTTP(true))
		}
		out := httplive.NewOutbound(profile, outOpts...)
		reader := peerissued.NewHTTPPollReader(out, pidStr)

		backend, err := peerissued.New(registryPeer, pidStr, reader)
		if err != nil {
			return fmt.Errorf("peer %q: build backend: %w", pidStr, err)
		}
		registryH.RegisterBackend(backend)
		log.Printf("peer-issued registry %s pinned at %s", pidStr, urlPrefix)
	}
	return nil
}

// issuerSeedGrants returns the grants carried by the seed-policy entry that
// makes EXTENSION-REGISTRY §6a.9 `register-request` reachable from outside
// ("open → granted broadly; allowlist → narrow").
//
// It takes openAccess because a policy entry is a CEILING, not an addition
// (V7 v7.62 §4; ext/capability handleRequest step 2 subset-validates the
// request against the matched entry, and skips the ceiling entirely when no
// entry matches). That made two flags that each GRANT combine to grant LESS
// than either alone: --open-access hands a connecting peer `*` at handshake,
// and then the issuer's narrow entry at `default` capped every subsequent
// system/capability:request to register-request. Measured before the fix, on
// one peer, purely from adding --issuer-policy-mode: six `capability` checks
// went 403 and two `authz` ones skipped. Nothing was denied that the operator
// asked to deny — the register-request grant simply landed at the pattern that
// also decides everyone's ceiling.
//
// Unioning rather than displacing makes the combination monotone: whatever
// each flag grants alone, both together grant at least that. This is the CLI's
// composition to get right. The builder's handshake assembly already unions
// (ConnectHandler.AssembleInboundGrants); it is only the request-time ceiling
// that reads a single entry, which is why the two flags disagreed about what
// they had granted.
func issuerSeedGrants(openAccess bool) []types.GrantEntry {
	grants := peerissued.RequestBindingSeedGrants()
	if !openAccess {
		return grants
	}
	return append(append([]types.GrantEntry(nil), peer.OpenAccessGrants()...), grants...)
}

// buildIssuerPolicy translates the --issuer-policy-* CLI flags into a
// types.IssuerPolicyData per EXTENSION-REGISTRY §6a.9.1. The resulting
// policy is installed as the Issuer's in-memory fallback; an explicit
// `system/registry/issuer-policy` entity in the store still wins at
// dispatch time so an operator can re-tune without a restart.
func buildIssuerPolicy(mode, allowlistCSV, nameConstraints string, defaultTTL, maxTTL time.Duration) (types.IssuerPolicyData, error) {
	switch mode {
	case types.IssuerPolicyModeOpen, types.IssuerPolicyModeAllowlist, types.IssuerPolicyModeManual:
		// supported
	case types.IssuerPolicyModeDomainControl:
		return types.IssuerPolicyData{}, fmt.Errorf("mode %q is deferred per §6a.10 (web-native domain-proof co-design)", mode)
	default:
		return types.IssuerPolicyData{}, fmt.Errorf("unsupported mode %q (want one of: open, allowlist, manual)", mode)
	}

	p := types.IssuerPolicyData{Mode: mode}

	if mode == types.IssuerPolicyModeAllowlist {
		entries := splitCSV(allowlistCSV)
		if len(entries) == 0 {
			return types.IssuerPolicyData{}, fmt.Errorf("mode=allowlist requires --issuer-policy-allowlist")
		}
		p.Allowlist = entries
	}

	if nameConstraints != "" {
		nc := nameConstraints
		p.NameConstraints = &nc
	}

	if defaultTTL > 0 {
		ms := uint64(defaultTTL.Milliseconds())
		p.DefaultTTL = &ms
	}

	// §6a.9 (v1.11): max_ttl is the issuer-side ceiling, REQUIRED on a live
	// policy. Seed it and enforce default_ttl <= max_ttl here so the armed peer
	// is conformant before it ever reaches set-issuer-policy's write gate.
	if maxTTL > 0 {
		ms := uint64(maxTTL.Milliseconds())
		p.MaxTTL = &ms
	}
	if p.DefaultTTL != nil && p.MaxTTL != nil && *p.DefaultTTL > *p.MaxTTL {
		return types.IssuerPolicyData{}, fmt.Errorf(
			"--issuer-policy-default-ttl (%d ms) exceeds --issuer-policy-max-ttl (%d ms): default_ttl MUST NOT exceed the ceiling (§6a.9, v1.11)",
			*p.DefaultTTL, *p.MaxTTL)
	}

	return p, nil
}

// splitCSV splits a comma-separated value, trimming whitespace and skipping
// empty fields. Returns nil for an empty input.
func splitCSV(value string) []string {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// sqliteFiles is every file a SQLite store at path writes: the database and
// the journal, write-ahead log and shared-memory files beside it. The store's
// directory is not named, since it may be any directory (EXTENSION-HOST-FILESYSTEM §8.4, L-10).
func sqliteFiles(path string) []string {
	if path == "" {
		return nil
	}
	return []string{path, path + "-journal", path + "-wal", path + "-shm"}
}

// stringsFlag is a repeatable string flag.
// filesExclusions is the exclusion list entity-peer declares: the operator's
// entries, and the peer's own state when ownState asks for it. An error when
// the own state is asked for and cannot be placed.
func filesExclusions(entries []string, ownState bool, storagePath string) ([]string, error) {
	list := append([]string(nil), entries...)
	if !ownState {
		return list, nil
	}
	entityDir, err := config.EntityDir()
	if err != nil {
		return nil, fmt.Errorf("the peer's own state cannot be placed (%v); -files-exclude-own-state=false serves roots without it", err)
	}
	return append(append(list, entityDir), sqliteFiles(storagePath)...), nil
}

type stringsFlag []string

func (f *stringsFlag) String() string     { return strings.Join(*f, ",") }
func (f *stringsFlag) Set(v string) error { *f = append(*f, v); return nil }

// hostBridgeSeeds is one §6.9a seed entry per grantee holding every
// -host-process-grant and -host-filesystem-grant for it: a seed entry is
// written only where none is bound, so a second entry for the same peer would
// be dropped unseen.
func hostBridgeSeeds(processSpecs, filesystemSpecs []string) ([]peer.SeedPolicyEntry, error) {
	byGrantee := map[crypto.PeerID][]types.GrantEntry{}
	var order []crypto.PeerID
	add := func(id crypto.PeerID, entries []types.GrantEntry) {
		if _, seen := byGrantee[id]; !seen {
			order = append(order, id)
		}
		byGrantee[id] = append(byGrantee[id], entries...)
	}
	for _, spec := range processSpecs {
		g, err := hostprocess.ParseOwnerGrant(spec)
		if err != nil {
			return nil, err
		}
		entries, err := g.Entries()
		if err != nil {
			return nil, err
		}
		add(g.Grantee, entries)
	}
	for _, spec := range filesystemSpecs {
		g, err := hostfilesystem.ParseOwnerGrant(spec)
		if err != nil {
			return nil, err
		}
		add(g.Grantee, g.Entries())
	}
	out := make([]peer.SeedPolicyEntry, 0, len(order))
	for _, id := range order {
		out = append(out, peer.SeedPolicyForPeerID(id, byGrantee[id]))
	}
	return out, nil
}

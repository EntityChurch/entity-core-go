// Package discovery implements EXTENSION-DISCOVERY v1.0 — the
// "what peers are out there I don't know?" substrate per
// `../entity-core-architecture/.../EXTENSION-DISCOVERY.md`.
//
// Three handler ops at pattern `system/discovery`:
//
//   - `:scan(backend, filter?)` → ScanResult — hybrid shape per §3.0:
//     immediate snapshot return + establishes/refreshes a watchable browse
//     session at `system/discovery/candidate/{backend}/*`.
//   - `:announce(backend, profile_ref)` → () — advertise self on `backend`.
//   - `:announce-stop(backend, profile_ref)` → () — symmetric stop.
//
// Plus a substrate-level `PromoteSuccessor` primitive — the IDENTIFY hook
// per §2.2. The IDENTIFY *event* fires impl-side (Go names it
// `connState.RemotePeerID` getting populated post-AUTHENTICATE; Rust + Py
// have analogous events); the wire shape is the spec. PromoteSuccessor
// mints + binds the successor candidate, performing the §2.2.1 fail-closed
// identity_hint comparison when non-TOFU.
//
// Backends register themselves via RegisterBackend. v1 ships with mDNS
// (ext/discovery/mdns); §6 staged-growth backends (QR, registry-assisted,
// gossip, DHT) land additively without changing the handler shape.
package discovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// ErrUnknownProfileRef is returned by a backend when `profile_ref` names a
// transport profile it does not serve.
//
// It exists so the substrate can tell a CALLER error from a BACKEND failure.
// Both used to surface as `500 backend_error`, which is the wrong class: an
// unrecognized `profile_ref` is an unknown enum VALUE supplied by the caller,
// and §3.3 (arch Ruling-5 erratum) maps those to 400 — the same reasoning
// already applied to an unknown `backend`, which this handler answers 400 two
// lines above. A 500 additionally tells the caller to retry something that can
// never succeed.
//
// Backends wrap it: fmt.Errorf("...: %w", discovery.ErrUnknownProfileRef).
var ErrUnknownProfileRef = errors.New("discovery: unknown profile_ref")

// HandlerPattern is the substrate pattern path.
const HandlerPattern = "system/discovery"

// Op identifiers.
const (
	OpScan         = "scan"
	OpAnnounce     = "announce"
	OpAnnounceStop = "announce-stop"
)

// DefaultScanCeiling is the §3.1 per-scan candidate-count ceiling default
// (1024 informative). Operator-configurable via SetScanCeiling. Per §3.1
// ("the per-scan-count ceiling extends to the watchable session as a
// per-session-candidate ceiling") the same value bounds the number of live
// candidates per backend: at the ceiling, a NEW candidate is not written and
// the drop is logged. A re-observation of a candidate already live is never
// dropped.
const DefaultScanCeiling = 1024

// DefaultGraceWindow is the §3.0.1 rule-2 grace window used when the backend
// reports no record TTL for an observation. §3.0.1 defines the default as
// `2 × last_TTL` (RFC 6762 §10.5); with no TTL to double, this takes RFC 6762
// §10's recommended 120 s TTL for records carrying a host name (the SRV a
// DNS-SD candidate is built from), doubled. That is eight cycles of the mDNS
// backend's default 30 s re-browse, so a live peer missing a few browses to
// packet loss is not false-reaped. IMPLEMENTATION CHOICE — the text names the
// formula, not a value for the TTL-less case.
const DefaultGraceWindow = 2 * 120 * time.Second

// MaxGraceWindow bounds a TTL-derived grace window. The TTL is chosen by the
// unauthenticated advertiser, and without a bound a LAN neighbour advertising
// TTL = 2^32-1 s holds its candidates — and with them the §3.1 session
// ceiling — for a century. The bound is `2 × 4500 s`, RFC 6762 §10's
// recommended TTL for every other record (75 minutes), doubled per §3.0.1:
// every RFC-conformant responder's TTL is honoured as written. IMPLEMENTATION
// CHOICE — §3.0.1 does not address hostile TTLs.
const MaxGraceWindow = 2 * 4500 * time.Second

// DefaultReapInterval is the age-reaper's sweep cadence (StartReaper). Equal
// to the mDNS backend's default re-browse interval: a candidate is removed at
// most one interval after its grace window ends. IMPLEMENTATION CHOICE.
const DefaultReapInterval = 30 * time.Second

// Observation is one sighting of a candidate, as a backend reports it.
//
//   - Key is the backend-stable identity of the observed service — for mDNS
//     the DNS-SD service instance name. Two observations with the same Key
//     are the SAME candidate (§3.0.1): the second refreshes `last_seen`, and
//     replaces the bound entity only if something other than `observed_at`
//     changed. An empty Key means the backend has no stable identity (one-shot
//     backends, §3.0.1 rule 4): the candidate is keyed by its content hash
//     and never age-reaped.
//   - TTL is the record lifetime the observation carried (0 = unknown); the
//     §3.0.1 rule-2 grace window is 2 × TTL, bounded by MaxGraceWindow.
//   - CarrierNativeDeparture says the carrier itself signals departure
//     (§3.0.1 rule 5 — `rendezvous`, §5.5): the candidate keeps its stable
//     Key and gets NO local grace window, so it is removed only when the
//     backend reports it gone through the reap callback. "No second grace
//     window is applied on top of the carrier's." TTL is then ignored. It
//     means nothing with an empty Key (rule 4 already applies no grace).
//   - Candidate is the data payload the substrate entitizes and binds.
type Observation struct {
	Key                    string
	TTL                    time.Duration
	CarrierNativeDeparture bool
	Candidate              types.CandidateData
}

// Backend is the per-backend contract — implementations (mdns, qr, etc.)
// provide Scan / Announce / AnnounceStop. The substrate owns the candidate
// entity store + watchable-prefix wiring; backends just surface raw
// observations.
//
// Scan returns the current set of observations (not yet entitized); the
// substrate handles ToEntity + Put + TreeSet under CandidatePrefix(Kind()).
// Backends may stream new observations between Scan calls via the observe
// callback wired by SetObserveCallback — the same mechanism feeds the
// watchable surface without each consumer needing to invoke `:scan`.
type Backend interface {
	// Kind returns the backend identifier ("mdns", "qr", etc.) — same
	// string that appears in CandidateData.Backend and CandidatePrefix.
	Kind() string

	// Scan returns the current observed candidates honoring the opaque
	// `filter` argument (backends MAY ignore; §3.3). Returning an error
	// surfaces as a substrate error response, NOT silent empty result
	// (§3.3 MUST NOT silently return zero when filter is unparseable).
	Scan(ctx context.Context, filter map[string]cbor.RawMessage) ([]Observation, error)

	// Announce starts advertising the local peer on this backend.
	// `profileRef` is the transport-profile path-segment the candidate
	// should dial back at (NETWORK §6.5).
	Announce(ctx context.Context, profileRef string) error

	// AnnounceStop ends an announce session per §3 / §8.1 symmetric
	// lifecycle. Idempotent on already-stopped sessions.
	AnnounceStop(ctx context.Context, profileRef string) error

	// SetObserveCallback installs the substrate's per-candidate hooks so
	// the backend can push add / remove events into the watchable prefix
	// between Scan calls — backing the reactive-default model per §3.0.
	// `reap` takes an Observation.Key: a departure signal (an mDNS goodbye,
	// §3.0.1 rule 1) names the service, not an entity hash. Called once at
	// backend registration. Backends MAY drop the callbacks (one-shot
	// backends like QR have no streaming surface).
	SetObserveCallback(observe func(Observation), reap func(key string))
}

// OOBBinder is the seam the peer builder injects via SetupStore. Lets
// ext/discovery write candidates to the tree from observe-callback
// goroutines + PromoteSuccessor without importing core/store directly
// (which would tangle the dependency DAG). Real wiring (entity-peer/
// main.go) passes a small adapter over peer.Store() + peer.LocationIndex().
// The substrate chooses the path (CandidateKeyStoragePath for a keyed
// observation, CandidateStoragePath otherwise).
type OOBBinder interface {
	// Bind materializes `ent` (a candidate entity) into the store and
	// binds it at `path`, replacing any prior binding there.
	Bind(path string, ent entity.Entity) error
	// Reap removes the watchable-prefix binding at `path` (live surface)
	// if it still names `expected` — a binding someone else has since
	// replaced is left alone. The content-store entity is NOT removed —
	// historical chain history is retained per §7's knob.
	Reap(path string, expected hash.Hash) error
	// Get reads a candidate entity from the store by content_hash. Used
	// by PromoteSuccessor to read the original candidate before minting
	// the successor. Returns false if not found.
	Get(candidateHash hash.Hash) (entity.Entity, bool)
}

// Handler implements the system/discovery substrate.
type Handler struct {
	mu          sync.RWMutex
	backends    map[string]Backend
	scanCeiling int
	graceWindow time.Duration // 0 = per-observation 2×TTL (§3.0.1 default)
	binder      OOBBinder
	ready       bool
	now         func() time.Time

	// liveMu serializes every watchable-prefix write and reap against the
	// session-local index, so the index and the tree cannot disagree about
	// which entity a path names. Lock order: liveMu, then (briefly) mu —
	// never liveMu while holding mu.
	liveMu  sync.Mutex
	live    map[string]map[string]*liveCandidate // backend → key → entry
	dropped map[string]uint64                    // backend → new candidates refused at the ceiling
	atCeil  map[string]bool                      // backend → currently refusing (log once per episode)
}

// liveCandidate is one entry of the §3.0.1 session-local index: what the
// spec keeps outside the immutable entity (`last_seen`), plus what the
// substrate needs to replace or reap the binding.
type liveCandidate struct {
	path     string
	hash     hash.Hash
	data     types.CandidateData
	lastSeen time.Time
	grace    time.Duration // 0 = never age-reaped (§3.0.1 rule 4)
}

// NewHandler returns a substrate with no backends registered. Wire
// backends via RegisterBackend; wire authority via SetupStore.
func NewHandler() *Handler {
	return &Handler{
		backends:    make(map[string]Backend),
		scanCeiling: DefaultScanCeiling,
		now:         time.Now,
		live:        make(map[string]map[string]*liveCandidate),
		dropped:     make(map[string]uint64),
		atCeil:      make(map[string]bool),
	}
}

// SetGraceWindow overrides the §3.0.1 rule-2 grace window for every
// candidate ("grace_window is operator-configurable"). A non-positive value
// restores the default: 2 × the observation's TTL, bounded by MaxGraceWindow,
// or DefaultGraceWindow when the backend reported none.
func (h *Handler) SetGraceWindow(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if d < 0 {
		d = 0
	}
	h.graceWindow = d
}

// LiveCandidates returns how many candidates are currently bound on the
// watchable prefix for `backend` (the §3.0.1 session-local index).
func (h *Handler) LiveCandidates(backend string) int {
	h.liveMu.Lock()
	defer h.liveMu.Unlock()
	return len(h.live[backend])
}

// DroppedAtCeiling returns how many new candidates for `backend` were not
// written because the watchable session was at its §3.1 ceiling.
func (h *Handler) DroppedAtCeiling(backend string) uint64 {
	h.liveMu.Lock()
	defer h.liveMu.Unlock()
	return h.dropped[backend]
}

// Name implements handler.Handler.
func (h *Handler) Name() string { return "discovery" }

// SetScanCeiling overrides the §3.1 per-scan candidate-count ceiling.
func (h *Handler) SetScanCeiling(n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if n < 1 {
		n = DefaultScanCeiling
	}
	h.scanCeiling = n
}

// RegisterBackend installs a backend. Idempotent: same Kind() replaces.
// The backend's observe callbacks are wired immediately so the watchable
// prefix surface is live the moment a peer-construction registers it.
func (h *Handler) RegisterBackend(b Backend) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.backends[b.Kind()] = b
	b.SetObserveCallback(h.observeCallback(b.Kind()), h.reapCallback(b.Kind()))
}

// Backend returns the backend registered under `kind`.
func (h *Handler) Backend(kind string) (Backend, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	b, ok := h.backends[kind]
	return b, ok
}

// SetupStore wires the OOB binder + marks the substrate ready. Until
// called, ops return 503 — same lifecycle pattern as publishedroot /
// registry. The binder seam keeps core/store out of this package's
// imports (the DAG constraint: handler → store → not ext).
func (h *Handler) SetupStore(b OOBBinder) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.binder = b
	h.ready = true
}

// Manifest declares the three substrate ops + internal-scope per §5.2.
// The default-grant on the two caps (discovery-scan + discovery-announce)
// to the local peer per §4.1 is wired by the peer builder's seed-policy,
// NOT by the manifest's internal_scope (which governs handler-internal
// dispatch authority, not user-facing default-grant).
func (h *Handler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: HandlerPattern,
		Name:    "discovery",
		Operations: map[string]types.HandlerOperationSpec{
			OpScan: {
				InputType:  types.TypeDiscoveryScanRequest,
				OutputType: types.TypeDiscoveryScanResult,
			},
			OpAnnounce: {
				InputType: types.TypeDiscoveryAnnounceRequest,
			},
			OpAnnounceStop: {
				InputType: types.TypeDiscoveryAnnounceStopRequest,
			},
		},
		InternalScope: []types.GrantEntry{
			{
				Handlers:   types.CapabilityScope{Include: []string{HandlerPattern}},
				Resources:  types.CapabilityScope{Include: []string{HandlerPattern, HandlerPattern + "/*"}},
				Operations: types.CapabilityScope{Include: []string{OpScan, OpAnnounce, OpAnnounceStop}},
			},
			{
				// DISCOVERY's own code (core -C Am. 8 §14): the binder
				// materializes and reaps candidates, on announcements other
				// hosts make and on the reaper's timer.
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Operations: types.CapabilityScope{Include: []string{"put"}},
				Resources:  types.CapabilityScope{Include: []string{"system/discovery/candidate/*"}},
			},
		},
	}
}

// RegisterTypes is a no-op — discovery types register centrally in
// core/types.RegisterCoreTypes (D1).
func (h *Handler) RegisterTypes(r *types.TypeRegistry) {}

// Handle dispatches to scan / announce / announce-stop.
func (h *Handler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	h.mu.RLock()
	ready := h.ready
	h.mu.RUnlock()
	if !ready {
		return handler.NewErrorResponse(503, "service_unavailable",
			"discovery substrate not yet wired (SetupStore pending)")
	}
	switch req.Operation {
	case OpScan:
		return h.handleScan(ctx, req)
	case OpAnnounce:
		return h.handleAnnounce(ctx, req)
	case OpAnnounceStop:
		return h.handleAnnounceStop(ctx, req)
	default:
		return handler.NewErrorResponse(501, "unsupported_operation",
			"system/discovery does not support operation: "+req.Operation)
	}
}

// handleScan dispatches `:scan` — backend lookup, snapshot return, write
// candidates into the watchable prefix, enforce §3.1 ceiling with
// non-silent truncation.
func (h *Handler) handleScan(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	var rd types.ScanRequestData
	if err := ecf.Decode(req.Params.Data, &rd); err != nil {
		return handler.NewErrorResponse(400, "invalid_params",
			"failed to decode scan-request: "+err.Error())
	}
	if rd.Backend == "" {
		return handler.NewErrorResponse(400, "invalid_params",
			"scan-request.backend MUST be set")
	}
	b, ok := h.Backend(rd.Backend)
	if !ok {
		return handler.NewErrorResponse(400, "unknown_backend",
			"discovery backend not registered: "+rd.Backend)
	}

	observed, err := b.Scan(ctx, rd.Filter)
	if err != nil {
		// §3.3: MUST NOT silently return zero candidates when filter is
		// unparseable. Backend error surfaces as substrate 500.
		return handler.NewErrorResponse(500, "backend_error",
			"discovery backend "+rd.Backend+" scan failed: "+err.Error())
	}

	ceiling := h.scanCeilingValue()
	truncated := false
	var overflowCode *string
	if len(observed) > ceiling {
		truncated = true
		c := types.DiscoveryErrScanOverflow
		overflowCode = &c
		// §3.1: remaining candidates are dropped from this scan's snapshot
		// (re-invocation with a filter is the user-driven path forward).
		observed = observed[:ceiling]
	}

	// §3.0.1 rule 3: candidates missing from this query age out per rule 2 —
	// sweep first so the snapshot never carries an expired candidate.
	h.ReapExpired()

	snapshot := make([]hash.Hash, 0, len(observed))
	for _, obs := range observed {
		bound, ok, err := h.observe(req.Context, b.Kind(), obs)
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error", err.Error())
		}
		if !ok {
			// §3.1: the watchable session is at its ceiling and this is a
			// new candidate — it is not written, so it cannot be in the
			// snapshot either (a bare hash nothing binds). Not silent.
			truncated = true
			c := types.DiscoveryErrScanOverflow
			overflowCode = &c
			continue
		}
		snapshot = append(snapshot, bound)
	}

	result := types.ScanResultData{
		Candidates: snapshot,
		Truncated:  truncated,
		Code:       overflowCode,
	}
	return handler.NewResponse(200, types.TypeDiscoveryScanResult, result)
}

func (h *Handler) handleAnnounce(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	var rd types.AnnounceRequestData
	if err := ecf.Decode(req.Params.Data, &rd); err != nil {
		return handler.NewErrorResponse(400, "invalid_params",
			"failed to decode announce-request: "+err.Error())
	}
	if rd.Backend == "" || rd.ProfileRef == "" {
		return handler.NewErrorResponse(400, "invalid_params",
			"announce-request.backend + .profile_ref MUST be set")
	}
	b, ok := h.Backend(rd.Backend)
	if !ok {
		return handler.NewErrorResponse(400, "unknown_backend",
			"discovery backend not registered: "+rd.Backend)
	}
	if err := b.Announce(ctx, rd.ProfileRef); err != nil {
		if errors.Is(err, ErrUnknownProfileRef) {
			return handler.NewErrorResponse(400, "invalid_params",
				"announce on "+rd.Backend+": "+err.Error())
		}
		return handler.NewErrorResponse(500, "backend_error",
			"announce on "+rd.Backend+" failed: "+err.Error())
	}
	return &handler.Response{Status: 200}, nil
}

func (h *Handler) handleAnnounceStop(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	var rd types.AnnounceStopRequestData
	if err := ecf.Decode(req.Params.Data, &rd); err != nil {
		return handler.NewErrorResponse(400, "invalid_params",
			"failed to decode announce-stop-request: "+err.Error())
	}
	if rd.Backend == "" || rd.ProfileRef == "" {
		return handler.NewErrorResponse(400, "invalid_params",
			"announce-stop-request.backend + .profile_ref MUST be set")
	}
	b, ok := h.Backend(rd.Backend)
	if !ok {
		return handler.NewErrorResponse(400, "unknown_backend",
			"discovery backend not registered: "+rd.Backend)
	}
	if err := b.AnnounceStop(ctx, rd.ProfileRef); err != nil {
		// §3.3 binds BOTH ops: a profile_ref the backend does not recognize
		// is a caller error on stop exactly as on announce. This mapping was
		// missing — handleAnnounce had it and handleAnnounceStop did not, so
		// every stop failure became a 500 telling the caller to retry
		// something that can never succeed.
		if errors.Is(err, ErrUnknownProfileRef) {
			return handler.NewErrorResponse(400, "unknown_profile_ref",
				"announce-stop on "+rd.Backend+": "+err.Error())
		}
		return handler.NewErrorResponse(500, "backend_error",
			"announce-stop on "+rd.Backend+" failed: "+err.Error())
	}
	return &handler.Response{Status: 200}, nil
}

func (h *Handler) scanCeilingValue() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.scanCeiling
}

// PromoteSuccessor mints a successor candidate per §2.2 — the IDENTIFY-
// complete hook substrate. Callers (the IDENTIFY-completion path) supply
// the original candidate's hash + the verified peer-id + the actual
// IdentityClaim reconstructed from the IDENTIFY result. The successor
// candidate is bound at the watchable prefix; the original remains in
// place as the observation record.
//
// Fail-closed semantics per §2.2.1 + §8.4 MUST NOT:
//   - If the original candidate's IdentityHint is non-nil, the constructed
//     IdentityClaim's content_hash MUST equal that hint. Mismatch returns
//     an error AND leaves the candidate chain unaltered.
//   - If IdentityHint is nil (TOFU), no compare runs — admission rests on
//     the §2 grant decision alone.
//
// Returns the successor candidate's content_hash on success.
func (h *Handler) PromoteSuccessor(
	originalHash hash.Hash,
	identifiedPeerID string,
	actualClaim types.IdentityClaimData,
) (hash.Hash, error) {
	h.mu.RLock()
	ready := h.ready
	binder := h.binder
	h.mu.RUnlock()
	if !ready || binder == nil {
		return hash.Hash{}, fmt.Errorf("discovery substrate not ready (SetupStore pending)")
	}

	ent, ok := binder.Get(originalHash)
	if !ok {
		return hash.Hash{}, fmt.Errorf("original candidate not found in store: %x", originalHash.Bytes())
	}
	original, err := types.CandidateDataFromEntity(ent)
	if err != nil {
		return hash.Hash{}, fmt.Errorf("decode original candidate: %w", err)
	}

	if original.IdentityHint != nil {
		claimEnt, err := actualClaim.ToEntity()
		if err != nil {
			return hash.Hash{}, fmt.Errorf("materialize actual identity-claim: %w", err)
		}
		if claimEnt.ContentHash != *original.IdentityHint {
			// §2.2.1 + §8.4: fail-closed. Do NOT mint a successor; do NOT
			// fall back to a soft warning. Caller MUST refuse admission.
			return hash.Hash{}, fmt.Errorf(
				"identity_hint mismatch: candidate advertised %x, IDENTIFY produced %x — admission MUST fail closed per §2.2.1",
				original.IdentityHint.Bytes(), claimEnt.ContentHash.Bytes())
		}
	}

	successor := types.CandidateData{
		PeerID:       identifiedPeerID,
		Backend:      original.Backend,
		ObservedAt:   uint64(time.Now().UnixMilli()),
		EndpointHint: original.EndpointHint, // inherit — same physical observation
		IdentityHint: original.IdentityHint, // preserved for audit
		Supersedes:   &originalHash,
	}
	successorEnt, err := successor.ToEntity()
	if err != nil {
		return hash.Hash{}, fmt.Errorf("materialize successor candidate: %w", err)
	}
	// A successor is a distinct observation record (§2.2: the original
	// "remains in the tree"), bound at its content hash, not at the
	// original's service key.
	if err := binder.Bind(types.CandidateStoragePath(original.Backend, successorEnt.ContentHash), successorEnt); err != nil {
		return hash.Hash{}, fmt.Errorf("bind successor candidate: %w", err)
	}
	return successorEnt.ContentHash, nil
}

// observeCallback returns a closure backends invoke when a candidate is
// observed between Scan calls (mDNS announcement, post-query response,
// periodic re-browse). Per §3.0 reactive-default model.
func (h *Handler) observeCallback(backend string) func(Observation) {
	return func(obs Observation) {
		_, _, _ = h.observe(nil, backend, obs)
	}
}

// reapCallback returns a closure backends invoke when a candidate departs
// with a signal (§3.0.1 rule 1: mDNS goodbye → immediate removal). The key
// is the Observation.Key the departure names.
func (h *Handler) reapCallback(backend string) func(string) {
	return func(key string) {
		h.liveMu.Lock()
		defer h.liveMu.Unlock()
		h.reapLocked(backend, key)
	}
}

// observe records one sighting in the §3.0.1 session-local index and keeps
// the watchable prefix in step with it. It returns the content hash of the
// entity bound for the candidate, and ok=false when the candidate is new and
// the session is at its §3.1 ceiling (nothing written).
//
//   - Same key, nothing but observed_at changed → `last_seen` refreshed, no
//     write (§3.0.1 rule 3; `last_seen` is not in the entity).
//   - Same key, anything else changed → a new entity REPLACES the binding at
//     the same path.
//   - New key → bound, unless the session is at its ceiling.
func (h *Handler) observe(hctx *handler.HandlerContext, backend string, obs Observation) (hash.Hash, bool, error) {
	h.mu.RLock()
	binder := h.binder
	ceiling := h.scanCeiling
	override := h.graceWindow
	now := h.now()
	h.mu.RUnlock()

	ent, err := obs.Candidate.ToEntity()
	if err != nil {
		return hash.Hash{}, false, fmt.Errorf("materialize candidate entity: %w", err)
	}
	key, path, grace := obs.Key, "", time.Duration(0)
	if key == "" {
		// §3.0.1 rule 4: no stable identity, no departure signal — keyed by
		// content hash and kept until explicit unbind / operator GC.
		key = "content:" + types.PeerIdentityHashHex(ent.ContentHash)
		path = types.CandidateStoragePath(backend, ent.ContentHash)
	} else {
		path = types.CandidateKeyStoragePath(backend, key)
		if !obs.CarrierNativeDeparture {
			grace = graceFor(override, obs.TTL)
		}
	}

	h.liveMu.Lock()
	defer h.liveMu.Unlock()
	byKey := h.live[backend]
	if byKey == nil {
		byKey = make(map[string]*liveCandidate)
		h.live[backend] = byKey
	}
	if cur, ok := byKey[key]; ok {
		cur.lastSeen = now
		cur.grace = grace
		if sameObservation(cur.data, obs.Candidate) {
			return cur.hash, true, nil
		}
		if err := h.writeLocked(hctx, binder, path, ent); err != nil {
			return hash.Hash{}, false, err
		}
		cur.hash, cur.data = ent.ContentHash, obs.Candidate
		return cur.hash, true, nil
	}
	if len(byKey) >= ceiling {
		// §3.1: "When the watchable session is at ceiling, new candidates are
		// NOT written; the impl logs the drop." Logged once per episode so a
		// flooding neighbour cannot turn the ceiling into a log flood.
		h.dropped[backend]++
		if !h.atCeil[backend] {
			h.atCeil[backend] = true
			log.Printf("discovery: %s watchable session at its ceiling (%d candidates); new candidates are not written until one is reaped (§3.1)", backend, ceiling)
		}
		return hash.Hash{}, false, nil
	}
	if err := h.writeLocked(hctx, binder, path, ent); err != nil {
		return hash.Hash{}, false, err
	}
	byKey[key] = &liveCandidate{path: path, hash: ent.ContentHash, data: obs.Candidate, lastSeen: now, grace: grace}
	return ent.ContentHash, true, nil
}

// graceFor is the §3.0.1 rule-2 grace window for one observation: the
// operator override if set, else 2 × the record TTL bounded by
// MaxGraceWindow, else DefaultGraceWindow.
func graceFor(override, ttl time.Duration) time.Duration {
	switch {
	case override > 0:
		return override
	case ttl > 0:
		if g := 2 * ttl; g < MaxGraceWindow {
			return g
		}
		return MaxGraceWindow
	default:
		return DefaultGraceWindow
	}
}

// sameObservation reports whether two sightings differ only in observed_at.
func sameObservation(a, b types.CandidateData) bool {
	if a.PeerID != b.PeerID || a.Backend != b.Backend ||
		!bytes.Equal(a.EndpointHint, b.EndpointHint) {
		return false
	}
	return sameHashPtr(a.IdentityHint, b.IdentityHint) && sameHashPtr(a.Supersedes, b.Supersedes)
}

func sameHashPtr(a, b *hash.Hash) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// ReapExpired removes every candidate whose §3.0.1 rule-2 grace window has
// passed (`now - last_seen > grace_window`). Candidates with no grace window
// (rule 4) are kept. Returns how many were reaped.
func (h *Handler) ReapExpired() int {
	h.mu.RLock()
	now := h.now()
	h.mu.RUnlock()

	h.liveMu.Lock()
	defer h.liveMu.Unlock()
	n := 0
	for backend, byKey := range h.live {
		for key, c := range byKey {
			if c.grace > 0 && now.Sub(c.lastSeen) > c.grace {
				h.reapLocked(backend, key)
				n++
			}
		}
	}
	return n
}

// StartReaper runs ReapExpired every `interval` (DefaultReapInterval when
// non-positive) until ctx is cancelled. §3.0.1 rule 2 must fire with no
// further observation at all — a departed peer sends nothing — so the
// sweep cannot ride the observe path alone.
func (h *Handler) StartReaper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultReapInterval
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				h.ReapExpired()
			}
		}
	}()
}

// reapLocked removes one candidate from the index and the watchable prefix.
// Caller holds liveMu.
func (h *Handler) reapLocked(backend, key string) {
	byKey := h.live[backend]
	c, ok := byKey[key]
	if !ok {
		return
	}
	delete(byKey, key)
	h.atCeil[backend] = false
	h.mu.RLock()
	binder := h.binder
	h.mu.RUnlock()
	if binder != nil {
		if err := binder.Reap(c.path, c.hash); err != nil {
			log.Printf("[discovery] %v", err)
		}
	}
}

// writeLocked binds `ent` at `path`, using the in-flight handler context when
// there is one (per V7 emit-cascade discipline, so subscribers see the write
// in cascade order) and the OOB binder otherwise. Caller holds liveMu.
func (h *Handler) writeLocked(hctx *handler.HandlerContext, binder OOBBinder, path string, ent entity.Entity) error {
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		if binder == nil {
			return fmt.Errorf("bind candidate: no store wired (SetupStore + HandlerContext both empty)")
		}
		return binder.Bind(path, ent)
	}
	if _, err := hctx.Store.Put(ent); err != nil {
		return fmt.Errorf("store candidate entity: %w", err)
	}
	if _, err := hctx.TreeSet(path, ent.ContentHash, "discovery-scan-observe"); err != nil {
		return fmt.Errorf("bind candidate at %s: %w", path, err)
	}
	return nil
}

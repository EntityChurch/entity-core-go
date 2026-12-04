package quorum

import (
	"context"
	"errors"
	"reflect"
	"sync"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
)

const handlerPattern = "system/quorum"

// Handler implements the system/quorum handler per EXTENSION-QUORUM v1.0.
// Provides four operations — :create, :update, :publish, :verify — plus a
// sync hook that keeps a bound event's carried signatures when
// quorum-update / quorum-publish attestations enter the local tree.
//
// The handler depends on ext/attestation (set via SetupAttestation) for
// indexed lookups and for writing quorum-update / quorum-publish
// attestations as system/attestation entities. The dependency is one-way
// per the dependency stack in SYSTEM-IDENTITY-COMPOSITION.md §3.
type Handler struct {
	mu        sync.RWMutex
	cs        store.ContentStore
	li        store.LocationIndex
	peerID    crypto.PeerID
	att       *attestation.Handler
	resolvers *resolverRegistry
	// verifyTap, when set, is called with the hash of every statement
	// verifiedAs is asked to judge. nil outside tests; it is the
	// instrument for proposal POST-0.8.3.31-A E9 (the walk verifies no
	// statement but a quorum-update).
	verifyTap func(hash.Hash)
}

// NewHandler returns a new quorum handler with an empty resolver registry. The "concrete" mode is implicit and not in the registry.
func NewHandler() *Handler {
	return &Handler{
		resolvers: newResolverRegistry(),
	}
}

func (h *Handler) Name() string { return "quorum" }

// SetupStore wires the content store, location index, and local peer ID.
// Required before any operation can run.
func (h *Handler) SetupStore(cs store.ContentStore, li store.LocationIndex, peerID crypto.PeerID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cs = cs
	h.li = li
	h.peerID = peerID
}

// SetupAttestation wires the attestation handler used to write quorum-update
// and quorum-publish attestations and to read the attestation index. Must
// be called before any :update / :publish / CurrentSignerSet call.
func (h *Handler) SetupAttestation(att *attestation.Handler) {
	h.mu.Lock()
	h.att = att
	h.mu.Unlock()
	// An attestation whose attesting party is a quorum is signed by the
	// signer set in effect for it, so that set is what its creating
	// operation keeps, and what every reader of this peer's attestation
	// graph verifies it against (companion DRAFT 3 §0, items 15–16).
	if att != nil {
		att.SetEntitledSigners(h.entitledSigners)
		// companion DRAFT 10 item 26: QUORUM registers into ATTESTATION, as
		// IDENTITY registers its resolver into QUORUM. A second setup of the
		// same index is the same registration, not a second verifier.
		if err := att.Index().RegisterAttestingVerifier(AttestingVerifierName, attestation.AttestingVerifier{
			Claims: func(_ context.Context, cs store.ContentStore, li store.LocationIndex, party hash.Hash) bool {
				return IsQuorumID(cs, li, party)
			},
			Verify: h.verifiedAs,
		}); err != nil && !errors.Is(err, attestation.ErrVerifierAlreadyRegistered) {
			panic("quorum: register attesting verifier: " + err.Error())
		}
	}
}

// AttestingVerifierName is the name QUORUM registers its verifier under
// (ATTESTATION's register_attesting_verifier).
const AttestingVerifierName = "quorum"

// entitledSigners maps an attestation to the signers its attesting party
// entitles: for a quorum, the signer set in effect for this statement
// (signerSetInEffect); otherwise the party itself.
//
// It selects for the keepers only, from bound state together with what the
// same write binds (binds, the write's store.MutationContext.WriteBinds):
// one tree:merge binds a quorum with its update, or an update with its
// predecessor, in map order (companion DRAFT 12 item 34, DRAFT 13 item 42).
// Never from what the write only carries: a predecessor carried and not
// bound would let the caller choose whose signatures are kept. Selecting is
// not counting — keep verifies each signature, and every reader judges over
// bound state.
func (h *Handler) entitledSigners(att types.AttestationData, binds func(hash.Hash) bool) []hash.Hash {
	h.mu.RLock()
	cs, li := h.cs, h.li
	h.mu.RUnlock()
	ctx := context.Background()
	if cs != nil && li != nil {
		sel := selection{binds: binds}
		li = withArrivedQuorum(cs, li, att.Attesting, sel)
		ctx = context.WithValue(ctx, selectionIndexKey{}, li)
		ctx = context.WithValue(ctx, selectionKey{}, sel)
	}
	if cs == nil || li == nil || !IsQuorumID(cs, li, att.Attesting) {
		return []hash.Hash{att.Attesting}
	}
	if isPublishOf(att.Attesting, att) {
		return h.publishEntitled(ensureResolverState(ctx), cs, li, att)
	}
	signers, _, err := h.signerSetInEffect(ctx, cs, li, att.Attesting, att, 0)
	if err != nil {
		return nil
	}
	return signers
}

// selection is a keeper's view: what the write in progress binds.
type selection struct {
	binds func(hash.Hash) bool
}

func (s selection) writeBinds(h hash.Hash) bool { return s.binds != nil && s.binds(h) }

// selectionKey carries the keeper's selection down to ownEventSet.
type selectionKey struct{}

// arrivedQuorum is a LocationIndex that answers one quorum's path from the
// content store when that path is not bound yet and the same write binds
// it. Keeper selection only; never hand it to a reader.
type arrivedQuorum struct {
	store.LocationIndex
	path string
	id   hash.Hash
}

func withArrivedQuorum(cs store.ContentStore, li store.LocationIndex, id hash.Hash, sel selection) store.LocationIndex {
	if id.IsZero() || li.Has(QuorumPath(id)) || !sel.writeBinds(id) {
		return li
	}
	if ent, ok := cs.Get(id); !ok || ent.Type != types.TypeQuorum {
		return li
	}
	return arrivedQuorum{LocationIndex: li, path: QuorumPath(id), id: id}
}

func (a arrivedQuorum) Get(path string) (hash.Hash, bool) {
	if path == a.path {
		return a.id, true
	}
	return a.LocationIndex.Get(path)
}

func (a arrivedQuorum) Has(path string) bool {
	return path == a.path || a.LocationIndex.Has(path)
}

// selectionIndexKey carries entitledSigners' view down the walk and the
// resolvers it reaches, so a statement about an arrived quorum — a cert its
// identity attests, not only its own events — selects by the same view.
type selectionIndexKey struct{}

// selectionIndex is the keeper's view when ctx carries one, else li.
func selectionIndex(ctx context.Context, li store.LocationIndex) store.LocationIndex {
	if ctx != nil {
		if v, ok := ctx.Value(selectionIndexKey{}).(store.LocationIndex); ok {
			return v
		}
	}
	return li
}

// verifiedAs is QUORUM's registered verifier (companion DRAFT 10 item 26): a
// statement is a quorum's when K of the signer set in effect for it signed
// it (signerSetInEffect). ctx is the reader's, and one resolver state spans
// the whole verification, so every resolution it reaches shares one bound
// (companion DRAFT 11 item 29).
//
// A quorum-publish is judged by the chain it is anchored in, not by a set
// in effect for it (companion DRAFT 14 item 41, publishVerifies).
func (h *Handler) verifiedAs(ctx context.Context, cs store.ContentStore, li store.LocationIndex, ref attestation.AttestationRef, party hash.Hash, asOf uint64) bool {
	if h.verifyTap != nil {
		h.verifyTap(ref.Hash)
	}
	ctx = ensureResolverState(ctx)
	if isPublishOf(party, ref.Data) {
		return h.publishVerifies(ctx, cs, li, ref, party, asOf)
	}
	signers, threshold, err := h.signerSetInEffect(ctx, cs, li, party, ref.Data, asOf)
	if err != nil {
		return false
	}
	_, ok := VerifyKOfNSignatures(cs, li, ref.Hash, signers, threshold)
	return ok
}

// signerSetInEffect is the set that judges att as quorumID's statement.
//
// For a statement about one of the quorum's own events E — a successor of
// E, or a revocation of E — it is the set E puts in effect, read from E's
// fields; for a first quorum-update, the quorum entity's own set (companion
// DRAFT 11 item 29; QUORUM §4.2's "validated against the predecessor's
// signer set", §3.3's pinning). It is never current_signer_set at the
// reader's asOf: that answer depends on whether the statement being judged
// counts, and a judge cannot depend on its own verdict. Judging there is
// what made one unsigned successor of an update recurse until go's peer
// process died.
//
// A quorum-update's or the entity's members are resolved by the quorum's
// mode as §4.2's historical rule says: at the statement's not_before when it
// carries one, else at asOf. A quorum-publish's signers are keys — the set
// current_signer_set returned at publication — and nothing resolves them
// again (companion DRAFT 13 item 41): resolving a controller's peer hash
// asks for the controller of a controller and voids every slot.
//
// For anything else the quorum attests — a first quorum-publish included,
// which is about none of the quorum's own events (item 41) —
// current_signer_set at asOf.
func (h *Handler) signerSetInEffect(ctx context.Context, cs store.ContentStore, li store.LocationIndex, quorumID hash.Hash, att types.AttestationData, asOf uint64) ([]hash.Hash, uint64, error) {
	signers, threshold, src, err := h.ownEventSet(ctx, cs, li, quorumID, att)
	if err != nil {
		return nil, 0, err
	}
	switch src {
	case notOwnEvent:
		return h.CurrentSignerSetCtx(ctx, quorumID, asOf)
	case publishedKeys:
		return signers, threshold, nil
	}
	q, err := loadQuorum(cs, li, quorumID)
	if err != nil {
		return nil, 0, err
	}
	mode := q.SignerResolution
	if mode == "" {
		mode = types.SignerResolutionConcrete
	}
	at := asOf
	if att.NotBefore != nil {
		at = *att.NotBefore
	}
	resolved, err := h.resolveSigners(ctx, quorumID, mode, signers, at)
	if err != nil {
		return nil, 0, err
	}
	return resolved, threshold, nil
}

// judgingSet says where ownEventSet's set came from.
type judgingSet int

const (
	notOwnEvent   judgingSet = iota // not about one of the quorum's own events
	memberSet                       // the entity's or a quorum-update's members: resolved by mode
	publishedKeys                   // a quorum-publish's signers: keys, never resolved (item 41)
)

// ErrPredecessorNotBound is a keeper's answer for a statement about an own
// event that is neither bound nor bound by the same write (companion DRAFT
// 13 item 42): nothing is selected, so nothing is kept.
var ErrPredecessorNotBound = errString("quorum_predecessor_not_bound")

// ownEventSet reports whether att is a statement about one of quorumID's
// own events, and if so the set that judges it (item 29) and where that set
// came from. Only a successor or a revocation of the event is about it for
// this purpose (succeedsOrRevokes, proposal POST-0.8.3.31-A E8). Under a keeper's selection (selectionKey), the event must be
// bound or bound by the same write: selecting over a predecessor the request
// only carries would let the caller choose the set (item 42).
func (h *Handler) ownEventSet(ctx context.Context, cs store.ContentStore, li store.LocationIndex, quorumID hash.Hash, att types.AttestationData) ([]hash.Hash, uint64, judgingSet, error) {
	// QUORUM §4.4: about = attested for a revocation, else supersedes. A
	// revocation's supersedes never chooses its judge: taken first, it let a
	// retired set revoke the event that retired it, finally (G-A1).
	var about *hash.Hash
	switch {
	case att.Kind() == types.KindRevocation:
		about = &att.Attested
	case att.Supersedes != nil:
		about = att.Supersedes
	case att.Kind() == types.KindQuorumUpdate && att.Attested == quorumID:
		q, err := loadQuorum(cs, li, quorumID)
		if err != nil {
			return nil, 0, notOwnEvent, err
		}
		return q.Signers, q.Threshold, memberSet, nil
	default:
		return nil, 0, notOwnEvent, nil
	}
	e, err := loadAttestationFromStore(cs, *about)
	if err != nil {
		return nil, 0, notOwnEvent, nil
	}
	if isOwnRevocation(cs, quorumID, e) {
		// companion DRAFT 12 item 33: a quorum's revocation of its own event
		// is final. No statement about it counts — neither a revocation of
		// it nor a successor of it — and no verifier runs for one. Refused
		// here by its fields, before any set is resolved, so the walk never
		// re-enters itself to judge it.
		return nil, 0, notOwnEvent, ErrOwnRevocationIsFinal
	}
	if !isOwnEvent(quorumID, e) || !succeedsOrRevokes(att.Kind()) {
		return nil, 0, notOwnEvent, nil
	}
	if sel, keeping := ctx.Value(selectionKey{}).(selection); keeping {
		if ix := h.attIndex(); (ix == nil || !ix.Has(*about)) && !sel.writeBinds(*about) {
			return nil, 0, notOwnEvent, ErrPredecessorNotBound
		}
	}
	signers, threshold, ok := installedSet(e)
	if !ok {
		return nil, 0, notOwnEvent, errString("quorum_event_malformed")
	}
	if e.Kind() == types.KindQuorumPublish {
		return signers, threshold, publishedKeys, nil
	}
	return signers, threshold, memberSet, nil
}

// attIndex is the attestation index: what is bound, by attestation.
func (h *Handler) attIndex() *attestation.Index {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.att == nil {
		return nil
	}
	return h.att.Index()
}

// ErrOwnRevocationIsFinal is the answer for a statement about a quorum's
// revocation of one of its own events (companion DRAFT 12 item 33).
var ErrOwnRevocationIsFinal = errString("quorum_revocation_is_final")

// isOwnRevocation: e is quorumID's revocation of one of its own events. Read
// from fields alone; whether e itself verifies is the walk's question.
func isOwnRevocation(cs store.ContentStore, quorumID hash.Hash, e types.AttestationData) bool {
	if e.Kind() != types.KindRevocation || e.Attesting != quorumID {
		return false
	}
	target, err := loadAttestationFromStore(cs, e.Attested)
	return err == nil && isOwnEvent(quorumID, target)
}

// succeedsOrRevokes: a statement of this kind is judged by the set of the
// own event it is about (QUORUM §4.4 case 3). Proposal POST-0.8.3.31-A E8:
// only a quorum-update succeeds an event and only a revocation revokes one;
// any other kind whose supersedes names an own event is the quorum's current
// statement (case 5) — otherwise a retired set signs anything as the quorum
// by naming the update that installed it. Case 1 still runs first for every
// kind. A quorum-publish is never judged here (case 2, publishVerifies); it
// is admitted only for the keeper's selection of its predecessor's keys
// (publishEntitled, §4.2.2 "for a publish, §3.3's entitled signers").
func succeedsOrRevokes(kind string) bool {
	return kind == types.KindQuorumUpdate || kind == types.KindRevocation || kind == types.KindQuorumPublish
}

// isOwnEvent: e is one of quorumID's quorum-update or quorum-publish events.
func isOwnEvent(quorumID hash.Hash, e types.AttestationData) bool {
	k := e.Kind()
	return (k == types.KindQuorumUpdate || k == types.KindQuorumPublish) &&
		e.Attesting == quorumID && e.Attested == quorumID
}

// RegisterResolver registers a signer-resolution mode handler against the
// pluggable resolver hook per §5.2. The "concrete" mode is built in and
// MUST NOT be re-registered. EXTENSION-IDENTITY v3.3 calls this on its
// configure operation to register "identity-resolved".
//
// Per PROPOSAL-SYSTEM-PEER-RENAME-AND-SUBSTRATE-CLEANUP §PR-6 (multi-
// registration semantics): registering a mode that is already registered
// returns *ResolverAlreadyRegisteredError. Implementations MUST NOT
// silently replace, override, or stack handlers. Replacement requires
// unregistration first (out of scope for v2).
func (h *Handler) RegisterResolver(mode string, fn SignerResolver) error {
	return h.resolvers.register(mode, fn)
}

// Manifest returns the handler's self-description per §6.
func (h *Handler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: handlerPattern,
		Name:    "quorum",
		Operations: map[string]types.HandlerOperationSpec{
			"create": {
				InputType:  types.TypeQuorumCreateRequest,
				OutputType: types.TypeQuorumCreateResult,
			},
			"update": {
				InputType:  types.TypeQuorumUpdateRequest,
				OutputType: types.TypeQuorumUpdateResult,
			},
			"publish": {
				InputType:  types.TypeQuorumPublishRequest,
				OutputType: types.TypeQuorumPublishResult,
			},
			"verify": {
				InputType:  types.TypeQuorumVerifyRequest,
				OutputType: types.TypeQuorumVerifyResult,
			},
		},
		// The serve bound (§6.8 row 1): create, update and publish bind at
		// paths they derive — the quorum's, and an event beneath it — each
		// checked against the caller (ops.go). A bound confers nothing and
		// the own grant stays absent; without this the bound admitted
		// nothing and every check refused. The event pattern is named as
		// companion DRAFT 14 item 44 writes it, though system/quorum/*
		// already covers it here.
		MaxScope: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
			Operations: types.CapabilityScope{Include: []string{"create", "update", "publish"}},
			Resources:  types.CapabilityScope{Include: []string{"system/quorum/*", "system/quorum/*/event/*"}},
		}},
	}
}

// RegisterTypes registers the quorum extension's types with the registry.
func (h *Handler) RegisterTypes(r *types.TypeRegistry) {
	r.ReflectType(types.TypeQuorum, reflect.TypeOf(types.QuorumData{}))
	r.ReflectType(types.TypeQuorumCreateRequest, reflect.TypeOf(types.QuorumCreateRequestData{}))
	r.ReflectType(types.TypeQuorumCreateResult, reflect.TypeOf(types.QuorumCreateResultData{}))
	r.ReflectType(types.TypeQuorumUpdateRequest, reflect.TypeOf(types.QuorumUpdateRequestData{}))
	r.ReflectType(types.TypeQuorumUpdateResult, reflect.TypeOf(types.QuorumUpdateResultData{}))
	r.ReflectType(types.TypeQuorumPublishRequest, reflect.TypeOf(types.QuorumPublishRequestData{}))
	r.ReflectType(types.TypeQuorumPublishResult, reflect.TypeOf(types.QuorumPublishResultData{}))
	r.ReflectType(types.TypeQuorumVerifyRequest, reflect.TypeOf(types.QuorumVerifyRequestData{}))
	r.ReflectType(types.TypeQuorumVerifyResult, reflect.TypeOf(types.QuorumVerifyResultData{}))
}

// Handle dispatches to the appropriate operation.
func (h *Handler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	switch req.Operation {
	case "create":
		return h.handleCreate(ctx, req)
	case "update":
		return h.handleUpdate(ctx, req)
	case "publish":
		return h.handlePublish(ctx, req)
	case "verify":
		return h.handleVerify(ctx, req)
	default:
		return handler.NewErrorResponse(501, "unsupported_operation",
			"system/quorum does not support operation: "+req.Operation)
	}
}

// KeepBeforeBind is quorum's pre-bind hook (store.NamedPreBindHook): for a
// sync-arrived quorum-update or quorum-publish, the receiving side keeps the
// signatures by the set in effect that the binding request carries BEFORE the
// binding that makes the attestation reachable, holding it under a retention
// until then (companion DRAFT 9 items 6 and 22: retain, keep, bind, release).
// The keep in OnTreeChange stays, idempotent, for a tree with no pre-bind
// hook wired.
func (h *Handler) KeepBeforeBind(evt store.TreeChangeEvent) func() {
	if evt.Hash.IsZero() || evt.Context == nil || evt.Context.KeepCarried == nil {
		return nil
	}
	h.mu.RLock()
	cs := h.cs
	att := h.att
	h.mu.RUnlock()
	if cs == nil || att == nil {
		return nil
	}
	ent, ok := cs.Get(evt.Hash)
	if !ok || ent.Type != types.TypeAttestation {
		return nil
	}
	a, err := types.AttestationDataFromEntity(ent)
	if err != nil {
		return nil
	}
	if kind := a.Kind(); kind != types.KindQuorumUpdate && kind != types.KindQuorumPublish {
		return nil
	}
	if a.Attesting != a.Attested {
		return nil
	}
	prevSigners := h.entitledSigners(a, evt.Context.WriteBinds)
	if len(prevSigners) == 0 {
		return nil
	}
	release, err := handler.RetainAhead(store.DurableContent(cs), evt.Hash)
	if err != nil {
		return release
	}
	for _, s := range prevSigners {
		_, _ = evt.Context.KeepCarried(evt.Hash, s)
	}
	return release
}

// OnTreeChange is the quorum handler's sync hook. When a quorum-update or
// quorum-publish is bound, from any source, the receiving side keeps the
// signatures by the set in effect that the binding request carries (companion
// DRAFT 4 item 22). It no longer validates or invalidates anything: there is
// no cache, and the walk verifies every link at read (companion DRAFT 11 item
// 30), so whether this binding counts is decided by the next call, which is
// also what makes a late-signed update take effect.
func (h *Handler) OnTreeChange(evt store.TreeChangeEvent) *store.ConsumerResult {
	h.mu.RLock()
	cs := h.cs
	li := h.li
	att := h.att
	h.mu.RUnlock()
	if cs == nil || li == nil || att == nil {
		return nil
	}
	if evt.ChangeType == store.ChangeDeleted {
		return nil
	}
	if evt.Hash.IsZero() {
		return nil
	}
	ent, ok := cs.Get(evt.Hash)
	if !ok || ent.Type != types.TypeAttestation {
		return nil
	}
	a, err := types.AttestationDataFromEntity(ent)
	if err != nil {
		return nil
	}
	kind := a.Kind()
	if kind != types.KindQuorumUpdate && kind != types.KindQuorumPublish {
		return nil
	}
	// Self-attestation: attesting == attested == quorum_id per §3.2 / §3.3.
	quorumID := a.Attesting
	if quorumID != a.Attested {
		return nil
	}

	var binds func(hash.Hash) bool
	if evt.Context != nil {
		binds = evt.Context.WriteBinds
	}
	prevSigners := h.entitledSigners(a, binds)
	// The receiving side keeps what it relies on (companion DRAFT 4 item
	// 22): the signatures by the set in effect that the binding request
	// carries, through keep, before K-of-N is counted on them. That is the
	// RESOLVED set, the one attestation's create keeps for: under
	// identity-resolved the carried signatures are the controllers', and
	// keeping by the member set kept nothing a synced update needs.
	if evt.Context != nil && evt.Context.KeepCarried != nil {
		for _, s := range prevSigners {
			_, _ = evt.Context.KeepCarried(evt.Hash, s)
		}
	}
	return nil
}

func loadAttestationFromStore(cs store.ContentStore, h hash.Hash) (types.AttestationData, error) {
	ent, ok := cs.Get(h)
	if !ok {
		return types.AttestationData{}, errString("attestation_not_found")
	}
	if ent.Type != types.TypeAttestation {
		return types.AttestationData{}, errString("not_an_attestation")
	}
	return types.AttestationDataFromEntity(ent)
}

type errString string

func (e errString) Error() string { return string(e) }

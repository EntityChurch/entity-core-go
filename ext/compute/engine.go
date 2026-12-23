package compute

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"log"
	"strings"
	"sync"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

const subgraphPrefix = "system/compute/processes/"

type dependencyEntry struct {
	ExpressionURI string
	SubgraphPath  string
}

// Engine manages reactive compute subgraphs and handles install/uninstall operations.
type Engine struct {
	mu              sync.RWMutex
	store           store.ContentStore
	locationIndex   store.LocationIndex
	localPeerID     string
	dependencyIndex map[string][]dependencyEntry
	debugLog        *log.Logger

	// own is COMPUTE's own-code index (core -C Am. 8 §14): the engine's
	// bookkeeping (a subgraph's freeze) goes through it, judged against
	// COMPUTE's grant. ownIdentity is what the grant is verified under
	// (SetOwnCodeIdentity, else derived from the peer id). Guarded by ownMu.
	ownMu       sync.Mutex
	own         *handler.OwnCode
	ownPeer     string
	ownIdentity hash.Hash
}

// SetOwnCodeIdentity names this peer's system/peer hash, which COMPUTE's own
// grant is verified under.
func (e *Engine) SetOwnCodeIdentity(identity hash.Hash) {
	e.ownMu.Lock()
	e.ownIdentity, e.own = identity, nil
	e.ownMu.Unlock()
}

// ownIndex is the index the engine's own code writes through: the peer's,
// judged against COMPUTE's grant (handler.OwnCode).
func (e *Engine) ownIndex() store.LocationIndex {
	if e.locationIndex == nil {
		return nil
	}
	e.ownMu.Lock()
	defer e.ownMu.Unlock()
	if e.own == nil || e.ownPeer != e.localPeerID {
		identity := e.ownIdentity
		if identity.IsZero() && e.localPeerID != "" {
			identity, _ = types.ComputePeerIdentityHashFromPeerID(crypto.PeerID(e.localPeerID))
		}
		e.own, e.ownPeer = handler.NewOwnCode(e.store, e.locationIndex, crypto.PeerID(e.localPeerID), identity, "system/compute"), e.localPeerID
	}
	return e.own.Index()
}

// armed reports whether the subgraph record bound at qualifiedPath is one
// install wrote: a retention generation is held at its path under
// handler.InstallationAuthority(the record). Only such a record arms its
// installation (binding-admits Am. 7 §20.1): a record bound by tree put,
// naming a token install retained for another principal beside a result path
// or a sealed set of its own choosing, runs nothing. A content store that
// keeps no retentions can say nothing, and the record is not trusted.
//
// The generation survives a freeze, which rebinds the record with a new
// status, so the record must also carry the mark of COMPUTE's own last write
// at the path (handler.RecordWritten): the active record a freeze replaced,
// bound again by a put, re-evaluates nothing (binding-admission §24.1, row
// ARM-REPLAY-1). bound is the record's hash as the path binds it.
func (e *Engine) armed(qualifiedPath string, sg types.ComputeSubgraphData, bound hash.Hash) (bool, error) {
	a := handler.InstallationAuthority(sg)
	if a == "" {
		return false, nil
	}
	abs := capability.Canonicalize(qualifiedPath, crypto.PeerID(e.localPeerID))
	ok, err := store.RetainsUnder(store.DurableContent(e.store), store.BoundEffect(abs, a))
	if err != nil || !ok {
		return ok, err
	}
	return handler.RecordWritten(e.store, abs, bound)
}

// resultWriteCovered reports whether the installer's token covers a write at
// the result path, with COMPUTE's serve bound as the ceiling (core §6.8 row 1,
// check_caller_path): the result is written on the installer's stored
// authority, never on COMPUTE's (arch -10-s G-10g-3). It reads coverage only;
// the token's liveness gates the evaluation (§7.2), and a failed token's
// installation_grant_invalid notice is still written where it reached.
func (e *Engine) resultWriteCovered(grant hash.Hash, resultPath string) bool {
	ent, ok, err := store.GetEntityChecked(e.store, grant)
	if err != nil || !ok {
		return false
	}
	capData, err := capability.DecodeCapability(ent)
	if err != nil {
		return false
	}
	granter, err := capability.ResolveGranterPeerID(capData.Granter, e.store, crypto.PeerID(e.localPeerID))
	if err != nil {
		return false
	}
	return capability.CheckCallerPathBounded("put", resultPath, capData, reactiveServeBound(), "system/tree", crypto.PeerID(e.localPeerID), granter)
}

// NewEngine creates a compute engine.
func NewEngine(cs store.ContentStore, li store.LocationIndex, debugLog *log.Logger) *Engine {
	return &Engine{
		store:           cs,
		locationIndex:   li,
		dependencyIndex: make(map[string][]dependencyEntry),
		debugLog:        debugLog,
	}
}

// SetLocalPeerID sets the peer identity after construction.
func (e *Engine) SetLocalPeerID(peerID string) {
	e.localPeerID = peerID
}

// SetLocationIndex replaces the engine's location index. Called after peer
// construction to inject the NotifyingLocationIndex so that result writes
// trigger the sync hook cascade (enabling multi-stage reactive chains).
func (e *Engine) SetLocationIndex(li store.LocationIndex) {
	e.locationIndex = li
}

func (e *Engine) debugf(format string, args ...interface{}) {
	if e.debugLog != nil {
		e.debugLog.Printf("[compute] "+format, args...)
	}
}

// --- Install / Uninstall ---

func (e *Engine) HandleInstall(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context

	// V7 §3.2 path-as-resource: root expression path is drawn from
	// effective_targets (§5.2, 0.8.2.20), never resource.Targets[0]. §3.3's
	// cardinality on the effective set gives the split (path_required /
	// ambiguous_resource / malformed_resource).
	rootPath, resp := hctx.ResourceSubject("system/compute:install")
	if resp != nil {
		return resp, nil
	}

	var params types.ComputeInstallRequestData
	if err := ecf.Decode(req.Params.Data, &params); err != nil {
		return handler.NewErrorResponse(400, ErrInvalidExpression, "Invalid install request: "+err.Error())
	}

	exprHash, ok := hctx.LocationIndex.Get(rootPath)
	if !ok {
		return handler.NewErrorResponse(404, ErrNotFound, "No expression at path: "+rootPath)
	}
	expression, ok := hctx.Store.Get(exprHash)
	if !ok {
		return handler.NewErrorResponse(404, ErrNotFound, "No expression at path: "+rootPath)
	}
	if !IsComputeExpression(expression) {
		return handler.NewErrorResponse(400, ErrInvalidExpression,
			"Entity at path is not a compute expression: "+expression.Type)
	}

	// Phase 1: Audit subgraph for impure operations.
	audit := auditSubgraph(expression, hctx.Store, rootPath, e.localPeerID, installAuditConfig(hctx))

	// Structural rejection: F5 (PROPOSAL-COMPUTE-APPLY-RESOURCE-CEILING),
	// CP1 (PROPOSAL-COHERENT-CAPABILITY-AUTHORITY), or other static-shape
	// errors the walker raises. Status carries 400/403/404 per the rule
	// that fired.
	if audit.Err != nil {
		status := audit.Err.Status
		if status == 0 {
			status = 400
		}
		return handler.NewErrorResponse(status, audit.Err.Code, audit.Err.Message)
	}

	// Phase 2: the caller's capability MUST cover every impure operation. An
	// absent, undecodable or unresolvable caller capability has no grants — fail
	// CLOSED (0.8.3.17 §6.5 "an absent authority has no grants — fail closed";
	// EXTENSION-COMPUTE 3.34: an uncovered caller is 403 capability_denied). The
	// coverage checks used to be SKIPPED when the cap was zero or failed to decode,
	// which was fail-open — latent (the wire decodes it first, an SDK entry with a
	// zero cap that is not the peer's own act is refused at L1, and a
	// sub-dispatch's CallerCapability is its authority, never zero: -C Am. 6 row
	// 64, Am. 7 §13.1), but rust refuses it and go was the outlier. A peer-root
	// dispatch (the peer's own act, zero cap) does reach here, and is refused. Decode once here and reuse across the three coverage blocks below.
	callerCap := hctx.CallerCapability
	if callerCap.ContentHash.IsZero() {
		return handler.NewErrorResponse(403, ErrCapabilityDenied,
			"compute install requires a caller capability covering its impure operations")
	}
	capData, err := capability.DecodeCapability(callerCap)
	if err != nil {
		return handler.NewErrorResponse(403, ErrCapabilityDenied,
			"caller capability does not decode: "+err.Error())
	}
	granterPeerID, gerr := capability.ResolveGranterPeerID(capData.Granter, hctx.Store, hctx.LocalPeerID)
	if gerr != nil {
		return handler.NewErrorResponse(403, ErrCapabilityDenied,
			"granter unresolvable: "+gerr.Error())
	}
	// The audited reads, the result write and the audited writes are tree
	// accesses, so each is checked in the system/tree frame (core §6.3 *The
	// handler frame*; EXTENSION-COMPUTE install pseudocode), as the data-hash
	// hint check below is — never in compute's own (arch -07-h §2 item 1,
	// FM-07c-1).
	for _, path := range audit.ReadPaths {
		if !capability.CheckCallerPathBounded("get", path, capData, hctx.ServeBound, "system/tree", hctx.LocalPeerID, granterPeerID) {
			return handler.NewErrorResponse(403, ErrCapabilityDenied,
				"Caller capability does not cover read: "+path)
		}
	}
	for _, target := range audit.HandlerTargets {
		// PROPOSAL-COMPUTE-APPLY-RESOURCE-CEILING F3: check the actual
		// static resource against the caller cap. Dynamic resources
		// (target.Resource == nil) defer to runtime — the resource
		// dimension is unchecked here, matching V7 §5.2.
		exec := types.ExecuteData{
			Operation: target.Operation,
			Resource:  target.Resource,
		}
		var keys []string
		if hctx.ConstraintKeysOf != nil {
			keys = hctx.ConstraintKeysOf(target.Path)
		}
		if !capability.CheckPermissionForHandler(exec, capData, target.Path, hctx.LocalPeerID, granterPeerID, keys) {
			return handler.NewErrorResponse(403, ErrCapabilityDenied,
				"Caller capability does not cover handler: "+target.Path+"."+target.Operation)
		}
	}

	resultPath := params.ResultPath
	if resultPath == "" {
		resultPath = rootPath + "/result"
	}

	if !capability.CheckCallerPathBounded("put", resultPath, capData, hctx.ServeBound, "system/tree", hctx.LocalPeerID, granterPeerID) {
		return handler.NewErrorResponse(403, ErrCapabilityDenied,
			"Caller capability does not cover result write: "+resultPath)
	}
	for _, path := range audit.WritePaths {
		if !capability.CheckCallerPathBounded("put", path, capData, hctx.ServeBound, "system/tree", hctx.LocalPeerID, granterPeerID) {
			return handler.NewErrorResponse(403, ErrCapabilityDenied,
				"Caller capability does not cover write: "+path)
		}
	}

	// Phase 2b: Validate compute/lookup/hash data references (D5/D6).
	// install's authorizing entry is the one every re-evaluation re-derives
	// (installationEntry, §7.2's install_entry_of). Content-store access is
	// asked only by naming it (companion DRAFT 3 §2) and refuses: named
	// under no entry carrying it, the install is refused 403; not named, a
	// hint-less lookup has no authorization path.
	asksCS := params.ContentStoreAccess
	_, entryOK := e.installationEntry(callerCap, rootPath, asksCS)
	if asksCS && !entryOK {
		return contentStoreRefused(), nil
	}
	installAllowance := asksCS
	var authorizedDataHashes []hash.Hash
	for _, entry := range audit.DataHashes {
		if entry.Path != "" {
			treeHash, pathOk := hctx.LocationIndex.Get(entry.Path)
			if !pathOk {
				return handler.NewErrorResponse(404, ErrNotFound,
					"No entity at hint path: "+entry.Path)
			}
			if treeHash != entry.Hash {
				return handler.NewErrorResponse(400, "hash_mismatch",
					"Entity at "+entry.Path+" has different hash than expression references")
			}
			if !capability.CheckCallerPathBounded("get", entry.Path, capData, hctx.ServeBound, "system/tree", hctx.LocalPeerID, granterPeerID) {
				return handler.NewErrorResponse(403, ErrCapabilityDenied,
					"Caller grant does not cover tree GET at: "+entry.Path)
			}
			authorizedDataHashes = append(authorizedDataHashes, entry.Hash)
		} else if !installAllowance {
			// No path hint, and install's authorizing entry carries no
			// content_store_access (EXTENSION-COMPUTE §3.3 Phase 2b).
			return handler.NewErrorResponse(400, "no_authorization_path",
				"compute/lookup/hash without path hint requires content_store_access")
		}
		// No path hint, and install's authorizing entry carries the
		// allowance (arch COMPUTE C2, DRAFT 1): every evaluation of this
		// installation resolves the hash at Tier 0 reading the same entry
		// (§7.2), so there is nothing to authorize here.
	}

	// Phase 3: Create subgraph metadata.
	subgraphID := deterministicID(rootPath)
	subgraphPath := subgraphPrefix + subgraphID

	subgraphData := types.ComputeSubgraphData{
		RootExpressionPath:   rootPath,
		RootExpression:       expression.ContentHash,
		InstallationGrant:    callerCap.ContentHash,
		InstalledBy:          hctx.AuthorHash,
		ResultPath:           resultPath,
		Status:               "active",
		AuthorizedDataHashes: authorizedDataHashes,
		ContentStoreAccess:   asksCS,
	}
	subgraphEnt, err := subgraphData.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "Failed to create subgraph entity")
	}
	subgraphHash, err := hctx.Store.Put(subgraphEnt)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "Failed to store subgraph entity")
	}

	// Keep the installation grant with its whole chain: re-evaluation
	// dispatches through verify_request long after this request, which
	// carries nothing then (companion DRAFT 4 item 20). Every link, the
	// identities they name, and each link's granter signatures, through keep.
	//
	// The chain is retained under this installation's generation: its
	// subgraph path and its authority, the record this install writes, its
	// status aside (companion DRAFT 9 item 6; binding-admits Am. 7 §20.1). The
	// generation is what arms the record: re-evaluation runs only a record
	// with one, so a record no install wrote runs nothing. It is
	// retained before the subgraph is bound; once the binding commits, the
	// generation of any installation it replaced ends (a link both chains
	// hold stays held); if this install fails before then, its own
	// generation ends and the installation already bound holds what it held.
	// §3.4's uninstall, or any write that unbinds the subgraph, ends it.
	retention, err := hctx.BeginBoundRetention(store.QualifyPath(e.localPeerID, subgraphPath),
		handler.InstallationAuthority(subgraphData))
	if err != nil {
		return handler.NewErrorResponse(500, "storage_error", err.Error())
	}
	defer retention.Abandon()
	effect := retention.Effect()
	if err := hctx.KeepCapability(callerCap, effect); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "keep the installation grant's chain: "+err.Error())
	}

	// Persist any embedded compute/apply.capability cap entities and their
	// authority chains so reactive re-evaluation can resolve them later
	// (chain-entity persistence). Chains were collected end-to-end at audit
	// time via CheckCreatorAuthority, so persistence is a flat write loop.
	// Their links' signatures are kept too (item 20), so a re-evaluation
	// verifies with nothing carried.
	if err := hctx.KeepChain(audit.EmbeddedCaps, effect); err != nil {
		return handler.NewErrorResponse(500, "internal_error", err.Error())
	}

	// The record is marked as the one install wrote, so it arms only until
	// it is replaced or consumed (binding-admission §24.1).
	mark, err := hctx.BeginWrittenRecord(store.QualifyPath(e.localPeerID, subgraphPath), subgraphHash)
	if err != nil {
		return handler.NewErrorResponse(500, "storage_error", "mark subgraph: "+err.Error())
	}
	defer mark.Abandon()
	if _, err := hctx.TreeSet(store.QualifyPath(e.localPeerID, subgraphPath), subgraphHash, "install"); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "bind subgraph: "+err.Error())
	}
	if err := mark.Bound(); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "mark subgraph: "+err.Error())
	}
	if err := retention.Bound(); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "release the replaced installation's chain: "+err.Error())
	}

	// Phase 4: Register dependencies.
	e.registerSubgraphDependencies(subgraphPath, rootPath, expression)

	e.debugf("installed subgraph %s for expression at %s → result at %s", subgraphPath, rootPath, resultPath)

	resultData := types.ComputeInstallResultData{
		SubgraphPath: subgraphPath,
		ImpureOperations: map[string]interface{}{
			"read_paths":      audit.ReadPaths,
			"handler_targets": audit.HandlerTargets,
			"write_paths":     audit.WritePaths,
		},
		ResultPath: resultPath,
	}
	resultEnt, err := resultData.ToEntity()
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "Failed to create install result")
	}
	return &handler.Response{Status: 200, Result: resultEnt}, nil
}

func (e *Engine) HandleUninstall(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context

	// V7 §3.2 path-as-resource: subgraph path is drawn from effective_targets
	// (§5.2, 0.8.2.20), never resource.Targets[0]. Uninstall takes no params
	// (empty primitive/any per the empty-params wire shape). §3.3's cardinality
	// on the effective set gives the split.
	subgraphPath, resp := hctx.ResourceSubject("system/compute:uninstall")
	if resp != nil {
		return resp, nil
	}
	// An absolute subject passes through and is this peer's or no
	// installation here; only a peer-relative one is qualified. Qualifying an
	// absolute one named /{peer}//{peer}/… and answered 404 for the
	// installation it named.
	if ns, bare := store.SplitNamespace(subgraphPath); ns != "" {
		if ns != e.localPeerID {
			return handler.NewErrorResponse(404, ErrNotFound, "No installed subgraph at path: "+subgraphPath)
		}
		subgraphPath = bare
	}

	qualifiedPath := store.QualifyPath(e.localPeerID, subgraphPath)
	sgHash, ok := hctx.LocationIndex.Get(qualifiedPath)
	if !ok {
		return handler.NewErrorResponse(404, ErrNotFound, "No installed subgraph at path: "+subgraphPath)
	}
	sgEnt, ok := hctx.Store.Get(sgHash)
	if !ok || sgEnt.Type != types.TypeComputeSubgraph {
		return handler.NewErrorResponse(404, ErrNotFound, "No installed subgraph at path: "+subgraphPath)
	}

	// Unbind first: a store failure answers 500 storage_error with the
	// installation still bound and still loaded (core -K K8).
	if _, _, _, err := hctx.TreeRemove(qualifiedPath, "uninstall"); err != nil {
		return nil, err
	}
	e.removeSubgraph(subgraphPath)
	// The installation's authority ends here, and so does its retention of
	// the chain (companion DRAFT 8 item 20): every generation at the path, and
	// the pre-generation effect name a store written before DRAFT 9 holds.
	if err := hctx.ReleaseBound(qualifiedPath); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "release the installation's chain: "+err.Error())
	}
	if err := hctx.ReleaseEffect(store.EffectAt("compute", qualifiedPath)); err != nil {
		return handler.NewErrorResponse(500, "storage_error", "release the installation's chain: "+err.Error())
	}

	e.debugf("uninstalled subgraph %s", subgraphPath)
	return &handler.Response{Status: 200}, nil
}

// --- Reactive Mode ---

// OnTreeChange is the sync hook for reactive re-evaluation.
func (e *Engine) OnTreeChange(evt store.TreeChangeEvent) *store.ConsumerResult {
	e.mu.RLock()
	entries := e.dependencyIndex[evt.Path]
	e.mu.RUnlock()

	if len(entries) == 0 {
		return nil
	}

	for _, entry := range entries {
		e.reEvaluate(entry.ExpressionURI, entry.SubgraphPath, evt)
	}
	return nil
}

func (e *Engine) reEvaluate(expressionURI, subgraphPath string, evt store.TreeChangeEvent) {
	qualifiedSGPath := store.QualifyPath(e.localPeerID, subgraphPath)
	sgHash, ok := e.locationIndex.Get(qualifiedSGPath)
	if !ok {
		e.removeSubgraph(subgraphPath)
		return
	}
	sgEnt, ok := e.store.Get(sgHash)
	if !ok || sgEnt.Type != types.TypeComputeSubgraph {
		e.removeSubgraph(subgraphPath)
		return
	}
	var sgData types.ComputeSubgraphData
	if err := ecf.Decode(sgEnt.Data, &sgData); err != nil {
		return
	}
	if sgData.Status == "frozen" {
		return
	}
	switch ok, err := e.armed(qualifiedSGPath, sgData, sgHash); {
	case err != nil:
		e.debugf("re-evaluation of %s not run: whether install wrote its record could not be read (%v)", subgraphPath, err)
		return
	case !ok:
		log.Printf("[compute] the subgraph record at %s is not one install wrote: it runs nothing (binding-admits Am. 7 §20.1)", qualifiedSGPath)
		e.removeSubgraph(subgraphPath)
		return
	}

	// Check cascade depth.
	var cascadeDepth uint64
	if evt.Context != nil && evt.Context.CascadeDepth != nil {
		cascadeDepth = *evt.Context.CascadeDepth
	}
	if cascadeDepth >= DefaultMaxCascadeDepth {
		e.freezeSubgraph(qualifiedSGPath, sgData, "cascade_limit",
			"Cascade depth exceeded during reactive re-evaluation", expressionURI, evt)
		return
	}

	// The installation token is stored authority (core §6.5), and this is
	// its later use: verify it from what install persisted before the
	// evaluation runs (EXTENSION-COMPUTE reactive re-evaluation proposal §3,
	// B-455): held, every link held and a system/capability/token, every link
	// in its interval, none revoked, its root's issuance record held. Nothing
	// on the reactive road reaches verify_request — lookup/tree is a coverage
	// check, the result write is a tree write, an in-process sub-dispatch is
	// gated on a handler's grant — so this is the only place a revocation of
	// the installation ends it. Until then only expiry was read here, and a
	// revoked installation re-evaluated for as long as its dependencies moved.
	//
	// A refusal freezes; a read that fails does not (compute Am. 1 §9.1,
	// EXTENSION-COMPUTE 3.40 §7.2, row CR-3). A failed read is no verdict on
	// the token, and recovery from a freeze is re-installation, so this
	// re-evaluation does not run, writes nothing, and leaves the subgraph
	// active: the next trigger verifies again.
	if err := capability.StoredAuthorityLive(e.store, e.locationIndex, sgData.InstallationGrant); err != nil {
		if errors.Is(err, ecerrors.ErrStorage) {
			e.debugf("re-evaluation of %s not run: the installation grant could not be read (%v); the subgraph stays active", subgraphPath, err)
			return
		}
		e.freezeSubgraph(qualifiedSGPath, sgData, ErrInstallationGrantInvalid,
			"Installation grant invalid: "+err.Error(), expressionURI, evt)
		return
	}
	grantEnt, grantOk, readErr := store.GetEntityChecked(e.store, sgData.InstallationGrant)
	if readErr != nil {
		e.debugf("re-evaluation of %s not run: the installation grant could not be read (%v); the subgraph stays active", subgraphPath, readErr)
		return
	}
	if !grantOk {
		e.freezeSubgraph(qualifiedSGPath, sgData, ErrInstallationGrantInvalid,
			"Installation grant missing", expressionURI, evt)
		return
	}
	// The budget is the terms of the entry that authorized the access the
	// installation made (core -G G4 as Amendment 3 §12 reads it; -P DRAFT 3):
	// install's authorizing entry, re-derived by the same rule over the same
	// request and the same ask, since the token is signed and its grants'
	// order is fixed. An
	// installation whose token no longer authorizes its install has no
	// authority to run under.
	// What install asked is recorded on the subgraph (go's reading of
	// companion DRAFT 3, routed), so the entry re-derived is the one
	// install chose.
	asksCS := sgData.ContentStoreAccess
	installEntry, ok := e.installationEntry(grantEnt, sgData.RootExpressionPath, asksCS)
	if !ok {
		e.freezeSubgraph(qualifiedSGPath, sgData, ErrInstallationGrantInvalid,
			"Installation grant no longer authorizes install at "+sgData.RootExpressionPath, expressionURI, evt)
		return
	}

	// The installation runs the expression install audited, never another
	// (EXTENSION-COMPUTE §4.8, §7.2 as arch B-474 DRAFT 1 K1 states them). A
	// root path bound to another hash holds code install never audited, and
	// its writer is not the installer: it is not run under the installation
	// grant. The result path says so and the subgraph freezes; re-installation
	// audits the new expression. Checked after the token's verification, so a
	// re-evaluation that finds both writes installation_grant_invalid.
	exprPath := sgData.RootExpressionPath
	boundHash, ok := e.locationIndex.Get(exprPath)
	if !ok {
		e.removeSubgraph(subgraphPath)
		return
	}
	if boundHash != sgData.RootExpression {
		e.freezeSubgraph(qualifiedSGPath, sgData, ErrRootExpressionChanged,
			"The root path holds an expression install did not audit; re-install to run it", expressionURI, evt)
		return
	}
	expression, ok := e.store.Get(sgData.RootExpression)
	if !ok || !IsComputeExpression(expression) {
		e.removeSubgraph(subgraphPath)
		return
	}

	// Build sealed set from subgraph metadata (D5).
	var authorizedSet map[hash.Hash]bool
	if len(sgData.AuthorizedDataHashes) > 0 {
		authorizedSet = make(map[hash.Hash]bool, len(sgData.AuthorizedDataHashes))
		for _, h := range sgData.AuthorizedDataHashes {
			authorizedSet[h] = true
		}
	}

	// Reactive path: autonomous re-eval (PROPOSAL-ENTITY-NATIVE-HANDLER-DISPATCH §6.4).
	// ctx.Capability = installation grant; CallerCapability absent; Author = local peer.
	evalCtx := &EvalContext{
		ContentStore:         e.store,
		LocationIndex:        e.locationIndex,
		LocalPeerID:          e.localPeerID,
		Capability:           grantEnt,
		Author:               crypto.PeerID(e.localPeerID),
		Included:             make(map[hash.Hash]entity.Entity),
		AuthorizedDataHashes: authorizedSet,
		SubgraphRoot:         sgData.RootExpressionPath,
		ServeBound:           reactiveServeBound(),
		// install asked for it, and install's entry, re-derived, carries
		// it, as it carries the budget (EXTENSION-COMPUTE 3.40 §7.2, row
		// CR-4; companion DRAFT 3 §2).
		HasContentStoreAccess: asksCS && contentStoreAccessOf(&installEntry),
	}

	budget := reactiveBudget(&installEntry)
	scope := NewScope()

	result, evalErr := Evaluate(expression, scope, budget, evalCtx)

	// §2131 / (B) v3.23: an error reaching this crossing writes code-only, the
	// SAME regardless of representation. A minted *ComputeError arrives via
	// evalErr; an entity-VALUE compute/error (an SA-1 literal at the root, or a
	// lookup resolving to a stored error) arrives as `result` with evalErr nil —
	// the value form the handler path already funnels through F10 but this
	// reactive path did not. Handling only the first is the representation split
	// py hit at its crossing (2026-08-16): the value form would otherwise reach
	// wrapResult and be written to result_path verbatim (message intact) — a §2.4
	// code-only violation and a cross-impl result-hash divergence.
	if evalErr == nil {
		if ce, isErr := computeErrorFromValue(result); isErr {
			evalErr = ce
		}
	}

	resultPath := sgData.ResultPath
	if evalErr != nil {
		if ce, ok := evalErr.(*ComputeError); ok {
			// Q1: writing the error to the result_path is a materialized
			// crossing — code-only, so a reactive consumer keyed on the result
			// hash converges cross-impl regardless of message prose.
			errEnt, entErr := ce.ToMaterializedEntity()
			if entErr == nil {
				errHash, _ := e.store.Put(errEnt)
				e.writeResult(sgData.InstallationGrant, resultPath, errHash, evt)
			}
		}
		return
	}

	resultEnt, err := wrapResult(result, expression.ContentHash)
	if err != nil {
		return
	}

	newHash, err := e.store.Put(resultEnt)
	if err != nil {
		return
	}

	// Convergence check: skip write if result unchanged.
	oldHash, ok := e.locationIndex.Get(resultPath)
	if ok && oldHash == newHash {
		return
	}

	e.writeResult(sgData.InstallationGrant, resultPath, newHash, evt)
	e.debugf("reactive re-eval: %s → %s (result written to %s)", subgraphPath, expression.ContentHash, resultPath)
}

// writeResult writes h at the installation's result path on the installer's
// stored authority (grant), after resultWriteCovered; a write the token does
// not cover writes nothing and is logged.
func (e *Engine) writeResult(grant hash.Hash, path string, h hash.Hash, evt store.TreeChangeEvent) {
	if !e.resultWriteCovered(grant, path) {
		log.Printf("[compute] result write at %s refused: the installation token does not cover it (core §6.8 row 1)", path)
		return
	}
	var setErr error
	if cw, ok := e.locationIndex.(store.ContextualWriter); ok {
		var cascadeDepth uint64
		if evt.Context != nil && evt.Context.CascadeDepth != nil {
			cascadeDepth = *evt.Context.CascadeDepth + 1
		}
		mutCtx := &store.MutationContext{
			CapabilityHash: grant,
			HandlerPattern: "system/compute",
			Operation:      "reactive-eval",
			CascadeDepth:   &cascadeDepth,
		}
		if evt.Context != nil {
			mutCtx.ChainID = evt.Context.ChainID
		}
		_, setErr = cw.SetWithContext(path, h, mutCtx)
	} else {
		setErr = e.locationIndex.Set(path, h)
	}
	if setErr != nil {
		// Reactive engine runs in a background goroutine; no caller to
		// propagate to. Logged so the operator sees a stale result.
		log.Printf("[compute] reactive re-eval: write %s failed: %v", path, setErr)
	}
}

func (e *Engine) freezeSubgraph(qualifiedPath string, sgData types.ComputeSubgraphData, code, message, at string, evt store.TreeChangeEvent) {
	// Q1: the frozen-subgraph error is written to the result_path — a
	// materialized crossing, so code-only. message/at are diagnostics that would
	// otherwise leak impl-specific prose into the content hash.
	errData := types.ComputeErrorData{
		Code:    code,
		Message: message,
		At:      at,
	}
	errEnt, err := errData.ToMaterializedEntity()
	if err != nil {
		log.Printf("[compute] freeze %s: encode the error: %v", qualifiedPath, err)
		return
	}
	errHash, err := e.store.Put(errEnt)
	if err != nil {
		log.Printf("[compute] freeze %s: store the error: %v", qualifiedPath, err)
		return
	}
	e.writeResult(sgData.InstallationGrant, sgData.ResultPath, errHash, evt)

	// The freeze is COMPUTE's own bookkeeping, written under its grant (core
	// -C Am. 8 §14). A refusal leaves the subgraph active, so the next trigger
	// freezes again; it is logged, never dropped.
	sgData.Status = "frozen"
	frozenEnt, err := sgData.ToEntity()
	if err != nil {
		log.Printf("[compute] freeze %s: encode: %v", qualifiedPath, err)
		return
	}
	frozenHash, err := e.store.Put(frozenEnt)
	if err != nil {
		log.Printf("[compute] freeze %s: store: %v", qualifiedPath, err)
		return
	}
	w := e.ownIndex()
	if w == nil {
		log.Printf("[compute] freeze %s: no index", qualifiedPath)
		return
	}
	// The frozen record is COMPUTE's own write: it carries the mark, and the
	// active record it replaces loses its own (binding-admission §24.1).
	mark, err := handler.BeginWrittenRecordIn(e.store, e.locationIndex, crypto.PeerID(e.localPeerID), qualifiedPath, frozenHash)
	if err != nil {
		log.Printf("[compute] freeze %s: mark: %v", qualifiedPath, err)
		return
	}
	defer mark.Abandon()
	if err := w.Set(qualifiedPath, frozenHash); err != nil {
		log.Printf("[compute] freeze %s refused: %v", qualifiedPath, err)
		return
	}
	if err := mark.Bound(); err != nil {
		log.Printf("[compute] freeze %s: mark: %v", qualifiedPath, err)
	}

	e.debugf("frozen subgraph at %s: %s", qualifiedPath, code)
}

// --- Dependency Index ---

func (e *Engine) registerSubgraphDependencies(subgraphPath, rootPath string, expression entity.Entity) {
	// The root path is a dependency of its own subgraph (K1): a rebinding
	// triggers the re-evaluation that freezes it.
	deps := append([]string{rootPath}, walkTreeLookups(expression, e.store, rootPath, e.localPeerID)...)
	seen := make(map[string]bool, len(deps))
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, dep := range deps {
		if seen[dep] {
			continue
		}
		seen[dep] = true
		e.dependencyIndex[dep] = append(e.dependencyIndex[dep], dependencyEntry{
			ExpressionURI: rootPath,
			SubgraphPath:  subgraphPath,
		})
	}
}

func (e *Engine) removeSubgraph(subgraphPath string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for path, entries := range e.dependencyIndex {
		filtered := entries[:0]
		for _, entry := range entries {
			if entry.SubgraphPath != subgraphPath {
				filtered = append(filtered, entry)
			}
		}
		if len(filtered) == 0 {
			delete(e.dependencyIndex, path)
		} else {
			e.dependencyIndex[path] = filtered
		}
	}
}

// RebuildDependencyIndex scans system/compute/processes/* and re-registers
// dependencies for all active subgraphs. Called on peer startup.
func (e *Engine) RebuildDependencyIndex() {
	prefix := store.QualifyPath(e.localPeerID, subgraphPrefix)
	entries := e.locationIndex.List(prefix)
	rebuilt := 0
	for _, entry := range entries {
		sgEnt, ok := e.store.Get(entry.Hash)
		if !ok || sgEnt.Type != types.TypeComputeSubgraph {
			continue
		}
		var sgData types.ComputeSubgraphData
		if err := ecf.Decode(sgEnt.Data, &sgData); err != nil {
			continue
		}
		if sgData.Status != "active" {
			continue
		}
		if ok, err := e.armed(entry.Path, sgData, entry.Hash); err != nil || !ok {
			log.Printf("[compute] the subgraph record at %s is not armed (install did not write it, or that could not be read: %v): not registered", entry.Path, err)
			continue
		}
		// The installation's expression is the one install audited
		// (EXTENSION-COMPUTE §7.1, §7.2, arch B-474 K1): its dependencies are
		// registered, whatever the root path holds now. A rebound root is
		// found by the root path's own dependency at its next trigger.
		if _, ok := e.locationIndex.Get(sgData.RootExpressionPath); !ok {
			continue
		}
		expression, ok := e.store.Get(sgData.RootExpression)
		if !ok || !IsComputeExpression(expression) {
			continue
		}
		barePath := strings.TrimPrefix(entry.Path, prefix)
		e.registerSubgraphDependencies(subgraphPrefix+barePath, sgData.RootExpressionPath, expression)
		rebuilt++
	}
	if rebuilt > 0 {
		e.debugf("rebuilt dependency index: %d subgraphs", rebuilt)
	}
}

// --- Audit Walker ---

type dataHashEntry struct {
	Hash hash.Hash
	Path string
}

type auditResult struct {
	ReadPaths      []string
	HandlerTargets []handlerTarget
	WritePaths     []string
	DataHashes     []dataHashEntry
	// EmbeddedCaps is the list of capability-token entities that compute/apply
	// nodes statically embed via the `capability` field. Populated by the
	// CP1 chain-root check; persisted by the install handler so reactive
	// re-evaluation can resolve them later (proposal §2 chain persistence).
	EmbeddedCaps []entity.Entity
	// Err is set when the walker rejects the subgraph as structurally invalid
	// (F5 of PROPOSAL-COMPUTE-APPLY-RESOURCE-CEILING; CP1 of
	// PROPOSAL-COHERENT-CAPABILITY-AUTHORITY). The install loop short-circuits.
	Err *auditError
}

type auditError struct {
	Status  uint
	Code    string
	Message string
}

type handlerTarget struct {
	Path      string                `cbor:"path"`
	Operation string                `cbor:"operation"`
	Resource  *types.ResourceTarget `cbor:"resource,omitempty"`
}

// auditConfig threads R1 inputs into the audit walker. When Installer is
// non-zero, the walker runs the CP1 chain-root check against any static
// literal `compute/apply.capability` it encounters. When Installer is zero,
// the CP1 check is skipped (used by tests that don't need the check).
type auditConfig struct {
	Installer hash.Hash
	Resolve   capability.EntityResolver
	FindSig   capability.SignatureResolver
}

// installAuditConfig is install's CP1 input. A static literal capability and
// its chain resolve from what the install carries, never the store (-41-B G7
// DRAFT 6 for the chain). The leaf goes through §4.2's resolve, whose store
// arm reaches a capability entity only under content_store_access, which an
// install here never holds: so the leaf, too, is what the request carries, and
// 404 against 403 never says what this peer holds under a hash the installer
// wrote into its expression.
func installAuditConfig(hctx *handler.HandlerContext) auditConfig {
	return auditConfig{
		Installer: hctx.AuthorHash,
		Resolve:   capability.CarriedResolver(hctx.Included),
		FindSig:   capability.IncludedSignatureResolver(hctx.Included),
	}
}

func auditSubgraph(expression entity.Entity, cs store.ContentStore, rootPath, localPeerID string, cfg auditConfig) auditResult {
	result := auditResult{}
	visited := make(map[hash.Hash]bool)
	auditWalk(expression, &result, visited, cs, rootPath, localPeerID, cfg)
	return result
}

func auditWalk(ent entity.Entity, result *auditResult, visited map[hash.Hash]bool, cs store.ContentStore, rootPath, localPeerID string, cfg auditConfig) {
	if visited[ent.ContentHash] {
		return
	}
	visited[ent.ContentHash] = true

	if ent.Type == types.TypeComputeLookupTree {
		var d types.ComputeLookupTreeData
		if err := ecf.Decode(ent.Data, &d); err == nil {
			path := d.Path
			if d.Relative && rootPath != "" {
				path = store.CleanPath(rootPath + "/" + path)
			} else if !strings.HasPrefix(path, "/") && localPeerID != "" {
				// EXTENSION-COMPUTE v3.20 / V7 §5.4 — canonicalize bare path.
				path = store.QualifyPath(localPeerID, path)
			}
			result.ReadPaths = append(result.ReadPaths, path)
		}
		return
	}

	if ent.Type == types.TypeComputeLookupHash {
		var d types.ComputeLookupHashData
		if err := ecf.Decode(ent.Data, &d); err == nil {
			path := d.Path
			if d.Relative && rootPath != "" {
				path = store.CleanPath(rootPath + "/" + path)
			}
			result.DataHashes = append(result.DataHashes, dataHashEntry{Hash: d.Hash, Path: path})
		}
		return
	}

	if ent.Type == types.TypeComputeApply {
		var d types.ComputeApplyData
		if err := ecf.Decode(ent.Data, &d); err == nil && d.Path != "" {
			// §2.1 (Q23, arch 67708b1 / ROUTING-2026-08-16-j): a builtin-path
			// apply dispatches no EXECUTE, so capability/resource have no
			// referent. This is a SHAPE check, decidable at install for a
			// static-literal builtin path (the apply path IS a literal here),
			// so install-time audit MUST reject it — the same conservative-
			// static/dynamic-runtime split §2.1 applies to store builtin paths,
			// applied to the structural class F5 is in. It runs BEFORE F5 and
			// subsumes it for builtins (capability-only was caught by F5 alone;
			// capability+resource and resource-only installed clean, the gap the
			// ruling closes). Mirrors evalApply's reject-early runtime ordering.
			if IsBuiltinPath(d.Path) && (!d.Capability.IsZero() || !d.Resource.IsZero()) {
				if result.Err == nil {
					result.Err = &auditError{
						Status:  400,
						Code:    ErrInvalidExpression,
						Message: "compute/apply on a builtin path MUST NOT carry capability or resource",
					}
				}
				return
			}
			// F5 install-time enforcement: capability override without resource
			// is a static structural error, regardless of whether the resource
			// would be statically resolvable.
			if !d.Capability.IsZero() && d.Resource.IsZero() {
				if result.Err == nil {
					result.Err = &auditError{
						Status:  400,
						Code:    ErrInvalidExpression,
						Message: "compute/apply with capability field MUST also have resource field",
					}
				}
				return
			}
			// CP1 chain-root check on static-literal capability override
			// (PROPOSAL-COHERENT-CAPABILITY-AUTHORITY §6.1). Runs BEFORE
			// resource-coverage check per §8.2 ordering: chain-root is
			// cheaper and more fundamental. Dynamic capability values
			// (non-literal compute expressions) defer to runtime per the
			// in-flight resource-ceiling proposal's dual-check.
			if !d.Capability.IsZero() && !cfg.Installer.IsZero() && cfg.Resolve != nil {
				if cpErr := checkApplyCapability(d.Capability, cs, cfg, result); cpErr != nil {
					return
				}
			}
			// Resolve a static literal resource if present. Dynamic resources
			// (computed at runtime) are deferred to the runtime dual-check.
			var staticResource *types.ResourceTarget
			if !d.Resource.IsZero() {
				if resEnt, ok := cs.Get(d.Resource); ok && resEnt.Type == types.TypeComputeLiteral {
					var litData types.ComputeLiteralData
					if err := ecf.Decode(resEnt.Data, &litData); err == nil {
						staticResource = staticResourceTarget(litData.Value)
					}
				}
			}
			// SA-11 (v3.16 §3.3): pure collection builtins (map/filter/fold) are
			// exempt from install-time handler-target authorization — they perform
			// no tree or capability access. Only `store` is gated (via its
			// write_path collection below).
			if !isPureCollectionBuiltin(d.Path) {
				result.HandlerTargets = append(result.HandlerTargets, handlerTarget{
					Path: d.Path, Operation: d.Operation, Resource: staticResource,
				})
			}
			// Check for store builtin with literal path.
			if d.Path == "system/compute/builtins/store" {
				if pathHash, ok := d.Args["path"]; ok {
					if pathEnt, ok := cs.Get(pathHash); ok && pathEnt.Type == types.TypeComputeLiteral {
						var litData types.ComputeLiteralData
						if err := ecf.Decode(pathEnt.Data, &litData); err == nil {
							if pathStr, ok := litData.Value.(string); ok {
								result.WritePaths = append(result.WritePaths, pathStr)
							}
						}
					}
				}
			}
		}
	}

	// Walk hash references in entity data.
	walkHashRefs(ent, visited, result, cs, rootPath, localPeerID, cfg)
}

func walkHashRefs(ent entity.Entity, visited map[hash.Hash]bool, result *auditResult, cs store.ContentStore, rootPath, localPeerID string, cfg auditConfig) {
	var dataMap map[string]interface{}
	if err := ecf.Decode(ent.Data, &dataMap); err != nil {
		return
	}
	for _, v := range dataMap {
		walkValue(v, visited, result, cs, rootPath, localPeerID, cfg)
	}
}

func walkValue(v interface{}, visited map[hash.Hash]bool, result *auditResult, cs store.ContentStore, rootPath, localPeerID string, cfg auditConfig) {
	switch val := v.(type) {
	case []byte:
		h, err := hash.FromBytes(val)
		if err != nil {
			return
		}
		if ref, ok := cs.Get(h); ok {
			auditWalk(ref, result, visited, cs, rootPath, localPeerID, cfg)
		}
	case []interface{}:
		for _, item := range val {
			walkValue(item, visited, result, cs, rootPath, localPeerID, cfg)
		}
	case map[interface{}]interface{}:
		for _, item := range val {
			walkValue(item, visited, result, cs, rootPath, localPeerID, cfg)
		}
	case map[string]interface{}:
		for _, item := range val {
			walkValue(item, visited, result, cs, rootPath, localPeerID, cfg)
		}
	}
}

// checkApplyCapability resolves a compute/apply.capability hash. If it
// resolves to a compute/literal whose value is a cap-entity hash, this runs
// the R1 chain-root check against the installer's identity via the unified
// chain walker (PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE §3.2). On success,
// appends the full collected chain to result.EmbeddedCaps for later
// persistence by the install handler. Returns nil for the dynamic case
// (capability isn't a static literal — runtime dual-check covers).
func checkApplyCapability(capRefHash hash.Hash, cs store.ContentStore, cfg auditConfig, result *auditResult) error {
	capRefEnt, ok := cs.Get(capRefHash)
	if !ok {
		// Capability expression not in store — treat as dynamic; runtime path covers.
		return nil
	}
	if capRefEnt.Type != types.TypeComputeLiteral {
		// Dynamic value (e.g., compute/lookup/scope("caller_capability")) —
		// runtime dual-check applies, no install-time chain check.
		return nil
	}
	var litData types.ComputeLiteralData
	if err := ecf.Decode(capRefEnt.Data, &litData); err != nil {
		return nil
	}
	// Literal value should be a cap entity hash, encoded as a 33-byte string.
	capBytes, ok := litData.Value.([]byte)
	if !ok {
		return nil
	}
	capEntityHash, err := hash.FromBytes(capBytes)
	if err != nil {
		return nil
	}
	capEntity, ok := cfg.Resolve(capEntityHash)
	if !ok {
		if result.Err == nil {
			result.Err = &auditError{
				Status:  404,
				Code:    "chain_unreachable",
				Message: "compute/apply.capability literal references a cap entity the install does not carry",
			}
		}
		return errCapAuditRejected
	}
	found, chain, walkErr := capability.CheckCreatorAuthority(capEntity, cfg.Installer, cfg.Resolve, cfg.FindSig)
	if walkErr != nil {
		if errors.Is(walkErr, ecerrors.ErrChainUnreachable) {
			if result.Err == nil {
				result.Err = &auditError{
					Status:  404,
					Code:    "chain_unreachable",
					Message: "compute/apply.capability authority chain not fully resolvable",
				}
			}
			return errCapAuditRejected
		}
		if errors.Is(walkErr, ecerrors.ErrChainTooDeep) {
			if result.Err == nil {
				result.Err = &auditError{
					Status:  400,
					Code:    "chain_too_deep",
					Message: "compute/apply.capability authority chain exceeds maximum depth",
				}
			}
			return errCapAuditRejected
		}
		if result.Err == nil {
			result.Err = &auditError{Status: 500, Code: "internal_error", Message: walkErr.Error()}
		}
		return errCapAuditRejected
	}
	if !found {
		// Per proposal §3.2: do NOT persist the chain on rejection.
		if result.Err == nil {
			result.Err = &auditError{
				Status:  403,
				Code:    "embedded_cap_unauthorized",
				Message: "installer identity not in compute/apply.capability authority chain",
			}
		}
		return errCapAuditRejected
	}
	// Authorized — flatten the collected chain into EmbeddedCaps. The install
	// handler persists by looping over this slice. Store.Put is idempotent
	// so repeated entries from overlapping chains are safe.
	result.EmbeddedCaps = append(result.EmbeddedCaps, chain...)
	return nil
}

// errCapAuditRejected is a sentinel returned by checkApplyCapability when
// the cap audit fails. The caller short-circuits on it; result.Err already
// carries the user-facing details.
var errCapAuditRejected = errors.New("cap audit rejected")

// isPureCollectionBuiltin matches the three pure collection builtins
// (map/filter/fold) per §3.5. These perform no tree or capability access, so
// per SA-11 (v3.16) they're exempt from install-time handler-target auth.
// store stays gated (via its write_path collection).
func isPureCollectionBuiltin(path string) bool {
	switch path {
	case "system/compute/builtins/map",
		"system/compute/builtins/filter",
		"system/compute/builtins/fold":
		return true
	}
	return false
}

// staticResourceTarget converts a compute/literal value into a *ResourceTarget
// at install audit time. Per PROPOSAL-COMPUTE-APPLY-RESOURCE-CEILING §3.3, the
// literal carries a system/protocol/resource-target struct ({targets, exclude}),
// not a path string. Returns nil if the value isn't a recognizable target shape.
func staticResourceTarget(v interface{}) *types.ResourceTarget {
	raw, err := ecf.Encode(v)
	if err != nil {
		return nil
	}
	var rt types.ResourceTarget
	if err := ecf.Decode(raw, &rt); err != nil {
		return nil
	}
	if len(rt.Targets) == 0 {
		return nil
	}
	return &rt
}

// walkTreeLookups collects all tree-read dependency paths from an expression graph.
func walkTreeLookups(expression entity.Entity, cs store.ContentStore, rootPath, localPeerID string) []string {
	var deps []string
	visited := make(map[hash.Hash]bool)
	walkDeps(expression, &deps, visited, cs, rootPath, localPeerID)
	return deps
}

func walkDeps(ent entity.Entity, deps *[]string, visited map[hash.Hash]bool, cs store.ContentStore, rootPath, localPeerID string) {
	if visited[ent.ContentHash] {
		return
	}
	visited[ent.ContentHash] = true

	if ent.Type == types.TypeComputeLookupTree {
		var d types.ComputeLookupTreeData
		if err := ecf.Decode(ent.Data, &d); err == nil {
			path := d.Path
			if d.Relative && rootPath != "" {
				path = store.CleanPath(rootPath + "/" + path)
			} else if !strings.HasPrefix(path, "/") && localPeerID != "" {
				// EXTENSION-COMPUTE v3.20 / V7 §5.4 — canonicalize bare path so
				// dep-index keys match tree-write notification paths.
				path = store.QualifyPath(localPeerID, path)
			}
			*deps = append(*deps, path)
		}
		return
	}

	var dataMap map[string]interface{}
	if err := ecf.Decode(ent.Data, &dataMap); err != nil {
		return
	}
	for _, v := range dataMap {
		walkDepValue(v, deps, visited, cs, rootPath, localPeerID)
	}
}

func walkDepValue(v interface{}, deps *[]string, visited map[hash.Hash]bool, cs store.ContentStore, rootPath, localPeerID string) {
	switch val := v.(type) {
	case []byte:
		h, err := hash.FromBytes(val)
		if err != nil {
			return
		}
		if ref, ok := cs.Get(h); ok {
			walkDeps(ref, deps, visited, cs, rootPath, localPeerID)
		}
	case []interface{}:
		for _, item := range val {
			walkDepValue(item, deps, visited, cs, rootPath, localPeerID)
		}
	case map[interface{}]interface{}:
		for _, item := range val {
			walkDepValue(item, deps, visited, cs, rootPath, localPeerID)
		}
	case map[string]interface{}:
		for _, item := range val {
			walkDepValue(item, deps, visited, cs, rootPath, localPeerID)
		}
	}
}

// --- Helpers ---

// deterministicID produces a stable subgraph ID from a root path per §3.3.
func deterministicID(rootPath string) string {
	digest := sha256.Sum256([]byte(rootPath))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:]))
}

// reactiveBudget creates a budget for reactive re-evaluation per §7.4: the
// compute constraints of installationEntry, the entry of the installation
// token that install's check_permission matched (core -G Amendment 3 §12;
// EXTENSION-COMPUTE reactive re-evaluation proposal §4). Only that entry
// authorized the access the re-evaluation continues; another entry's limit,
// tighter or looser, is no term of it.
//
// Each limit reads as entryLimits does: absent or above the default, the
// default (core -P DRAFT 4 §1a).
func reactiveBudget(installationEntry *types.GrantEntry) *Budget {
	return NewBudget(entryLimits(installationEntry))
}

// installationEntry re-derives the grant entry that authorized install
// (core §5.2 as -P DRAFT 3 amends it; COMPUTE 3.42 §5.5): over the entries
// that pass the same scope check for the same request (an install at
// rootPath under the installation token, against compute's declared
// constraint keys), the first that admits what the installation's
// evaluations ask. They ask the peer's default operations and depth (a
// re-evaluation names no knob) and, when the expression holds a hint-less
// lookup, content-store access. When none admits the defaults, the first
// that admits the rest, whose limits bound every re-evaluation below them.
// Content-store access refuses here (§3.3 Phase 2b): an expression that asks
// it under no entry carrying it is not installed. ok is false when the token
// does not decode, its granter does not resolve, or no entry authorizes.
func (e *Engine) installationEntry(grantEnt entity.Entity, rootPath string, asksContentStore bool) (types.GrantEntry, bool) {
	capData, err := types.CapabilityTokenDataFromEntity(grantEnt)
	if err != nil {
		return types.GrantEntry{}, false
	}
	local := crypto.PeerID(e.localPeerID)
	granterPeerID, err := capability.ResolveGranterPeerID(capData.Granter, e.store, local)
	if err != nil {
		return types.GrantEntry{}, false
	}
	h := NewHandler(nil)
	exec := types.ExecuteData{Operation: "install", Resource: &types.ResourceTarget{Targets: []string{rootPath}}}
	passing := capability.ScopePassingGrantsForHandler(exec, capData, "system/compute", local, granterPeerID, h.ConstraintKeys(), h.ConstraintValueUnderstood)
	ask := computeAsk{ops: DefaultMaxOps, depth: DefaultMaxDepth, contentStore: asksContentStore}
	return capability.AuthorizingEntry(passing, ask.admits, func(g types.GrantEntry) bool {
		return !asksContentStore || contentStoreAccessOf(&g)
	})
}

// reactiveServeBound is compute's serve bound on the reactive road (core
// §6.3 serve_bound), the ceiling on lookup/tree beside the installation
// token (arch -07-h §2 item 2): there is no dispatch to hand it over, and the
// bound is declared, so it is read from the declaration, as dispatch would
// resolve it (capability.ServeBound over the manifest's max_scope).
func reactiveServeBound() []types.GrantEntry {
	return capability.ServeBound(NewHandler(nil).Manifest().MaxScope, types.CapabilityTokenData{}).Grants
}

// qualifySubgraphPath ensures the subgraph path is fully qualified.
func (e *Engine) qualifySubgraphPath(path string) string {
	if strings.HasPrefix(path, "/") {
		return path
	}
	return store.QualifyPath(e.localPeerID, path)
}

package tree

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

const handlerPattern = "system/tree"

// Handler implements the system/tree handler for get and put operations.
type Handler struct {
	// tracker is an optional incremental trie-root tracker. When set, snapshot
	// operations over a tracked prefix return the tracked root directly
	// instead of rebuilding (EXTENSION-TREE v3.8 §3.4).
	tracker *RootTracker
}

// NewHandler creates a new tree handler.
func NewHandler() *Handler {
	return &Handler{}
}

// SetRootTracker enables the snapshot short-circuit for tracked prefixes.
// Safe to leave unset; the handler falls back to a full rebuild.
func (h *Handler) SetRootTracker(t *RootTracker) {
	h.tracker = t
}

func (h *Handler) Name() string { return "tree" }

// Manifest returns the handler's self-description for the system tree.
func (h *Handler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: handlerPattern,
		Name:    "tree",
		Operations: map[string]types.HandlerOperationSpec{
			"get":      {InputType: types.TypeTreeGetRequest},
			"put":      {InputType: types.TypeTreePutRequest},
			"snapshot": {InputType: types.TypeTreeSnapshotRequest, OutputType: types.TypeTreeSnapshot},
			"diff":     {InputType: types.TypeTreeDiffRequest, OutputType: types.TypeTreeDiff},
			"merge":    {InputType: types.TypeTreeMergeRequest, OutputType: types.TypeTreeMergeResult},
			"extract":  {InputType: types.TypeTreeExtractRequest, OutputType: types.TypeEnvelope},
		},
		// The tree's own code is its root tracker (TREE §3.4's structural
		// summary consumer, a hook on every write), and it writes the tracked
		// roots and nothing else (binding-admits §23.6; arch -11-o §1.1).
		InternalScope: OwnCodeScope(),
		// Core post-0.8.3.25 rev 14 S-15 / §5: what the tree serves a caller is
		// bounded by this serve bound, intersected with the caller's token, and
		// a bound confers nothing. Every tree operation checks a caller's path
		// as get or put. Declaring this as InternalScope instead would
		// re-create the whole-store grant under a declared name (keystone
		// ROUTING-2026-10-12-b §2).
		MaxScope: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
			Operations: types.CapabilityScope{Include: []string{"get", "put"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		}},
	}
}

// OwnCodeScope is the tree handler's grant: put on the tracked roots, the one
// thing its own code (the root tracker) writes. "/"'s root is bound at
// system/tree/root itself (RootStoragePath, §3.4.1), which system/tree/root/*
// does not cover, so both are named.
func OwnCodeScope() []types.GrantEntry {
	return []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{handlerPattern}},
		Operations: types.CapabilityScope{Include: []string{"put"}},
		Resources:  types.CapabilityScope{Include: []string{strings.TrimSuffix(rootStoragePrefix, "/"), rootStoragePrefix + "*"}},
	}}
}

// RegisterTypes registers tree-specific types into the registry.
func (h *Handler) RegisterTypes(r *types.TypeRegistry) {
	r.ReflectType(types.TypeTreeGetRequest, reflect.TypeOf(types.GetRequestData{}))
	r.ReflectType(types.TypeTreePutRequest, reflect.TypeOf(types.PutRequestData{}))
	r.OverrideField(types.TypeTreePutRequest, "entity",
		types.FieldSpec{TypeRef: types.TypeCoreEntity, Optional: true})
	r.ReflectType(types.TypeTreeListing, reflect.TypeOf(types.ListingData{}))
	r.OverrideField(types.TypeTreeListing, "entries",
		types.FieldSpec{MapOf: &types.FieldSpec{TypeRef: "system/tree/listing-entry"}})
	r.OverrideField(types.TypeTreeListing, "path",
		types.FieldSpec{TypeRef: "system/tree/path"})
	r.OverrideField(types.TypeTreeListing, "next_page",
		types.FieldSpec{TypeRef: "system/hash", Optional: true})

	// Snapshot types.
	r.ReflectType(types.TypeTreeSnapshot, reflect.TypeOf(types.SnapshotData{}))
	r.OverrideField(types.TypeTreeSnapshot, "prefix",
		types.FieldSpec{TypeRef: "system/tree/path"})
	r.OverrideField(types.TypeTreeSnapshot, "bindings",
		types.FieldSpec{MapOf: &types.FieldSpec{TypeRef: "system/hash"}})
	r.ReflectType(types.TypeTreeSnapshotRequest, reflect.TypeOf(types.SnapshotRequestData{}))
	r.OverrideField(types.TypeTreeSnapshotRequest, "prefix",
		types.FieldSpec{TypeRef: "system/tree/path", Optional: true})

	// Diff types.
	r.ReflectType(types.TypeTreeDiffChange, reflect.TypeOf(types.DiffChangeData{}))
	r.ReflectType(types.TypeTreeDiff, reflect.TypeOf(types.DiffData{}))
	r.OverrideField(types.TypeTreeDiff, "added",
		types.FieldSpec{MapOf: &types.FieldSpec{TypeRef: "system/hash"}})
	r.OverrideField(types.TypeTreeDiff, "removed",
		types.FieldSpec{MapOf: &types.FieldSpec{TypeRef: "system/hash"}})
	r.OverrideField(types.TypeTreeDiff, "changed",
		types.FieldSpec{MapOf: &types.FieldSpec{TypeRef: types.TypeTreeDiffChange}})
	r.ReflectType(types.TypeTreeDiffRequest, reflect.TypeOf(types.DiffRequestData{}))

	// Merge types.
	r.ReflectType(types.TypeTreeMergeConflict, reflect.TypeOf(types.MergeConflictData{}))
	r.ReflectType(types.TypeTreeMergeResult, reflect.TypeOf(types.MergeResultData{}))
	r.OverrideField(types.TypeTreeMergeResult, "conflicts",
		types.FieldSpec{MapOf: &types.FieldSpec{TypeRef: types.TypeTreeMergeConflict}})
	r.ReflectType(types.TypeTreeMergeRequest, reflect.TypeOf(types.MergeRequestData{}))
	r.OverrideField(types.TypeTreeMergeRequest, "source_prefix",
		types.FieldSpec{TypeRef: "system/tree/path", Optional: true})
	r.OverrideField(types.TypeTreeMergeRequest, "target_prefix",
		types.FieldSpec{TypeRef: "system/tree/path", Optional: true})

	// Extract types.
	r.ReflectType(types.TypeTreeExtractRequest, reflect.TypeOf(types.ExtractRequestData{}))
	r.OverrideField(types.TypeTreeExtractRequest, "prefix",
		types.FieldSpec{TypeRef: "system/tree/path"})
	r.OverrideField(types.TypeTreeExtractRequest, "paths",
		types.FieldSpec{ArrayOf: &types.FieldSpec{TypeRef: "system/tree/path"}, Optional: true})

	// Tracking config (EXTENSION-TREE v3.8 §3.4.1a).
	r.ReflectType(types.TypeTreeTrackingConfig, reflect.TypeOf(types.TrackingConfigData{}))
	r.OverrideField(types.TypeTreeTrackingConfig, "prefix",
		types.FieldSpec{TypeRef: "system/tree/path"})
}

func (h *Handler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	// A dispatch with no principal that is not the peer's own act has no
	// authority (core -C Amendment 1): refused here, before any operation
	// reads a zero capability as "unscoped".
	if req.Context != nil && req.Context.NoAuthority() {
		return handler.NewErrorResponse(403, "capability_denied",
			"no principal: tree "+req.Operation+" is not the peer's own act and presents no capability")
	}
	switch req.Operation {
	case "get":
		return h.handleGet(ctx, req)
	case "put":
		return h.handlePut(ctx, req)
	case "snapshot":
		return h.handleSnapshot(ctx, req)
	case "diff":
		return h.handleDiff(ctx, req)
	case "merge":
		return h.handleMerge(ctx, req)
	case "extract":
		return h.handleExtract(ctx, req)
	default:
		return handler.NewErrorResponse(501, "unsupported_operation", "tree handler does not support operation: "+req.Operation)
	}
}

func (h *Handler) handleGet(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	// Decode params.
	var getReq types.GetRequestData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &getReq); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "could not decode get-request params")
		}
	}
	// -41-A Z6: a present `mode` is judged by its definition ("entity" |
	// "hash"), never read as the default. GetRequestData.Mode is a plain
	// string, so "" and absent decode alike; ask the bytes which it was. A
	// value outside the set, the empty string included, is 400
	// invalid_params, as rust and py answer (rust -30-c A-30c-2, interim
	// until arch rules). It was the unregistered invalid_mode, and "" read as
	// "entity".
	if resp := getModeRefusal(req.Params.Data); resp != nil {
		return resp, nil
	}

	// Path comes from the effective resource target (§5.2, 0.8.2.20), never
	// resource.Targets[0] — that is the F68 bypass (a caller excluding its own
	// sole target reaches the handler with the dispatch-level check made
	// vacuous).
	//
	// N6 (0.8.2.24, EXTENSION-TREE §get row): the TWO empties are not the same.
	// A genuinely absent resource asks for the root listing — a legitimate
	// tree:get, checked on its prefix below (D-10: the root, as dispatch
	// would have checked it named). A resource with no targets never reaches
	// here on the wire: member types refuses it (D-11). But a resource PRESENT with a non-empty
	// target set whose effective set is empty (the caller named a target and
	// excluded it, §5.2) is a different request and MUST be refused
	// 400 path_required: serving it the root listing answers a request for one
	// excluded path with a listing of the tree. §3.3 as landed licensed the
	// opposite; N6 separates them.
	eff := hctx.EffectiveTargets()
	if len(eff) == 0 && hctx.Resource != nil && len(hctx.Resource.Targets) > 0 {
		return handler.NewErrorResponse(400, "path_required",
			"resource is present with a non-empty target set whose effective set is empty (all targets excluded) — not the absent-resource listing case (N6)")
	}
	// Empty effective set past the N6 guard means a GENUINELY absent resource →
	// root listing; a non-empty set selects effective[0]. The handler-level
	// CheckPathPermission below is the enforcement that closes F68 here.
	path := hctx.ExtractResourcePath()

	// Level 2 capability check: path-level permission. A zero capability
	// reaches here only on the peer's own act (Handle refuses the rest).
	if !hctx.PeerOwnAct() {
		capData, err := capability.DecodeCapability(hctx.CallerCapability)
		if err != nil {
			// A capability is present and does not decode: refuse, never skip
			// the check (the checkPathPerm fail-open's sibling, fixed there
			// 2026-11-19).
			return handler.NewErrorResponse(403, "capability_denied", "caller capability does not decode")
		}
		{
			granterPeerID, gerr := capability.ResolveGranterPeerID(capData.Granter, hctx.Store, hctx.LocalPeerID)
			if gerr != nil {
				return handler.NewErrorResponse(403, "capability_denied", "granter unresolvable: "+gerr.Error())
			}
			if !capability.CheckCallerPathBounded("get", path, capData, hctx.ServeBound, hctx.HandlerPattern, hctx.LocalPeerID, granterPeerID) {
				return handler.NewErrorResponse(403, "capability_denied", "insufficient capability for path: "+path)
			}
		}
	}

	// Trailing slash or empty path → listing.
	if path == "" || strings.HasSuffix(path, "/") {
		return h.handleListing(hctx, path, &getReq)
	}

	// Look up path in location index.
	contentHash, ok := hctx.LocationIndex.Get(path)
	if !ok {
		return handler.NewErrorResponse(404, "not_found", "path not found: "+path)
	}

	mode := getReq.Mode
	if mode == "" {
		mode = "entity"
	}

	switch mode {
	case "entity":
		ent, ok := hctx.Store.Get(contentHash)
		if !ok {
			return handler.NewErrorResponse(404, "not_found", "entity not found for hash: "+contentHash.String())
		}
		return &handler.Response{Status: 200, Result: ent}, nil

	case "hash":
		// A system/hash is a CBOR byte string (ENTITY-NATIVE-TYPE-SYSTEM
		// §4.5), and a result is an entity of its declared type (§3.3), so
		// data is the bound hash itself, never a map (-41-B R28), as
		// ext/httplive's pointer already serves it.
		hashRaw, err := ecf.Encode(contentHash.Bytes())
		if err != nil {
			return nil, err
		}
		hashEntity, err := entity.NewEntity("system/hash", cbor.RawMessage(hashRaw))
		if err != nil {
			return nil, err
		}
		return &handler.Response{Status: 200, Result: hashEntity}, nil

	default:
		// getModeRefusal refused every other value at decode.
		return handler.NewErrorResponse(400, "invalid_params", "unknown mode: "+mode)
	}
}

// getModeRefusal is 400 invalid_params when the get-request carries a `mode`
// that is not "entity" or "hash", the empty string included (-41-A Z6).
func getModeRefusal(params []byte) *handler.Response {
	if len(params) == 0 {
		return nil
	}
	var present struct {
		Mode *string `cbor:"mode"`
	}
	if err := ecf.Decode(params, &present); err != nil || present.Mode == nil {
		return nil
	}
	switch *present.Mode {
	case "entity", "hash":
		return nil
	}
	r, _ := handler.NewErrorResponse(400, "invalid_params",
		fmt.Sprintf("get-request mode %q is not \"entity\" or \"hash\" (-41-A Z6: a present value is never the default)", *present.Mode))
	return r
}

func (h *Handler) handleListing(hctx *handler.HandlerContext, prefix string, getReq *types.GetRequestData) (*handler.Response, error) {
	idx := hctx.LocationIndex
	localPeerID := hctx.LocalPeerID
	entries, err := store.ListChecked(idx, prefix)
	if err != nil {
		// A listing cut short by the store is 500 storage_error, never a shorter 200 (core -K DRAFT 2 §11.1).
		return nil, ecerrors.Storage("tree get: list "+prefix, err)
	}

	// Group by immediate child name to produce a single-level listing.
	type childInfo struct {
		hash        *hash.Hash
		hasChildren bool
	}
	children := make(map[string]*childInfo)

	// The trim prefix MUST match the absolute form of the listing prefix
	// (V7 §1.4): a peer-relative prefix like "foo/" canonicalizes to
	// "/{localPeerID}/foo/", but an already-absolute prefix like
	// "/{otherPeerID}/foo/" passes through unchanged. Earlier this
	// unconditionally prepended the local peer-id, producing a literal
	// "/{localPeerID}//{otherPeerID}/foo/" that never matched the
	// store's entry paths — so foreign-namespace listings produced
	// either empty results or an empty-string child name (pre-fix bug
	// surfaced by validate-peer's universal_address_space category).
	var qualifiedPrefix string
	if strings.HasPrefix(prefix, "/") {
		qualifiedPrefix = prefix
	} else {
		qualifiedPrefix = store.QualifyPath(string(localPeerID), prefix)
	}
	for _, e := range entries {
		rel := strings.TrimPrefix(e.Path, qualifiedPrefix)
		if rel == "" {
			continue
		}
		slashIdx := strings.Index(rel, "/")
		if slashIdx < 0 {
			// Direct child.
			info, ok := children[rel]
			if !ok {
				info = &childInfo{}
				children[rel] = info
			}
			eh := e.Hash
			info.hash = &eh
		} else {
			// Nested path → parent directory has children.
			name := rel[:slashIdx]
			info, ok := children[name]
			if !ok {
				info = &childInfo{}
				children[name] = info
			}
			info.hasChildren = true
		}
	}

	// Core -E E3: the live tree is type-blind. A system/deletion-marker bound
	// at a path is an ordinary binding, listed as any other (ENTITY-NATIVE-
	// TYPE-SYSTEM §4.9); live deletion is put(path, null). Until 2026-12-06 a
	// listing dropped marker-bound children, so get and list disagreed about
	// one path.

	// ENTITY-CORE-PROTOCOL §6.3: a listing returns ONLY entries the capability
	// grants `get` access to, and the `count` field MUST reflect the filtered
	// (visible) count — a discrepancy between count and returned entries would
	// leak the existence of hidden paths. (This is the UNCONDITIONAL core-§6.3
	// rule against the caller capability — NOT EXTENSION-TREE §8.2 View Trees,
	// whose scope.can_get is a compiled view scope and which §12.2 scopes to
	// peers that implement view trees; citing §8.2 lets a peer that implements no
	// view trees conclude the obligation does not bind it, which is exactly the
	// seat whose listings leak. rust + py routed the citation correction
	// 2026-09-12.) The dispatch/prefix check authorized the prefix; each child is
	// a distinct path the handler reveals, so each is checked here per-entry.
	// checkPathPerm returns true when no caller capability
	// is present (local/trusted), so an unscoped read is unfiltered as before.
	// childAbs = qualifiedPrefix + name is a genuine prefix of the entry's full
	// path (qualifiedPrefix + rel == e.Path), so it needs no separator fix-up.
	for name := range children {
		childAbs := qualifiedPrefix + name
		if !checkPathPerm(hctx, "get", childAbs) {
			delete(children, name)
		}
	}

	// Sort child names for stable output.
	names := make([]string, 0, len(children))
	for name := range children {
		names = append(names, name)
	}
	sort.Strings(names)

	total := uint64(len(names))

	// Apply offset and limit.
	offset := uint64(0)
	if getReq.Offset != nil {
		offset = *getReq.Offset
	}
	if offset > uint64(len(names)) {
		names = nil
	} else {
		names = names[offset:]
	}
	if getReq.Limit != nil && uint64(len(names)) > *getReq.Limit {
		names = names[:*getReq.Limit]
	}

	// Build listing entries map with spec-compliant format.
	entryMap := make(map[string]interface{})
	for _, name := range names {
		info := children[name]
		entry := map[string]interface{}{
			"has_children": info.hasChildren,
		}
		if info.hash != nil {
			entry["hash"] = info.hash.Bytes()
		} else {
			entry["hash"] = nil
		}
		entryMap[name] = entry
	}

	listing := types.ListingData{
		Path:    prefix,
		Entries: entryMap,
		Count:   total,
		Offset:  offset,
	}
	listingEntity, err := listing.ToEntity()
	if err != nil {
		return nil, err
	}

	return &handler.Response{Status: 200, Result: listingEntity}, nil
}

func (h *Handler) handlePut(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	// expected_hash is read raw, by its key's presence, and judged at the CAS
	// step (putExpectedHash): a typed decode reads a present null as absent
	// and refuses a malformed hash as invalid_params before authority.
	var putReq struct {
		Entity       cbor.RawMessage `cbor:"entity,omitempty"`
		ExpectedHash cbor.RawMessage `cbor:"expected_hash,omitempty"`
		TreeID       string          `cbor:"tree_id,omitempty"`
	}
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &putReq); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "could not decode put-request params")
		}
	}
	cas, expectedHash, casErr := putExpectedHash(req.Params.Data)

	// Path comes from the effective resource target (§5.2, 0.8.2.20), never
	// resource.Targets[0] (the F68 bypass). tree:put writes at a path derived
	// from the resource, so §3.3 makes it resource-requiring and its
	// cardinality rule applies: an empty effective set — absent, or a lone
	// target the caller excluded — is path_required, more than one is
	// ambiguous_resource, a single pattern is malformed_resource. Until
	// K-27a-2's core rows drove it, put took effective[0] and answered 200 to
	// the last two (core_effective_put_*).
	path, refusal := hctx.ResourceSubject("put")
	if refusal != nil {
		return refusal, nil
	}
	// V7 §1.4 + v7.72 §9.5a CORE-TREE-PATH-FLEX-1: reject paths with
	// control characters (NUL, C0 range, DEL). Caller paths come in any
	// form — absolute, peer-relative, raw — so we validate the
	// character set up-front before qualification touches the store.
	if err := store.ValidatePathChars(path); err != nil {
		return handler.NewErrorResponse(400, "invalid_path", err.Error())
	}
	// Level 2 capability check: put's path check, first (core D DRAFT 3).
	if !hctx.PeerOwnAct() {
		capData, err := capability.DecodeCapability(hctx.CallerCapability)
		if err != nil {
			// A capability is present and does not decode: refuse, never skip
			// the check (the checkPathPerm fail-open's sibling, fixed there
			// 2026-11-19).
			return handler.NewErrorResponse(403, "capability_denied", "caller capability does not decode")
		}
		{
			granterPeerID, gerr := capability.ResolveGranterPeerID(capData.Granter, hctx.Store, hctx.LocalPeerID)
			if gerr != nil {
				return handler.NewErrorResponse(403, "capability_denied", "granter unresolvable: "+gerr.Error())
			}
			if !capability.CheckCallerPathBounded("put", path, capData, hctx.ServeBound, hctx.HandlerPattern, hctx.LocalPeerID, granterPeerID) {
				return handler.NewErrorResponse(403, "capability_denied", "insufficient capability for path: "+path)
			}
		}
	}

	// Entity admission, after the path check and before the precondition
	// (ENTITY-CORE-PROTOCOL §6.3, core D DRAFT 3 item 2): §5.2 runs every
	// authority step before the handler judges params.data, the path check is
	// put's authority step, and it reads no part of `entity`. A caller that
	// may not write the path gets 403 whatever entity it sent. Admission still
	// precedes the precondition: a submission that is not an entity fails on
	// every retry, and a 409 would tell the caller it lost a race it can win.
	// (D DRAFT 3 corrects the F200 ruling go followed at DRAFT 12, which put
	// admission ahead of the path check.)
	// A removal is `entity` absent OR null (core §3.9 put-request: "Absent or
	// null: remove binding at path"; §6.3; §1.3, a null optional field is
	// absent to application logic unless its definition says otherwise, and
	// `entity`'s says removal). The member decodes into a RawMessage, so a
	// present null is the one byte 0xf6 and must not be read as a write
	// (G-09p-1: it answered 400 invalid_request). A present empty map or any
	// other value is a write and goes to admission.
	removal := putEntityIsRemoval(putReq.Entity)
	var ent entity.Entity
	if !removal {
		// Decode the entity to store. A non-decoding submission is the generic
		// structurally-invalid case → §3.3's 400 default `invalid_request`
		// (EXTENSION-TREE Appendix A `put`/`set` row 1, v4.4). Note `put`/`get` are
		// the two CORE tree operations (ENTITY-CORE-PROTOCOL §6.3), and §3.3 routes
		// all tree-handler error codes to EXTENSION-TREE Appendix A (§3.3 line 851).
		if err := ecf.Decode(putReq.Entity, &ent); err != nil {
			// A content_hash whose leading format code the peer does not support is
			// the §1.2 ingest-dispatch case → 400 `unsupported_content_hash_format`
			// (EXTENSION-TREE Appendix A `put` row 4 / ENTITY-CORE-PROTOCOL §4.7
			// row 5), NOT the generic structural row: the value IS a well-formed
			// hash byte string, the peer simply cannot verify its format. A
			// mis-sized hash under a KNOWN format is ErrInvalidHash (not
			// ErrUnknownAlgorithm), so it correctly falls through to invalid_request.
			if errors.Is(err, hash.ErrUnknownAlgorithm) || errors.Is(err, hash.ErrUnsupportedContentHashFormat) {
				return handler.NewErrorResponse(400, "unsupported_content_hash_format", fmt.Sprintf("content_hash names an unsupported format: %v", err))
			}
			return handler.NewErrorResponse(400, "invalid_request", fmt.Sprintf("could not decode entity: %v", err))
		}

		// STRUCTURAL admission (step 1 of ENTITY-CORE-PROTOCOL §6.3's two-step
		// ladder): the submitted value MUST be a `core/entity`, whose three fields
		// — type, data, content_hash — are ALL required (ENTITY-NATIVE-TYPE-SYSTEM
		// §8.1, no `optional` marker; §2.8 "all three keys are required"). An ABSENT
		// (or null) content_hash is a structural defect → 400 `invalid_request`
		// (EXTENSION-TREE Appendix A `put` row 1, v4.5), NOT a hash mismatch. go's
		// decode maps an absent key to the zero Hash, which `hash.Validate` cannot
		// tell from a present-but-wrong hash (both mismatch), so presence is
		// detected here from the raw CBOR. The hash *value* comparison is step 2
		// (below): only a PRESENT, well-formed, non-matching hash is `hash_mismatch`.
		if present, err := entityCarriesContentHash(putReq.Entity); err != nil {
			return handler.NewErrorResponse(400, "invalid_request", fmt.Sprintf("could not decode entity: %v", err))
		} else if !present {
			return handler.NewErrorResponse(400, "invalid_request", "entity missing required content_hash field")
		}

		// Validate the decoded entity. entity.Validate() covers two distinct §3.3
		// rows, so the code MUST branch on which failed (Validate checks empty
		// type/data BEFORE the hash — flipping wholesale to hash_mismatch, as the
		// worklist prose read, would mis-code the structural cases):
		//   - content-hash mismatch → 400 `hash_mismatch` (Appendix A row 2; the
		//     same code EXTENSION-CONTENT §923 uses for this failure).
		//   - empty type/data (structurally invalid) → §3.3's 400 default
		//     `invalid_request`.
		// (The 409 `hash_mismatch` CAS-race rows above are a different failure and
		// were already conformant.)
		if err := ent.Validate(); err != nil {
			if errors.Is(err, hash.ErrHashMismatch) {
				return handler.NewErrorResponse(400, "hash_mismatch", fmt.Sprintf("entity content hash does not match: %v", err))
			}
			// Defensive: a format that decoded (FromBytes accepted its length) but
			// cannot be computed → unsupported_content_hash_format (row 4). Not
			// reachable while FromBytes rejects every unallocated code first, but
			// kept so the row's code is minted wherever the format is refused.
			if errors.Is(err, hash.ErrUnknownAlgorithm) || errors.Is(err, hash.ErrUnsupportedContentHashFormat) {
				return handler.NewErrorResponse(400, "unsupported_content_hash_format", fmt.Sprintf("content_hash names an unsupported format: %v", err))
			}
			return handler.NewErrorResponse(400, "invalid_request", fmt.Sprintf("entity validation failed: %v", err))
		}
	}

	// §3.4.1a, REVISION 3.17 DRAFT 3 H-5 rule 4: a tracking config's prefix is
	// "/" or a path ending with "/", refused where it is configured, so /{p}
	// and /{p}/ never both name a tracked root (TREE-PREFIX-SLASH).
	if ent.Type == types.TypeTreeTrackingConfig {
		if _, bare := store.SplitNamespace(path); strings.HasPrefix(bare, trackingConfigPrefix) {
			var cfg types.TrackingConfigData
			if err := ecf.Decode(ent.Data, &cfg); err != nil || !ValidTrackingPrefix(cfg.Prefix) {
				return handler.NewErrorResponse(400, "invalid_params",
					fmt.Sprintf("tracking-config prefix %q must be \"/\" or a path ending with \"/\" (§3.4.1a)", cfg.Prefix))
			}
		}
	}

	// CAS check (V7 §3.9, PROPOSAL-INCREMENTAL-TRIE-ROOT-TRACKING R8; v7.50
	// CAS-create variant; PROPOSAL-POST-0.8.3.41-A Z2). A present
	// expected_hash is always a condition:
	//   - ZERO_HASH or null: CAS-create — succeed iff path is unbound.
	//   - a well-formed system/hash: succeed iff current binding equals it.
	//   - anything else: 400 invalid_params (an unrun format: 400
	//     unsupported_content_hash_format; malformed wins), binding untouched.
	//   - absent: unconditional, no check.
	// Applies to both write and remove operations.
	switch cas {
	case casInvalid:
		if errors.Is(casErr, hash.ErrUnknownAlgorithm) {
			return handler.NewErrorResponse(400, "unsupported_content_hash_format",
				fmt.Sprintf("expected_hash names a format this peer does not run: %v", casErr))
		}
		// params.data is the handler's to judge (§5.2 "How deep member types
		// goes"): 400 invalid_params, judged at the expected_hash step
		// (-41-A Z2, DRAFT 3; conformance C-29d-2). DRAFT 1 said invalid_request.
		return handler.NewErrorResponse(400, "invalid_params",
			fmt.Sprintf("expected_hash is not a well-formed system/hash: %v", casErr))
	case casCreate:
		if _, bound := hctx.LocationIndex.Get(path); bound {
			// The current hash is not named: a put-only caller may not
			// read it (A-67). A caller with get asks tree:get mode=hash.
			return handler.NewErrorResponse(409, "hash_mismatch",
				"expected_hash zero (CAS-create) but path is already bound: "+path)
		}
	case casReplace:
		currentHash, bound := hctx.LocationIndex.Get(path)
		if !bound {
			return handler.NewErrorResponse(409, "hash_mismatch",
				"expected_hash set but no binding exists at path: "+path)
		}
		if currentHash != expectedHash {
			return handler.NewErrorResponse(409, "hash_mismatch",
				fmt.Sprintf("expected_hash %s does not match the current binding at path %s",
					expectedHash.String(), path))
		}
	}

	if removal {
		// Remove binding.
		removed, ok, cascadeResult, err := hctx.TreeRemove(path, "delete")
		if err != nil {
			// A store failure is 500 storage_error, never an answer of
			// absence: the store could not establish what was bound, so it
			// must not say "not bound" (core -K K8, workbench-go K-1).
			return nil, ecerrors.Storage("tree put: unbind "+path, err)
		}
		if !ok {
			return handler.NewErrorResponse(404, "not_found", "path not bound: "+path)
		}
		_ = removed
		resultEntity, err := putResult(hash.Hash{})
		if err != nil {
			return nil, err
		}
		if !cascadeResult.IsComplete() {
			return cascadeToPartialResponse(cascadeResult, resultEntity)
		}
		return &handler.Response{Status: 200, Result: resultEntity}, nil
	}

	// Store and bind.
	storedHash, err := hctx.Store.Put(ent)
	if err != nil {
		// A content-store failure is 500 storage_error (507 when full), never
		// not_found (core -K K8, workbench-go K-5).
		return nil, ecerrors.Storage("tree put: store", err)
	}
	cascadeResult, err := hctx.TreeSet(path, storedHash, "put")
	if err != nil {
		// TreeSet's error is the commit side only: the binding did not land.
		return nil, ecerrors.Storage(fmt.Sprintf("tree put: bind %q", path), err)
	}

	resultEntity, err := putResult(storedHash)
	if err != nil {
		return nil, err
	}
	if !cascadeResult.IsComplete() {
		return cascadeToPartialResponse(cascadeResult, resultEntity)
	}
	return &handler.Response{Status: 200, Result: resultEntity}, nil
}

// putEntityIsRemoval reports whether put-request.entity, as raw CBOR, asks
// for a removal: the member absent, or present as null (core §3.9).
func putEntityIsRemoval(raw cbor.RawMessage) bool {
	return len(raw) == 0 || (len(raw) == 1 && raw[0] == 0xf6)
}

// putResult is put's result (core §6.3, -M M4): a system/hash entity whose
// data is the hash now bound at the path — h, or ZERO_HASH (the zero Hash's
// spelling) after a removal. A byte string, never a map carrying it: the
// value a following conditional put names in expected_hash.
func putResult(h hash.Hash) (entity.Entity, error) {
	raw, err := ecf.Encode(h.Bytes())
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity("system/hash", cbor.RawMessage(raw))
}

// cascadeToPartialResponse builds a 207 Multi-Status response from a cascade
// result. The original handler result entity is included in the response's
// Included map so callers can still access the put-result data.
func cascadeToPartialResponse(cr *store.CascadeResult, originalResult entity.Entity) (*handler.Response, error) {
	partial := types.PartialResultData{
		BindingCommitted:   cr.BindingCommitted,
		ConsumersCompleted: cr.Completed,
		ConsumersSkipped:   cr.Skipped,
		CascadeDepth:       cr.CascadeDepth,
	}
	for _, h := range cr.Halted {
		partial.ConsumersHalted = append(partial.ConsumersHalted, types.PartialResultHaltEntry{
			Name: h.Name,
			Error: types.PartialResultError{
				Code:    h.Error.Code,
				Message: h.Error.Message,
			},
		})
	}
	partialEnt, err := partial.ToEntity()
	if err != nil {
		return nil, fmt.Errorf("encoding partial-result: %w", err)
	}
	included := map[hash.Hash]entity.Entity{}
	if !originalResult.ContentHash.IsZero() {
		included[originalResult.ContentHash] = originalResult
	}
	return &handler.Response{
		Status:   handler.StatusMultiStatus,
		Result:   partialEnt,
		Included: included,
	}, nil
}

// Register registers the tree handler with a handler registry.
func Register(reg *handler.Registry) *Handler {
	h := NewHandler()
	reg.Register(handlerPattern, h)
	return h
}

// CreateGetRequest creates a get request entity and resource target for the given path.
func CreateGetRequest(path, mode string) (entity.Entity, *types.ResourceTarget, error) {
	getReq := types.GetRequestData{
		Mode: mode,
	}
	ent, err := getReq.ToEntity()
	if err != nil {
		return entity.Entity{}, nil, err
	}
	return ent, &types.ResourceTarget{Targets: []string{path}}, nil
}

// CreatePutRequest creates a put request entity and resource target.
func CreatePutRequest(path string, ent *entity.Entity) (entity.Entity, *types.ResourceTarget, error) {
	return CreatePutRequestCAS(path, ent, nil)
}

// CreatePutRequestCAS creates a put request with an optional expected_hash
// for compare-and-swap semantics (V7 §3.9).
func CreatePutRequestCAS(path string, ent *entity.Entity, expectedHash *hash.Hash) (entity.Entity, *types.ResourceTarget, error) {
	putReq := types.PutRequestData{ExpectedHash: expectedHash}
	if ent != nil {
		raw, err := ecf.Encode(*ent)
		if err != nil {
			return entity.Entity{}, nil, err
		}
		putReq.Entity = cbor.RawMessage(raw)
	}
	reqEntity, err := putReq.ToEntity()
	if err != nil {
		return entity.Entity{}, nil, err
	}
	return reqEntity, &types.ResourceTarget{Targets: []string{path}}, nil
}

// casPrecondition is what a put's expected_hash asks for.
type casPrecondition int

const (
	casNone    casPrecondition = iota // expected_hash absent: unconditional
	casCreate                         // ZERO_HASH or null: the path must be unbound
	casReplace                        // a well-formed system/hash: the binding must be it
	casInvalid                        // present and not a well-formed system/hash: 400
)

// putExpectedHash reads expected_hash from the put-request's raw params, by
// the key's presence (PROPOSAL-POST-0.8.3.41-A Z1/Z2, §3.9 as drafted).
//
// The typed decode cannot do this: fxamacker decodes a CBOR null into a nil
// *hash.Hash, which read as "absent" and made `expected_hash: null` an
// unconditional overwrite, and Hash.UnmarshalCBOR maps an empty byte string to the zero
// Hash, which read as CAS-create. Under the draft a present null is
// CAS-create, ZERO_HASH is exactly 0x00‖0x00×32 recognized before any format
// test, and any other value that is not a well-formed system/hash is 400
// invalid_request. A well-formed hash under a format this peer does not run
// keeps FromBytes's judgement.
func putExpectedHash(params cbor.RawMessage) (casPrecondition, hash.Hash, error) {
	if len(params) == 0 {
		return casNone, hash.Hash{}, nil
	}
	var m map[string]cbor.RawMessage
	if err := ecf.Decode(params, &m); err != nil {
		return casInvalid, hash.Hash{}, err
	}
	v, ok := m["expected_hash"]
	if !ok {
		return casNone, hash.Hash{}, nil
	}
	if len(v) == 1 && v[0] == 0xf6 {
		return casCreate, hash.Hash{}, nil
	}
	var b []byte
	if err := ecf.Decode(v, &b); err != nil {
		return casInvalid, hash.Hash{}, fmt.Errorf("expected_hash is not a byte string: %w", err)
	}
	if hash.IsZeroHashWire(b) {
		return casCreate, hash.Hash{}, nil
	}
	h, err := hash.FromBytes(b)
	if err != nil {
		return casInvalid, hash.Hash{}, err
	}
	return casReplace, h, nil
}

// entityCarriesContentHash reports whether the raw put-request entity CBOR
// carries a present, non-null `content_hash` field — the structural presence
// test for step 1 of §6.3's admission ladder (ENTITY-NATIVE-TYPE-SYSTEM §8.1:
// content_hash is a required field of core/entity). It returns (false, nil)
// when the key is absent or CBOR-null (a required field cannot be either), and
// (false, err) when the value is not even a decodable CBOR map — both routes
// resolve to `invalid_request` at the call site. A present, well-formed value
// (even a wrong one) returns (true, nil); the hash *value* is then compared in
// step 2, where a real mismatch is `hash_mismatch`.
func entityCarriesContentHash(raw cbor.RawMessage) (bool, error) {
	var m map[string]cbor.RawMessage
	if err := ecf.Decode(raw, &m); err != nil {
		return false, err
	}
	v, ok := m["content_hash"]
	if !ok {
		return false, nil
	}
	// CBOR null (0xf6) / undefined (0xf7): present-but-null is not a value.
	if len(v) == 1 && (v[0] == 0xf6 || v[0] == 0xf7) {
		return false, nil
	}
	return true, nil
}

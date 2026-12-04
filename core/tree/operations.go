package tree

import (
	"context"
	"encoding/hex"
	"fmt"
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

// validatePrefix checks that a non-empty prefix ends with "/".
func validatePrefix(prefix string) bool {
	return prefix == "" || strings.HasSuffix(prefix, "/")
}

// resolveSnapshot looks up a snapshot entity by hash, first in the content store
// then in hctx.Included. Returns the decoded SnapshotData and true if found.
func resolveSnapshot(hctx *handler.HandlerContext, h hash.Hash) (types.SnapshotData, bool) {
	// Try content store first.
	if ent, ok := hctx.Store.Get(h); ok {
		if ent.Type == types.TypeTreeSnapshot {
			if snap, err := types.SnapshotDataFromEntity(ent); err == nil {
				return snap, true
			}
		}
	}
	// Try included entities.
	if hctx.Included != nil {
		if ent, ok := hctx.Included[h]; ok {
			if ent.Type == types.TypeTreeSnapshot {
				if snap, err := types.SnapshotDataFromEntity(ent); err == nil {
					return snap, true
				}
			}
		}
	}
	return types.SnapshotData{}, false
}

// remap performs prefix substitution per §5.4.
func remap(fullPath, sourcePrefix, targetPrefix string) string {
	if sourcePrefix == "" || targetPrefix == "" {
		return fullPath
	}
	if strings.HasPrefix(fullPath, sourcePrefix) {
		return targetPrefix + fullPath[len(sourcePrefix):]
	}
	return fullPath
}

// applyPrefix computes the target path for a trie-relative path during merge.
// Since snapshots no longer carry a prefix (I3), the merge uses source_prefix and
// target_prefix from the merge request params directly.
func applyPrefix(relPath, sourcePrefix, targetPrefix string) string {
	if targetPrefix != "" {
		return targetPrefix + relPath
	}
	if sourcePrefix != "" {
		return sourcePrefix + relPath
	}
	return relPath
}

// checkPathPerm performs the Level 2 capability check. Returns true if
// allowed. No capability is allowed only on the peer's own act (core -C
// Amendment 1); on any other dispatch it has no authority.
func checkPathPerm(hctx *handler.HandlerContext, basePermission, path string) bool {
	if hctx.CallerCapability.ContentHash.IsZero() {
		return hctx.PeerOwnAct()
	}
	capData, err := types.CapabilityTokenDataFromEntity(hctx.CallerCapability)
	if err != nil {
		// A capability is present and does not decode: refuse. This read
		// `return true` until 2026-11-19, failing open.
		return false
	}
	granterPeerID, gerr := capability.ResolveGranterPeerID(capData.Granter, hctx.Store, hctx.LocalPeerID)
	if gerr != nil {
		return false
	}
	return capability.CheckCallerPathBounded(basePermission, path, capData, hctx.ServeBound, hctx.HandlerPattern, hctx.LocalPeerID, granterPeerID)
}

func (h *Handler) handleSnapshot(_ context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing location index")
	}

	// Decode params.
	var snapReq types.SnapshotRequestData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &snapReq); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "could not decode snapshot-request params")
		}
	}

	// Prefix from the effective resource target (§5.2, 0.8.2.20) first, fallback
	// to params. effective[0], never Targets[0] — the F68 subject rule.
	//
	// N6 (0.8.2.24, EXTENSION-TREE §get row) — the TWO empties differ here for
	// the SAME reason as tree:get, and worse. A genuinely absent resource asks
	// for the whole-tree (or params-prefix) snapshot — legitimate. But a
	// resource PRESENT with a non-empty target set whose effective set is empty
	// (the caller named a target and excluded it, §5.2) is a different request
	// and MUST be refused 400 path_required. Snapshot is the widest form of the
	// N6 defect: §8.4 exempts the snapshot→diff path from the path check, so
	// serving a self-excluded target the whole-tree snapshot (validatePrefix("")
	// is true) would answer a request for one excluded path with a snapshot of
	// the entire tree — py drove exactly this leak 2026-09-12. Landed only at
	// tree:get in the 0.8.2.24 fold; py's cross-impl finding surfaced snapshot.
	eff := hctx.EffectiveTargets()
	if len(eff) == 0 && hctx.Resource != nil && len(hctx.Resource.Targets) > 0 {
		return handler.NewErrorResponse(400, "path_required",
			"resource is present with a non-empty target set whose effective set is empty (all targets excluded) — not the absent-resource snapshot case (N6)")
	}
	prefix := snapReq.Prefix
	if len(eff) > 0 {
		prefix = eff[0]
	}

	if !validatePrefix(prefix) {
		return handler.NewErrorResponse(400, "invalid_prefix", "non-empty prefix must end with /")
	}

	// Level 2 capability check.
	if !checkPathPerm(hctx, "get", prefix) {
		return handler.NewErrorResponse(403, "capability_denied", "insufficient capability for snapshot prefix: "+prefix)
	}

	// A snapshot commits to the bindings under `prefix`. §11 exempts `diff` from
	// path checks — sound ONLY while a snapshot cannot commit to bindings the
	// caller may not see; py drove the leak (snapshot the prefix, diff against an
	// empty snapshot, and the excluded key + its content hash fall out of `added`,
	// via the one operation the spec says needs no authority — 2026-09-12). So
	// under a caller capability the snapshot is per-binding filtered exactly as
	// extract/listing are (EXTENSION-TREE §8.4 unswept row). The tracked-root
	// fast path returns a root over UNFILTERED bindings, so it is bypassed when a
	// cap is present — a filter added only to the rebuild branch would be silently
	// skipped through the O(1) path (py flagged this too).
	capScoped := !hctx.PeerOwnAct()

	var root hash.Hash
	if h.tracker != nil && !capScoped {
		// Short-circuit: tracked root maintained for this prefix (EXTENSION-TREE
		// v3.8 §3.4 — O(1) instead of O(N) rebuild). Only for the cap-free
		// (local/trusted) case, where there is nothing to filter.
		if r, ok := h.tracker.Root(prefix); ok {
			root = r
		}
	}

	if root.IsZero() {
		// Build trie from location index bindings per EXTENSION-TREE v3.3 §3.
		// List returns qualified paths; trim the full qualified prefix to get relative keys.
		qualifiedPrefix := store.QualifyPath(string(hctx.LocalPeerID), prefix)
		entries, err := store.ListChecked(hctx.LocationIndex, prefix)
		if err != nil {
			// A listing cut short by the store is 500 storage_error, never a shorter 200 (core -K DRAFT 2 §11.1).
			return nil, ecerrors.Storage("tree snapshot: list "+prefix, err)
		}
		var bindings []Binding
		for _, e := range entries {
			rel := strings.TrimPrefix(e.Path, qualifiedPrefix)
			if rel == "" {
				continue
			}
			// Per-binding capability filter (checkPathPerm is a no-op when no cap
			// is present). Filtering before BuildTrie is re-rooting (§6.2): the
			// snapshot root is complete against what the caller may see.
			if !checkPathPerm(hctx, "get", e.Path) {
				continue
			}
			bindings = append(bindings, Binding{Path: rel, Hash: e.Hash})
		}

		root, err = BuildTrie(hctx.Store, bindings)
		if err != nil {
			return handler.NewErrorResponse(500, "internal_error", "failed to build trie: "+err.Error())
		}
	}

	snap := types.SnapshotData{
		Root: root,
	}
	snapEntity, err := snap.ToEntity()
	if err != nil {
		return nil, err
	}
	return &handler.Response{Status: 200, Result: snapEntity}, nil
}

func (h *Handler) handleDiff(_ context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store")
	}

	var diffReq types.DiffRequestData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &diffReq); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "could not decode diff-request params")
		}
	}

	if diffReq.Base.IsZero() || diffReq.Target.IsZero() {
		return handler.NewErrorResponse(400, "invalid_params", "base and target snapshot hashes are required")
	}

	// No caller capability: the peer's own act, over what it holds.
	if !capScoped(hctx) {
		baseSnap, ok := resolveSnapshot(hctx, diffReq.Base)
		if !ok {
			return handler.NewErrorResponse(404, "snapshot_not_found", "base snapshot not found: "+diffReq.Base.String())
		}
		targetSnap, ok := resolveSnapshot(hctx, diffReq.Target)
		if !ok {
			return handler.NewErrorResponse(404, "snapshot_not_found", "target snapshot not found: "+diffReq.Target.String())
		}
		added, removed, changed, unchanged, err := TrieDiff(hctx.Store, baseSnap.Root, targetSnap.Root)
		if iw, ok := AsIncompleteWalk(err); ok {
			return diffIncompleteWalk(iw, diffReq, baseSnap, targetSnap)
		} else if err != nil {
			return nil, ecerrors.Storage("tree diff", err)
		}
		return diffResponse(diffReq, added, removed, changed, unchanged)
	}

	// A-67 DRAFT 3 Amendment 1 §13.1, the TREE §4.2 diff row (core -L L1-L3,
	// Amendment 3 item 5): each snapshot is admitted by SUPPLIED — its entity
	// carried in this request — or as the CURRENT snapshot of `prefix`, which
	// the caller may `get` under. Nothing else: the arm that admitted the
	// snapshot of a REVISION version is withdrawn, and a non-current snapshot
	// named by hash alone answers 404 snapshot_not_found exactly as one not
	// held, with and without prefix. Every trie node the diff reads is
	// admitted like a leaf: supplied, or a node of the trie the caller reads
	// at prefix now. A node that is neither is not resolvable, the same miss
	// a node not held is.
	anchor := snapshotAnchor(hctx, diffReq.Prefix)
	nodes := &admittedNodes{
		supplied: []map[hash.Hash]entity.Entity{hctx.Included},
		lazy:     []func() (store.ContentStore, error){anchor.readable},
	}
	admit := func(named hash.Hash) (types.SnapshotData, bool, error) {
		if snap, ok := suppliedSnapshot(named, hctx.Included); ok {
			return snap, true, nil
		}
		return anchor.current(named)
	}
	baseSnap, ok, err := admit(diffReq.Base)
	if err != nil {
		return nil, ecerrors.Storage("tree diff: admit base", err)
	}
	if !ok {
		return handler.NewErrorResponse(404, "snapshot_not_found", "base snapshot not found: "+diffReq.Base.String())
	}
	targetSnap, ok, err := admit(diffReq.Target)
	if err != nil {
		return nil, ecerrors.Storage("tree diff: admit target", err)
	}
	if !ok {
		return handler.NewErrorResponse(404, "snapshot_not_found", "target snapshot not found: "+diffReq.Target.String())
	}
	added, removed, changed, unchanged, werr := TrieDiff(nodes, baseSnap.Root, targetSnap.Root)
	if err := nodes.Err(); err != nil {
		return nil, ecerrors.Storage("tree diff: readable nodes at "+diffReq.Prefix, err)
	}
	// §3.8 R1: a node that is neither supplied nor readable does not
	// resolve — whether the peer holds it for someone else or not at all —
	// and the diff is 502 incomplete_walk, one answer for both (core -L
	// Amendment 3 item 5).
	if iw, ok := AsIncompleteWalk(werr); ok {
		return diffIncompleteWalk(iw, diffReq, baseSnap, targetSnap)
	} else if werr != nil {
		return nil, ecerrors.Storage("tree diff", werr)
	}
	return diffResponse(diffReq, added, removed, changed, unchanged)
}

// diffIncompleteWalk answers a diff whose walk did not complete: 502
// incomplete_walk (EXTENSION-TREE §3.8 R1). A miss on a root is declared by
// the snapshot that named it (R3).
func diffIncompleteWalk(iw *IncompleteWalkError, diffReq types.DiffRequestData, baseSnap, targetSnap types.SnapshotData) (*handler.Response, error) {
	iw = iw.WithDeclarer(baseSnap.Root, diffReq.Base).WithDeclarer(targetSnap.Root, diffReq.Target)
	return IncompleteWalkResponse(iw)
}

func diffResponse(diffReq types.DiffRequestData, added, removed map[string]hash.Hash, changed map[string]types.DiffChangeData, unchanged uint64) (*handler.Response, error) {
	diff := types.DiffData{
		Base:      diffReq.Base,
		Target:    diffReq.Target,
		Added:     added,
		Removed:   removed,
		Changed:   changed,
		Unchanged: unchanged,
	}
	diffEntity, err := diff.ToEntity()
	if err != nil {
		return nil, err
	}
	return &handler.Response{Status: 200, Result: diffEntity}, nil
}

func (h *Handler) handleMerge(_ context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	var mergeReq types.MergeRequestData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &mergeReq); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "could not decode merge-request params")
		}
	}

	// What this operation carried, keyed by computed hash: the envelope's
	// included map (and its root), set below when source_envelope is given.
	var envSupplied map[hash.Hash]entity.Entity
	fromEnvelope := len(mergeReq.SourceEnvelope) > 0

	// If source_envelope is provided, ingest its entities and use the root as source.
	// Accepts either a raw envelope or an entity wrapping an envelope (from continuation chains).
	if fromEnvelope {
		var env entity.Envelope

		// Try decoding as entity first (from continuation chain: extract result entity).
		var ent entity.Entity
		if err := ecf.Decode(mergeReq.SourceEnvelope, &ent); err == nil && ent.Type != "" {
			// It's an entity wrapping the envelope — decode entity's data as envelope.
			// Only an envelope is one (§5.4: "the extract result entity"). A
			// continuation step with no on_error forwards an error result
			// (CONTINUATION §3.4), so a refused extract arrives here as a
			// system/protocol/error; decoded as an envelope it has an empty root
			// and surfaced as 404 snapshot_not_found, hiding the refusal that
			// caused it (cut B B-5, workbench-go ROUTING-2026-11-06-d).
			if ent.Type != types.TypeEnvelope {
				msg := fmt.Sprintf("source_envelope is a %q, not a %q", ent.Type, types.TypeEnvelope)
				if ent.Type == types.TypeError {
					if ed, derr := types.ErrorDataFromEntity(ent); derr == nil && ed.Code != "" {
						msg += " — the upstream step answered " + ed.Code + ": " + ed.Message
					}
				}
				return handler.NewErrorResponse(400, "invalid_params", msg)
			}
			if err2 := ecf.Decode(ent.Data, &env); err2 != nil {
				return handler.NewErrorResponse(400, "invalid_params",
					fmt.Sprintf("could not decode entity data as envelope: %v", err2))
			}
		} else if err := ecf.Decode(mergeReq.SourceEnvelope, &env); err != nil || env.Root.Type == "" {
			return handler.NewErrorResponse(400, "invalid_params",
				"could not decode source_envelope as entity or envelope")
		}
		if env.Root.Type != types.TypeTreeSnapshot {
			return handler.NewErrorResponse(400, "invalid_params",
				fmt.Sprintf("source_envelope root is a %q, not a %q", env.Root.Type, types.TypeTreeSnapshot))
		}
		// §1.8 resolution integrity, applied to a surface that bypasses the receive
		// boundary: the source_envelope arrives INSIDE params.data, so its nested
		// included map is never seen by Envelope.ValidateAll — yet the merge binds
		// paths to the hashes it carries. Bind every included key to its content
		// BEFORE ingest (a mis-keyed entry is the forgery vector core-rust routed
		// 2026-09-13) and refuse a failed Put rather than dropping it silently,
		// which would leave a binding resolving to nothing while merge reports 200.
		if err := entity.VerifyIncludedKeyBinding(env.Included); err != nil {
			return handler.NewErrorResponse(400, "invalid_params",
				"merge source_envelope included map failed §1.8 key-binding: "+err.Error())
		}
		// A-67 DRAFT 3 Amendment 1 §13.1, merge `included` (arch
		// ROUTING-2026-11-20-e G-20b-3 L-4, [MUST]): supplied bytes are
		// STAGED for this operation, never stored on receipt. The peer
		// persists only what the merge binds (below, at the bind) and the
		// trie nodes it computes; dry_run and a refused merge persist
		// nothing. The stage is a scratch content store, so an entry the
		// store would refuse is refused here, 400, before anything is bound.
		stage := store.NewMemoryContentStore()
		for _, ent := range env.Included {
			if _, err := stage.Put(ent); err != nil {
				return handler.NewErrorResponse(400, "invalid_params",
					"merge source_envelope included entity rejected: "+err.Error())
			}
		}
		rootHash, err := stage.Put(env.Root)
		if err != nil {
			return handler.NewErrorResponse(400, "invalid_params",
				"merge source_envelope root rejected: "+err.Error())
		}
		mergeReq.Source = rootHash
		envSupplied = make(map[hash.Hash]entity.Entity, len(env.Included)+1)
		for h, e := range env.Included {
			envSupplied[h] = e
		}
		root := env.Root
		root.ContentHash = rootHash
		envSupplied[rootHash] = root
	}

	if mergeReq.Source.IsZero() {
		return handler.NewErrorResponse(400, "invalid_params", "source snapshot hash or source_envelope is required")
	}

	strategy := mergeReq.Strategy
	if strategy == "" {
		strategy = "no-overwrite"
	}
	if strategy != "no-overwrite" && strategy != "source-wins" && strategy != "target-wins" {
		return handler.NewErrorResponse(400, "invalid_params", "unknown merge strategy: "+strategy)
	}

	dryRun := mergeReq.DryRun != nil && *mergeReq.DryRun

	// Resolve source snapshot: the staged envelope root, or by hash.
	var sourceSnap types.SnapshotData
	var ok bool
	if fromEnvelope {
		sourceSnap, ok = suppliedSnapshot(mergeReq.Source, envSupplied)
	} else {
		sourceSnap, ok = resolveSnapshot(hctx, mergeReq.Source)
	}
	if !ok {
		return handler.NewErrorResponse(404, "snapshot_not_found", "source snapshot not found: "+mergeReq.Source.String())
	}

	// A-67 DRAFT 3 Amendment 1 §13.1, merge `source` (core -L L1-L3; arch
	// ROUTING-2026-11-20-e G-20b-2 L-3): a snapshot named by hash is admitted
	// only if supplied (the envelope's root, or carried in the request) or as
	// source_prefix's CURRENT snapshot for this caller. The arm that admitted
	// the snapshot of a version reachable from a reference of the prefix's
	// history is withdrawn: a merge from a version is REVISION `merge`. Held
	// is not admitted, and an inadmissible source answers exactly as one not
	// held, at the same step. snapFromAnchor: admitted through the anchor, so
	// its leaves are bindings this caller reads at source_prefix now.
	snapFromAnchor := false
	srcAnchor := snapshotAnchor(hctx, mergeReq.SourcePrefix)
	if capScoped(hctx) && !fromEnvelope {
		if _, carried := suppliedSnapshot(mergeReq.Source, hctx.Included); !carried {
			_, current, err := srcAnchor.current(mergeReq.Source)
			if err != nil {
				return nil, ecerrors.Storage("tree merge: admit source", err)
			}
			if !current {
				return handler.NewErrorResponse(404, "snapshot_not_found", "source snapshot not found: "+mergeReq.Source.String())
			}
			snapFromAnchor = true
		}
	}

	// Extract flat bindings from trie for merge iteration. The walk reads the
	// staged envelope and the request's included map first; nothing staged
	// reaches the store by being read.
	//
	// Core -L Amendment 3 item 5 [MUST] (A-67 DRAFT 3 Amendment 1 §13.1,
	// merge interior nodes; arch ROUTING-2026-11-20-e G-20b-8 L-8): under a
	// caller capability every trie node the merge reads is admitted like a
	// leaf — SUPPLIED (staged envelope, request included) or READABLE: a node
	// of the trie the caller reads at the target now (nodes an envelope omits
	// as unchanged are the target's), or of source_prefix's current trie when
	// the source was admitted through that anchor. The store is not a source:
	// a node held for someone else does not resolve, which is exactly how a
	// node not held does not resolve — one answer, at the same step.
	nodes := &admittedNodes{
		supplied: []map[hash.Hash]entity.Entity{envSupplied, hctx.Included},
	}
	if !capScoped(hctx) {
		nodes.readable = []store.ContentStore{hctx.Store}
	} else {
		if snapFromAnchor {
			nodes.lazy = append(nodes.lazy, srcAnchor.readable)
		}
		tp := mergeReq.TargetPrefix
		if tp == "" {
			tp = mergeReq.SourcePrefix
		}
		nodes.lazy = append(nodes.lazy, targetTrie(hctx, tp).readable)
	}
	sourceBindings, werr := CollectAllBindings(nodes, sourceSnap.Root, "")
	if err := nodes.Err(); err != nil {
		return nil, ecerrors.Storage("tree merge: readable nodes", err)
	}
	// §3.8 R1: a source trie node that does not resolve is 502
	// incomplete_walk before anything is bound — never a merge of the
	// bindings that happened to resolve. Under a caller capability a node
	// held for someone else and a node not held are the same miss here
	// (admittedNodes never reads the store), so they get the same answer.
	if iw, ok := AsIncompleteWalk(werr); ok {
		return IncompleteWalkResponse(iw.WithDeclarer(sourceSnap.Root, mergeReq.Source))
	} else if werr != nil {
		return nil, ecerrors.Storage("tree merge: walk source", werr)
	}

	bindLeaf := func(targetPath string, h hash.Hash) (*store.CascadeResult, error) {
		return hctx.TreeSet(targetPath, h, "merge")
	}

	// Atomic pre-check: verify put authorization on all target paths, and reject
	// a malformed target path here (§12.1 atomicity: a denial on binding 40 of
	// 50 must leave zero writes). relPath comes from the caller's source_envelope
	// bindings and SourcePrefix/TargetPrefix from params — all unvalidated; a
	// control character used to reach the location index and panic the task even
	// with a wildcard put grant (the store boundary is fail-closed now, but the
	// pre-pass gives the atomic 400 rather than a mid-merge failure).
	for relPath := range sourceBindings {
		targetPath := applyPrefix(relPath, mergeReq.SourcePrefix, mergeReq.TargetPrefix)
		if err := store.ValidateAbsolutePath(capability.Canonicalize(targetPath, hctx.LocalPeerID)); err != nil {
			return handler.NewErrorResponse(400, "invalid_path", "malformed merge target path: "+err.Error())
		}
		if !checkPathPerm(hctx, "put", targetPath) {
			return handler.NewErrorResponse(403, "capability_denied", "insufficient capability for merge target path: "+targetPath)
		}
	}

	// A-67 DRAFT 3 §1, merge leaves (core -L L1-L3): each leaf hash is
	// admitted only if its entity was supplied (in the envelope or the
	// request, keyed by the hash the peer computed), is already bound at its
	// target, or is readable at source_prefix + its relative path. Held is
	// not admitted. Otherwise the whole merge is 403 before anything is bound,
	// dry_run alike — an answer that does not depend on what the peer holds.
	if capScoped(hctx) {
		for relPath, leaf := range sourceBindings {
			if _, ok := suppliedEntity(leaf, envSupplied, hctx.Included); ok {
				continue
			}
			targetPath := applyPrefix(relPath, mergeReq.SourcePrefix, mergeReq.TargetPrefix)
			if bound, ok := hctx.LocationIndex.Get(targetPath); ok && bound == leaf {
				continue
			}
			if mergeReq.SourcePrefix != "" {
				srcPath := mergeReq.SourcePrefix + relPath
				if checkPathPerm(hctx, "get", srcPath) {
					if snapFromAnchor {
						continue
					}
					if bound, ok := hctx.LocationIndex.Get(srcPath); ok && bound == leaf {
						continue
					}
				}
			}
			return handler.NewErrorResponse(403, "capability_denied",
				"merge binding at "+targetPath+" names an entity this request did not supply and the caller may not read at source_prefix")
		}
	}
	// A-67 DRAFT 3 §3, conflict existing_hash: reported only when a `get` of
	// the target by the caller would pass.
	mayGet := func(p string) bool { return checkPathPerm(hctx, "get", p) }

	// Apply merge, tracking cascade results.
	applied := uint64(0)
	skipped := uint64(0)
	conflicts := make(map[string]types.MergeConflictData)
	var cascadeIncomplete []*store.CascadeResult

	// What this merge binds, known before it binds any of it: map order is
	// random, so a hook on one binding may run before the binding of an
	// entity it depends on. A hook may select from these, and never from
	// what source_envelope only carried (companion DRAFT 13 item 42).
	if !dryRun {
		binds := make(map[hash.Hash]struct{})
		for relPath, incomingHash := range sourceBindings {
			existing, exists := hctx.LocationIndex.Get(applyPrefix(relPath, mergeReq.SourcePrefix, mergeReq.TargetPrefix))
			if !exists || (existing != incomingHash && strategy == "source-wins") {
				binds[incomingHash] = struct{}{}
			}
		}
		// L-4 (A-67 DRAFT 3 Am. 1 §13.1 [MUST]): persist only what the
		// operation binds — and all of it BEFORE the first binding, because
		// a hook on one binding reads by hash what another binding of this
		// merge names (an identity statement's cert). Persisting each leaf at
		// its own bind left a statement bound ahead of its cert judged
		// without it. Reached only past the refusals above and not on
		// dry_run, so a refused merge and a dry_run still persist nothing.
		for h := range binds {
			if e, ok := suppliedEntity(h, envSupplied, hctx.Included); ok {
				if _, err := store.DurableContent(hctx.Store).Put(e); err != nil {
					return nil, ecerrors.Storage("tree merge: persist "+h.String(), err)
				}
			}
		}
		prev, prevScope := hctx.WriteBinds, hctx.WriteScope
		scope := &store.WriteScope{}
		hctx.WriteBinds, hctx.WriteScope = binds, scope
		defer func() { hctx.WriteBinds, hctx.WriteScope = prev, prevScope }()
		// After the last binding — and on a failure part-way, so nothing
		// bound goes unjudged — the hooks that deferred a verdict to this
		// write give it, over the whole of what it bound.
		defer scope.Finish()
	}

	for relPath, incomingHash := range sourceBindings {
		targetPath := applyPrefix(relPath, mergeReq.SourcePrefix, mergeReq.TargetPrefix)

		existingHash, exists := hctx.LocationIndex.Get(targetPath)

		if !exists {
			if !dryRun {
				cr, err := bindLeaf(targetPath, incomingHash)
				if err != nil {
					return nil, fmt.Errorf("merge: bind %q: %w", targetPath, err)
				}
				if !cr.IsComplete() {
					cascadeIncomplete = append(cascadeIncomplete, cr)
				}
			}
			applied++
		} else if existingHash == incomingHash {
			skipped++
		} else {
			// Conflict. existing_hash only to a caller that may get the target.
			if !mayGet(targetPath) {
				existingHash = hash.Hash{}
			}
			switch strategy {
			case "source-wins":
				if !dryRun {
					cr, err := bindLeaf(targetPath, incomingHash)
					if err != nil {
						return nil, fmt.Errorf("merge source-wins: bind %q: %w", targetPath, err)
					}
					if !cr.IsComplete() {
						cascadeIncomplete = append(cascadeIncomplete, cr)
					}
				}
				applied++
				conflicts[targetPath] = types.MergeConflictData{
					ExistingHash: existingHash,
					IncomingHash: incomingHash,
					Resolution:   "used-incoming",
				}
			case "target-wins":
				skipped++
				conflicts[targetPath] = types.MergeConflictData{
					ExistingHash: existingHash,
					IncomingHash: incomingHash,
					Resolution:   "kept-existing",
				}
			default: // no-overwrite
				skipped++
				conflicts[targetPath] = types.MergeConflictData{
					ExistingHash: existingHash,
					IncomingHash: incomingHash,
					Resolution:   "unresolved",
				}
			}
		}
	}

	result := types.MergeResultData{
		Applied:   applied,
		Skipped:   skipped,
		Conflicts: conflicts,
		Strategy:  strategy,
	}
	resultEntity, err := result.ToEntity()
	if err != nil {
		return nil, err
	}
	if len(cascadeIncomplete) > 0 {
		return cascadeToPartialResponse(cascadeIncomplete[0], resultEntity)
	}
	return &handler.Response{Status: 200, Result: resultEntity}, nil
}

func (h *Handler) handleExtract(_ context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}

	var extractReq types.ExtractRequestData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &extractReq); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "could not decode extract-request params")
		}
	}

	// Prefix from the effective resource target (§5.2, 0.8.2.20) first, fallback
	// to params. effective[0], never Targets[0] — the F68 subject rule.
	//
	// N6 (EXTENSION-TREE §2.2a, 0.8.2.25) — extract is a BROAD-RESULT operation
	// and the WIDEST of the three: its absent case ranges over every bound entity
	// under the prefix (get leaks a listing of paths, snapshot a root hash,
	// extract the entities themselves). The two empties are not the same request:
	// a genuinely absent resource asks for the params-prefix (or whole-tree)
	// extract — legitimate — but a resource PRESENT with a non-empty target set
	// whose effective set is empty (the caller named a target and excluded it,
	// §5.2) MUST be refused 400 path_required, not served the wider result. Same
	// guard as tree:get (handler.go) and tree:snapshot (above); extract had none
	// (validatePrefix("") passes → whole-tree extract at 200) until 0.8.2.25.
	eff := hctx.EffectiveTargets()
	if len(eff) == 0 && hctx.Resource != nil && len(hctx.Resource.Targets) > 0 {
		return handler.NewErrorResponse(400, "path_required",
			"resource is present with a non-empty target set whose effective set is empty (all targets excluded) — not the absent-resource extract case (N6)")
	}
	prefix := extractReq.Prefix
	if len(eff) > 0 {
		prefix = eff[0]
	}

	if !validatePrefix(prefix) {
		return handler.NewErrorResponse(400, "invalid_prefix", "non-empty prefix must end with /")
	}

	// Level 2 capability check.
	if !checkPathPerm(hctx, "get", prefix) {
		return handler.NewErrorResponse(403, "capability_denied", "insufficient capability for extract prefix: "+prefix)
	}

	// Since-mode (PROPOSAL-TREE-EXTRACT-SINCE.md): incremental closure
	// transport. When `Since` is set, the envelope bundles only the
	// content-addressed nodes that DIFFER from the receiver's snapshot
	// — every trie node entity reachable from the current root whose
	// hash is not in the since-tree's reachable set, plus its leaf
	// binding entities. The receiver merges this with what it already
	// has at `since`. Wire-format-identical to paths-mode; only the
	// inclusion rule differs.
	if !extractReq.Since.IsZero() {
		// Mutual exclusivity (§2.2): paths and since cannot coexist.
		if len(extractReq.Paths) > 0 {
			return handler.NewErrorResponse(400, "conflicting_filters",
				"paths and since are mutually exclusive on tree:extract")
		}
		return h.handleExtractSince(hctx, prefix, extractReq.Since)
	}

	// Collect bindings.
	var trieBindings []Binding
	if len(extractReq.Paths) > 0 {
		// §6.2 (EXTENSION-TREE v4.9): validate EVERY paths[] entry BEFORE reading
		// any. A malformed entry — a control character, an empty segment ("//"),
		// a leading "/", or anything that does not canonicalize to a valid path
		// under prefix — is 400 invalid_path for the WHOLE request, with NO
		// partial result (distinct from a well-formed entry that binds nothing,
		// which is silently omitted below — that is what the filter is for).
		// paths[] is unvalidated caller params, a channel no resource-target
		// pre-validator sees; a malformed entry used to reach the index and
		// panic the connection task (remote DoS — the store boundary is total
		// now per ENTITY-CORE-PROTOCOL §5.4, but the 400 is the handler's answer).
		for _, relPath := range extractReq.Paths {
			canon := capability.Canonicalize(prefix+relPath, hctx.LocalPeerID)
			if err := store.ValidateAbsolutePath(canon); err != nil {
				return handler.NewErrorResponse(400, "invalid_path",
					"extract paths[] entry is not a valid relative path under prefix: "+err.Error())
			}
		}
		// Filtered: read specific paths directly. Each path is re-checked against
		// the caller capability (ENTITY-CORE-PROTOCOL §6.3): an out-of-scope path MUST be
		// indistinguishable from absent, so it is silently omitted exactly as a
		// well-formed path that binds nothing is (§6.1) — a caller cannot use an
		// explicit paths[] entry to extract a binding its grant excludes.
		for _, relPath := range extractReq.Paths {
			fullPath := prefix + relPath
			if !checkPathPerm(hctx, "get", fullPath) {
				continue
			}
			if h, ok := hctx.LocationIndex.Get(fullPath); ok {
				trieBindings = append(trieBindings, Binding{Path: relPath, Hash: h})
			}
		}
	} else {
		// Full prefix: all bindings under prefix.
		// List returns qualified paths; trim the full qualified prefix to get relative keys.
		// Per-binding capability filter (ENTITY-CORE-PROTOCOL §6.3): a binding the
		// caller capability does not grant `get` is omitted. Filtering before
		// BuildTrie is RE-ROOTING, not filtering (EXTENSION-TREE §6.2 v4.6) — the
		// envelope is complete against the filtered root — so it never ships an
		// entity the cap forbids.
		qp := store.QualifyPath(string(hctx.LocalPeerID), prefix)
		entries, err := store.ListChecked(hctx.LocationIndex, prefix)
		if err != nil {
			// A listing cut short by the store is 500 storage_error, never a shorter 200 (core -K DRAFT 2 §11.1).
			return nil, ecerrors.Storage("tree extract: list "+prefix, err)
		}
		for _, e := range entries {
			rel := strings.TrimPrefix(e.Path, qp)
			if rel == "" {
				continue
			}
			if !checkPathPerm(hctx, "get", e.Path) {
				continue
			}
			trieBindings = append(trieBindings, Binding{Path: rel, Hash: e.Hash})
		}
	}

	// Build trie and snapshot entity.
	root, err := BuildTrie(hctx.Store, trieBindings)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error", "failed to build trie: "+err.Error())
	}

	snap := types.SnapshotData{
		Root: root,
	}
	snapEntity, err := snap.ToEntity()
	if err != nil {
		return nil, err
	}

	// Bundle every trie node AND every leaf value entity the trie binds (TREE
	// §6.2: walking the returned root never reaches an entity outside
	// included). A leaf that does not resolve is 502 incomplete_walk with
	// declared_by its bucket node — A-67 Am. 2 §14.1 ("TREE §6.2, a withheld
	// leaf"; -21-r G-20d-8) removed §6.2's "included contains what is
	// locally available". Until then go omitted the leaf and answered a 200
	// short of the bytes its own root binds.
	included := make(map[hash.Hash]entity.Entity)
	if err := CollectTrieClosure(hctx.Store, root, nil, included); err != nil {
		return walkFailure("tree extract", err, root, snapEntity.ContentHash)
	}

	// Encode envelope as entity data.
	env := entity.Envelope{
		Root:     snapEntity,
		Included: included,
	}
	envEntity, err := env.ToEntity()
	if err != nil {
		return nil, err
	}

	return &handler.Response{Status: 200, Result: envEntity}, nil
}

// handleExtractSince bundles the incremental closure from `since` to the
// current trie root for `prefix`. Implements EXTENSION-TREE v3.14 §6.2a
// algorithm: resolve current_root_hash via the canonical revision head
// path for revision-tracked prefixes (load-bearing for server-side scale —
// avoids rebuilding the trie from live bindings on every request), fall
// back to materialization for non-revision-tracked prefixes. Validates
// scope per §6.2b. Walks compute_trie_diff with content-addressed
// subtree skipping. Error codes:
//
//   - 404 no_local_state    — no tree state at prefix
//   - 404 since_not_found   — since hash isn't resolvable locally
//   - 400 scope_mismatch    — since came from a different prefix's tree
//   - 200                   — envelope wrapped (snapshot root + diff closure)
func (h *Handler) handleExtractSince(hctx *handler.HandlerContext, prefix string, sinceRoot hash.Hash) (*handler.Response, error) {
	// §6.2a: resolve current trie root via the canonical path for
	// revision-tracked prefixes (O(1) lookup), or fall back to
	// materializing from live bindings (the documented MAY-fallback;
	// non-revision-tracked callers should expect suboptimal performance
	// at scale per §6.2a's discussion).
	currentRoot, hasCanonicalRoot, err := resolveCurrentTrieRoot(hctx, prefix)
	if err != nil {
		return handler.NewErrorResponse(500, "internal_error",
			"failed to resolve current trie root: "+err.Error())
	}
	// ENTITY-CORE-PROTOCOL §6.3, as in full and paths mode: a binding the
	// caller capability does not grant `get` is omitted. The prefix check
	// above passes a grant that excludes a sub-path inside the prefix, and the
	// canonical root commits to every binding, so a caller whose grant does
	// not reach all of them is served the closure of its filtered trie
	// instead (re-rooting, EXTENSION-TREE §6.2). Before 2026-11-19 since-mode
	// shipped the unfiltered closure: every excluded entity under the prefix.
	if !hctx.PeerOwnAct() {
		qp := store.QualifyPath(string(hctx.LocalPeerID), prefix)
		entries, lerr := store.ListChecked(hctx.LocationIndex, prefix)
		if lerr != nil {
			return nil, ecerrors.Storage("tree extract since: list "+prefix, lerr)
		}
		var kept []Binding
		filtered := false
		for _, e := range entries {
			rel := strings.TrimPrefix(e.Path, qp)
			if rel == "" {
				continue
			}
			if !checkPathPerm(hctx, "get", e.Path) {
				filtered = true
				continue
			}
			kept = append(kept, Binding{Path: rel, Hash: e.Hash})
		}
		if filtered {
			root, berr := BuildTrie(hctx.Store, kept)
			if berr != nil {
				return handler.NewErrorResponse(500, "internal_error", "failed to build trie: "+berr.Error())
			}
			// The filtered root is no version's Root, so the DAG scope check
			// does not apply; `since` only narrows what is shipped.
			currentRoot, hasCanonicalRoot = root, false
		}
	}
	if currentRoot.IsZero() {
		return handler.NewErrorResponse(404, "no_local_state",
			"no tree state at prefix: "+prefix)
	}

	// Placeholder, kept as built: A-67 DRAFT 3 Amendment 1 §13.2 moves extract `since` to PROPOSAL-EVERY-OTHER-OPERATION-THAT-TAKES-A-HASH-IS-AN-INSTANCE-OF-THE-SAME-RULE (it admits a REVISION version, the withdrawn diff arm's layering).
	// A-67 DRAFT 3 §12.3, extract `since` (core -L L1-L3): `since` is
	// admitted as a version of this prefix is — the root of a version
	// reachable from any reference of the prefix's history, or the caller's
	// current root here — or when the caller supplied it. Held is not
	// admitted: an inadmissible `since` answers exactly as one not held.
	// A root admitted by supplied alone is walked over what was supplied, so
	// the shipped closure never depends on a node the peer holds for others.
	sinceNotFound := func() (*handler.Response, error) {
		return handler.NewErrorResponse(404, "since_not_found",
			"server does not have the specified trie root; caller may retry with `since` unset (full closure)")
	}
	sinceGet := hctx.Store.Get
	if capScoped(hctx) && sinceRoot != currentRoot {
		inHistory, herr := historyReachesRoot(hctx, prefix, sinceRoot)
		if herr != nil {
			return nil, ecerrors.Storage("tree extract since: admit since", herr)
		}
		if !inHistory {
			if _, supplied := suppliedEntity(sinceRoot, hctx.Included); !supplied {
				return sinceNotFound()
			}
			sinceGet = func(h hash.Hash) (entity.Entity, bool) { return suppliedEntity(h, hctx.Included) }
		}
	}

	// §6.2a: validate `since` is resolvable.
	if _, ok := sinceGet(sinceRoot); !ok {
		return sinceNotFound()
	}

	// §6.2b: scope validation. For revision-tracked prefixes, walk the
	// version DAG back from head and check `since` matches a known
	// version's Root. For non-revision-tracked prefixes, the spec's
	// "implementation-defined" leeway lets us accept on weaker
	// evidence (since-hash decodes as a trie node entity) — we cannot
	// validate scope without DAG metadata.
	if hasCanonicalRoot {
		if !revisionDAGContainsRoot(hctx, prefix, sinceRoot, currentRoot) {
			return handler.NewErrorResponse(400, "scope_mismatch",
				"since root's scope does not match extract prefix")
		}
	}

	// Walk `since` to collect the set of trie-node + binding hashes the
	// receiver already has. Content addressing means anything with the
	// same hash is identical, so we skip those when collecting from
	// current.
	skip := make(map[hash.Hash]bool)
	collectReachableFrom(sinceGet, sinceRoot, skip)

	// Walk `current`, collecting only entities the receiver doesn't
	// already have. The snapshot root entity (system/tree/snapshot
	// wrapping the trie root) is always bundled so the receiver knows
	// what root to merge against — its hash is the snapshot envelope's
	// Root.
	snap := types.SnapshotData{Root: currentRoot}
	snapEntity, sErr := snap.ToEntity()
	if sErr != nil {
		return nil, sErr
	}
	included := make(map[hash.Hash]entity.Entity)
	if err := CollectTrieClosure(hctx.Store, currentRoot, skip, included); err != nil {
		return walkFailure("tree extract since", err, currentRoot, snapEntity.ContentHash)
	}

	env := entity.Envelope{Root: snapEntity, Included: included}
	envEntity, eErr := env.ToEntity()
	if eErr != nil {
		return nil, eErr
	}
	return &handler.Response{Status: 200, Result: envEntity}, nil
}

// resolveCurrentTrieRoot implements §6.2a's canonical resolution. For
// revision-tracked prefixes (the canonical use case for since-mode),
// reads system/revision/{prefix_hash}/head, loads the version entry,
// and returns its Root — O(1) lookup. Returns (root, true, nil) on the
// canonical path. If no revision head is bound for the prefix, falls
// back to materializing from live bindings (the MAY path); returns
// (root, false, nil) with hasCanonical=false so the caller knows scope
// validation has weaker guarantees.
//
// The prefix is resolved to its absolute, peer-id-namespaced form
// before hashing so the canonical head path matches what
// ext/revision wrote on commit (ext/revision/handler.go::resolvePrefix
// + PrefixHash convention).
func resolveCurrentTrieRoot(hctx *handler.HandlerContext, prefix string) (hash.Hash, bool, error) {
	absPrefix := resolveAbsolutePrefix(prefix, string(hctx.LocalPeerID))
	headPath := revisionHeadPath(absPrefix)
	if headHash, ok := hctx.LocationIndex.Get(headPath); ok {
		ent, ok := hctx.Store.Get(headHash)
		if ok {
			if rev, err := types.RevisionEntryDataFromEntity(ent); err == nil {
				return rev.Root, true, nil
			}
		}
		// Head pointer exists but version entry isn't loadable — store
		// integrity error; surface explicitly rather than silently
		// falling back.
		return hash.Hash{}, false, fmt.Errorf("revision head version entry missing or undecodable")
	}
	// Non-revision-tracked: materialize from live bindings. Per §6.2a,
	// impls MAY do this OR reject with 400 not_supported; workbench
	// chose materialize to keep the no-config use case working.
	qp := store.QualifyPath(string(hctx.LocalPeerID), prefix)
	entries, err := store.ListChecked(hctx.LocationIndex, prefix)
	if err != nil {
		return hash.Hash{}, false, ecerrors.Storage("tree: list "+prefix, err)
	}
	var trieBindings []Binding
	for _, e := range entries {
		rel := strings.TrimPrefix(e.Path, qp)
		if rel != "" {
			trieBindings = append(trieBindings, Binding{Path: rel, Hash: e.Hash})
		}
	}
	if len(trieBindings) == 0 {
		return hash.Hash{}, false, nil
	}
	root, err := BuildTrie(hctx.Store, trieBindings)
	if err != nil {
		return hash.Hash{}, false, fmt.Errorf("materialize trie: %w", err)
	}
	return root, false, nil
}

// revisionHeadPath computes the LI path where the revision handler binds
// a prefix's head pointer. The prefix MUST be absolute (peer-id-namespaced
// per V7 §1.5); callers use resolveAbsolutePrefix to normalize. Mirrors
// ext/revision/handler.go::PrefixHash + headPath but lives in core/tree
// to avoid a reverse module dependency — core/tree cannot import
// ext/revision. The string layout is part of EXTENSION-REVISION v3.0
// §3.1 and stable.
func revisionHeadPath(absPrefix string) string {
	data, _ := ecf.Encode(absPrefix)
	h, _ := hash.Compute("system/tree/path", cbor.RawMessage(data))
	return "system/revision/" + hex.EncodeToString(h.Bytes()) + "/head"
}

// resolveAbsolutePrefix normalizes a prefix to its absolute, peer-id-
// namespaced form (per V7 §1.5). If prefix is already absolute it
// passes through; otherwise the local peer's namespace is prepended.
// Matches ext/revision/handler.go::resolvePrefix so canonical head
// paths computed in either layer hash identically.
func resolveAbsolutePrefix(prefix, localPeerID string) string {
	if strings.HasPrefix(prefix, "/") {
		return prefix
	}
	return "/" + localPeerID + "/" + prefix
}

// revisionDAGContainsRoot is §6.2b's scope-validation mechanism for
// revision-tracked prefixes. BFS-walks the version DAG back from every
// reference the prefix's history keeps — head, branches, tags,
// remote-tracking (core -L Amendment 2 item 2; historyReachesRoot) —
// until either: (a) it finds a version
// whose Root equals `since` — scope matches; or (b) it exhausts the
// bounded walk — scope_mismatch. The bound keeps the validation
// O(history_depth ∧ maxDepth) regardless of how deep the DAG is.
//
// since == current is the trivial accept (the caller is up-to-date).
// Other accepts require `since` to appear as a known version's Root
// within the bound. This catches the canonical cross-prefix
// mistake (since=foo's_root passed to extract on bar/) without
// requiring per-trie scope metadata.
func revisionDAGContainsRoot(hctx *handler.HandlerContext, prefix string, since, currentRoot hash.Hash) bool {
	if since == currentRoot {
		return true
	}
	ok, err := historyReachesRoot(hctx, prefix, since)
	return err == nil && ok
}

// CollectReachableHashes records every trie-node hash AND its leaf
// binding hash reachable from root into `collected`. Used by since-mode
// to compute the "receiver already has" set.
//
// Under v4.0 HAMT shape each node's Data array holds either bucket entries
// (whose tuples carry value_hashes — the leaf binding hashes) or link
// entries (sub-node hashes — recurse).
//
// Deliberately tolerant (EXTENSION-TREE §3.8 R4): the set it builds is
// what NOT to ship, so a node it cannot load only makes the shipped
// closure larger, never shorter, and nothing it returns is presented as
// an enumeration. A missing node is recorded (so a shared subtree the
// receiver claims is still skipped) and not descended.
func CollectReachableHashes(cs store.ContentStore, nodeHash hash.Hash, collected map[hash.Hash]bool) {
	collectReachableFrom(cs.Get, nodeHash, collected)
}

// CollectTrieEntitiesExcept walks the current trie collecting every
// node + binding entity whose hash is NOT in `skip`. Content-addressed
// equality means a subtree whose root hash matches the receiver's is
// shared verbatim and need not be transmitted; same for any leaf data
// entity already in the receiver's `since` closure.
//
// A trie node it must ship and cannot resolve is *IncompleteWalkError
// (EXTENSION-TREE §3.8 R1): an envelope missing a node of its own root is
// a shorter answer that verifies. A missing LEAF value entity is omitted:
// this helper does not know which leaves its caller will carry, and R1
// reaches a leaf only when the result carries its bytes (A-67 Am. 2
// §14.1). A caller that filters the collection afterwards (e.g. by what
// its principal may read) must not fail on a leaf it would then drop —
// that would answer a held and a not-held unreadable leaf differently. A
// caller whose result carries every leaf it walks uses CollectTrieClosure.
func CollectTrieEntitiesExcept(cs store.ContentStore, nodeHash hash.Hash, skip map[hash.Hash]bool, collected map[hash.Hash]entity.Entity) error {
	return collectTrieEntitiesExcept(cs, nodeHash, hash.Hash{}, skip, collected, false)
}

// CollectTrieClosure is CollectTrieEntitiesExcept for a result that carries
// every leaf it walks (tree:extract, full, paths and since): a leaf value
// entity it must ship and cannot resolve is *IncompleteWalkError with
// DeclaredBy the bucket node that binds it — A-67 Am. 2 §14.1 ("TREE §6.2,
// a withheld leaf"; -21-r G-20d-8). §6.2's former "included contains what
// is locally available" is removed: it contradicted §6.2's own MUST that
// walking the returned root never reaches an entity outside included.
// Walks that read only keys and value_hash (enumeration, lookup, diff,
// merge classification) never load a leaf; a carrier of nodes only uses
// CollectTrieNodes.
func CollectTrieClosure(cs store.ContentStore, root hash.Hash, skip map[hash.Hash]bool, collected map[hash.Hash]entity.Entity) error {
	return collectTrieEntitiesExcept(cs, root, hash.Hash{}, skip, collected, true)
}

func collectTrieEntitiesExcept(cs store.ContentStore, nodeHash, declaredBy hash.Hash, skip map[hash.Hash]bool, collected map[hash.Hash]entity.Entity, strictLeaves bool) error {
	if skip[nodeHash] {
		return nil
	}
	if _, already := collected[nodeHash]; already {
		return nil
	}
	ent, ok := cs.Get(nodeHash)
	if !ok {
		return &IncompleteWalkError{Missing: nodeHash, DeclaredBy: declaredBy}
	}
	node, err := types.SnapshotNodeDataFromEntity(ent)
	if err != nil {
		return &IncompleteWalkError{Missing: nodeHash, DeclaredBy: declaredBy}
	}
	collected[nodeHash] = ent
	for _, entry := range node.Data {
		if entry.IsBucket() {
			for _, t := range entry.Bucket {
				if skip[t.ValueHash] {
					continue
				}
				if _, already := collected[t.ValueHash]; already {
					continue
				}
				bindEnt, ok := cs.Get(t.ValueHash)
				if !ok {
					if !strictLeaves {
						continue
					}
					// A-67 Am. 2 §14.1: a withheld leaf is 502
					// incomplete_walk declared by its bucket node, never
					// an envelope short of the bytes it binds.
					return &IncompleteWalkError{Missing: t.ValueHash, DeclaredBy: nodeHash}
				}
				collected[t.ValueHash] = bindEnt
			}
		} else if err := collectTrieEntitiesExcept(cs, *entry.Link, nodeHash, skip, collected, strictLeaves); err != nil {
			return err
		}
	}
	return nil
}

// CollectTrieNodes collects every trie NODE entity reachable from root,
// and no leaf value entity; a node that does not resolve is
// *IncompleteWalkError (§3.8 R1). For a carrier of nodes only — e.g. a
// diff's snapshots, whose walk reads keys and value_hash and never a
// leaf's bytes (A-67 Am. 2 §14.1).
func CollectTrieNodes(cs store.ContentStore, root hash.Hash, collected map[hash.Hash]entity.Entity) error {
	return collectTrieEntities(cs, root, hash.Hash{}, collected)
}

// collectTrieEntities collects every trie node entity reachable from
// nodeHash; a node that does not resolve is *IncompleteWalkError (§3.8 R1).
func collectTrieEntities(cs store.ContentStore, nodeHash, declaredBy hash.Hash, collected map[hash.Hash]entity.Entity) error {
	ent, ok := cs.Get(nodeHash)
	if !ok {
		return &IncompleteWalkError{Missing: nodeHash, DeclaredBy: declaredBy}
	}
	node, err := types.SnapshotNodeDataFromEntity(ent)
	if err != nil {
		return &IncompleteWalkError{Missing: nodeHash, DeclaredBy: declaredBy}
	}
	collected[nodeHash] = ent
	for _, entry := range node.Data {
		if entry.IsLink() {
			if err := collectTrieEntities(cs, *entry.Link, nodeHash, collected); err != nil {
				return err
			}
		}
	}
	return nil
}

// walkFailure answers an operation whose walk failed: 502 incomplete_walk
// for an unresolvable node (a root miss declared by the snapshot that named
// it), 500 storage_error otherwise.
func walkFailure(op string, err error, root, declarer hash.Hash) (*handler.Response, error) {
	if iw, ok := AsIncompleteWalk(err); ok {
		return IncompleteWalkResponse(iw.WithDeclarer(root, declarer))
	}
	return nil, ecerrors.Storage(op, err)
}

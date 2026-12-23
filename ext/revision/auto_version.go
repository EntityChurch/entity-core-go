package revision

import (
	"errors"
	"log"
	"strings"
	"sync"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// AutoVersioner is the position-7 emit consumer (SYSTEM-COMPOSITION §2.2,
// EXTENSION-REVISION §6.1) that creates per-write version entries on tree
// writes matching a prefix configured with auto_version: true.
//
// Register via peer.WithNamedSyncHook("revision/auto-version", av.OnTreeChange)
// AFTER the RootTracker hook (so the tracked root is settled before we read
// it) and strictly before any TreeEventSink consumers (position 8, subscription).
type AutoVersioner struct {
	cs       store.ContentStore
	tracker  *tree.RootTracker
	debugLog *log.Logger

	mu          sync.RWMutex
	li          store.LocationIndex
	localPeerID string
	identity    hash.Hash
	grantHash   hash.Hash
	configs     map[string]types.RevisionConfigData
	// section is the peer's one head section (EXTENSION-REVISION 3.18 §6A
	// invariant (2), R18-2): every head writer — an auto-version emit, a
	// transcription, commit, the completion of an unfinished apply — runs in
	// it from its read of head to its advance. One section per peer, not one
	// per prefix: two writers of nested prefixes each write into the other's
	// prefix, so per-prefix locks would wait on each other (rust -14-n
	// R-14n-1). The holder's own writes run their emits inline (sectionOp);
	// any other write waits for the section, then emits.
	section sync.Mutex
	// held is true while section is held (read under mu).
	held bool
	// transcribing is the set of prefixes a revision transcription holds
	// (BeginTranscription): that operation's own writes to its own prefix are
	// recorded by its own version, and auto-version skips them (H-11 item 1).
	transcribing map[string]bool
}

// NewAutoVersioner creates a versioner. Call SetLocationIndex,
// SetLocalPeerID, and Load after peer construction.
func NewAutoVersioner(cs store.ContentStore, tracker *tree.RootTracker, debugLog *log.Logger) *AutoVersioner {
	return &AutoVersioner{
		cs:       cs,
		tracker:  tracker,
		debugLog: debugLog,
		configs:  make(map[string]types.RevisionConfigData),

		transcribing: make(map[string]bool),
	}
}

// SetLocationIndex must be called after peer construction with the peer's
// NamespacedIndex (same instance that emits events).
func (a *AutoVersioner) SetLocationIndex(li store.LocationIndex) {
	a.mu.Lock()
	a.li = li
	a.mu.Unlock()
}

// SetLocalPeerID sets the peer ID and identity hash used for MutationContext
// on head writes. Call before Load.
func (a *AutoVersioner) SetLocalPeerID(id string, identityHash hash.Hash) {
	a.mu.Lock()
	a.localPeerID = id
	a.identity = identityHash
	a.mu.Unlock()
}

// Load scans existing system/revision/config/** entries and caches them.
// Call after SetLocationIndex and SetLocalPeerID.
func (a *AutoVersioner) Load() {
	a.reloadConfigs()
	a.mu.Lock()
	if a.li != nil {
		if gh, ok := a.li.Get("system/capability/grants/system/revision"); ok {
			a.grantHash = gh
		}
	}
	a.mu.Unlock()
	// H-11 item 3: an apply a stop left unfinished is completed before the
	// peer serves the prefix. Load runs at startup, before the peer listens.
	a.recoverApplies()
}

// OnTreeChange is the sync-hook entry point, invoked inline on each write.
// Returns nil on success. May return a halt result if auto-version encounters
// a configuration error (e.g., missing required excludes).
func (a *AutoVersioner) OnTreeChange(evt store.TreeChangeEvent) *store.ConsumerResult {
	_, bare := store.SplitNamespace(evt.Path)

	// Hot-reload config cache on any revision-config write per §2.4.
	// Config lives at system/revision/{prefix_hash}/config (v3.0).
	if isRevisionConfigPath(bare) {
		a.reloadConfigs()
		return nil
	}

	// Reentrancy guard: skip revision metadata and tree-root paths (§6.1).
	if isSelfManagedPath(bare) {
		return nil
	}

	// Version-transcription carve-out (EXTENSION-REVISION 3.17 H-11 item 1,
	// §6.1: "…except a write made by a transcription of this prefix, which
	// the transcription's own version records"). A revision transcription
	// (merge, checkout, cherry-pick, revert, a completed apply) writes its
	// own version, and an auto-version emit per binding would mint the
	// intermediates H-11 removes: each binds the paths not yet applied to the
	// deletion marker, and sync carries those as deletions. The skip is for
	// the transcription's OWN prefix only — the one it holds under
	// BeginTranscription. A covering parent config still captures the write
	// (§6.1 Nested-prefix coordination), and another writer's write to the
	// held prefix is serialized behind the transcription and captured by the
	// next emit.
	transcription := evt.Context != nil && evt.Context.HandlerPattern == handlerPattern &&
		(transcriptionOps[evt.Context.Operation] || evt.Context.Operation == "commit")

	a.mu.RLock()
	inSection := a.held
	matches := make([]types.RevisionConfigData, 0, 1)
	for _, cfg := range a.configs {
		if cfg.AutoVersion == nil || !*cfg.AutoVersion {
			continue
		}
		if transcription && a.transcribing[cfg.Prefix] {
			continue
		}
		prefix := cfg.Prefix
		// Match using full absolute event path when prefix is absolute,
		// otherwise use bare (peer-relative) path.
		var matchPath string
		if strings.HasPrefix(prefix, "/") {
			matchPath = evt.Path
		} else {
			matchPath = bare
		}
		if !strings.HasPrefix(matchPath, prefix) {
			continue
		}
		rel := strings.TrimPrefix(matchPath, prefix)
		if matchesAnyPattern(rel, cfg.Exclude) {
			continue
		}
		matches = append(matches, cfg)
	}
	a.mu.RUnlock()

	if len(matches) == 0 {
		return nil
	}
	var parentDepth uint64
	if evt.Context != nil && evt.Context.CascadeDepth != nil {
		parentDepth = *evt.Context.CascadeDepth
	}
	// A section op's write is the section holder's own, made on its goroutine
	// inside the section: its emits run here, inline. Waiting would wait on
	// itself. Any other write waits for the section.
	if !(sectionOp(evt.Context) && inSection) {
		end := a.enterSection()
		defer end()
	}
	for _, cfg := range matches {
		a.fireHeld(cfg, parentDepth, evt.Context)
	}
	return nil
}

// sectionOp reports whether ctx is a write REVISION makes only inside the head
// section: a transcription's bindings, an emit's, a commit's.
func sectionOp(ctx *store.MutationContext) bool {
	if ctx == nil || ctx.HandlerPattern != handlerPattern {
		return false
	}
	return transcriptionOps[ctx.Operation] || ctx.Operation == "auto-version" || ctx.Operation == "commit"
}

// enterSection takes the head section and returns its release.
func (a *AutoVersioner) enterSection() func() {
	a.section.Lock()
	a.mu.Lock()
	a.held = true
	a.mu.Unlock()
	return func() {
		a.mu.Lock()
		a.held = false
		a.mu.Unlock()
		a.section.Unlock()
	}
}

// fireHeld creates a version entry for the given config's prefix and advances
// head. The caller holds the head section (§6A invariant (2)).
// parentDepth is the cascade depth of the triggering event; nested writes use
// parentDepth+1 so cascade depth enforcement works end-to-end.
func (a *AutoVersioner) fireHeld(cfg types.RevisionConfigData, parentDepth uint64, trigger *store.MutationContext) {
	prefix := cfg.Prefix
	ph := PrefixHash(prefix)

	a.mu.RLock()
	// raw is the peer's index: completeApplyHeld builds its own contexts on
	// it (REVISION's grant for the record, the apply's capability for the
	// bindings). li is REVISION's own-code index, for the emit's writes.
	raw := a.li
	li := a.ownCode(raw)
	nestedDepth := parentDepth + 1
	ctx := &store.MutationContext{
		AuthorHash:     a.identity,
		CapabilityHash: a.grantHash,
		HandlerPattern: "system/revision",
		Operation:      "auto-version",
		CascadeDepth:   &nestedDepth,
	}
	a.mu.RUnlock()
	if li == nil {
		return
	}

	headP := headPath(ph)

	// H-11: an apply that did not finish (a failed binding in a running peer
	// leaves its record) is completed before any version is emitted here.
	// Emitting first would capture the half-applied tree as a version — the
	// intermediate one act may not produce — and move head off the version the
	// apply started from, so the completion could no longer replay its diff.
	if err := a.completeApplyHeld(raw, prefix, ph); err != nil {
		a.debugf("fire %s: complete the unfinished apply: %v (no emit)", prefix, err)
		return
	}

	// CAS-retry loop for the head write.
	//
	// The head section serializes auto-version emits against each other AND
	// against merge/checkout/fast-forward/revert/cherry-pick and commit, which
	// hold it across their head read, binding-apply and head write phases
	// (the F10 part-7 fix, R18-2). The CAS
	// below is therefore belt-and-suspenders for the head pointer: the lock
	// already prevents a concurrent transcription op from advancing the head
	// underneath us, and the CAS catches any writer that does not take the lock.
	//
	// NOTE ON THE "symmetric last-burst-write loss": this CAS loop was
	// originally credited with closing that failure, but it did not. The loss
	// reproduced under load with NO CAS retry firing at all — its actual cause
	// was upstream, in the value this loop builds its version from: under a
	// concurrent burst the RootTracker defers a write's incremental apply to a
	// goroutine, so a plain tracker.Root() read lagged the live index by the
	// very (last-of-burst) write being captured, versionRoot omitted it, and
	// the dedup check below no-op'd the emit. It is terminal because the last
	// write of a burst has no next event to re-fire. Fixed by reading through
	// tracker.CurrentRoot() (see below), which recomputes from the live index
	// while any apply is pending. This loop's job is narrower: keep the head
	// pointer atomic against concurrent transcription writers.
	//
	// On CAS failure (head moved underneath us): retry — re-read head, rebuild
	// candidate chaining from the new head, re-emit. Bounded retries
	// (maxFireRetries = 8) bound any pathological livelock; under realistic
	// contention 1-2 attempts suffice.
	//
	// First-emit case (no prior head): plain Set. CAS cannot create from
	// "no value" — `MemoryLocationIndex.CompareAndSwap` returns CasError{
	// NotFound: true} if the path isn't bound. The first head emit happens
	// before any merge can run on this prefix (merge requires a remote
	// version, which requires prior pull, which requires prior head), so
	// there's no concurrent writer to race against.
	const maxFireRetries = 8
	for attempt := 0; attempt < maxFireRetries; attempt++ {
		// Re-read tracker.Root INSIDE the retry loop. The live tree may have
		// advanced (concurrent merge applied bindings, concurrent Put) since
		// the previous attempt; building a candidate version with a stale
		// root would emit a version whose trie is BEHIND the live tree. That
		// stale-root version, when later compared as a 3-way merge "remote"
		// against an ancestor that captured the newer state, gets flagged as
		// "remote deleted these paths" by trieMergeBindings (the inference is
		// correct for systems with explicit deletes; wrong for a write-only
		// workload where absence means "not received yet"). Result: cascading
		// data loss via merge.go deletions.
		// See the workbench F10 part-5 residual analysis.
		// CurrentRoot, not Root: under a concurrent burst the RootTracker
		// defers a write's incremental apply to a goroutine (its contention
		// path), so a plain Root() read can lag the live index by the very
		// write we are firing for. CurrentRoot recomputes from the live index
		// while any apply is pending, so versionRoot always reflects the
		// triggering write and never regresses a concurrently-written path.
		liveRoot, ok := a.tracker.CurrentRoot(prefix)
		if !ok {
			a.debugf("fire %s: no tracked root (tracking-config missing or disabled)", prefix)
			return
		}

		currentHead, hasHead := li.Get(headP)

		// Build the version's trie root. For the first emit (no parent), the
		// version's root IS the live root — there's no parent trie to diff
		// against, no deletions to mark. For subsequent emits, the version's
		// root is the live root AUGMENTED with deletion markers at paths
		// present in parent's trie but absent in live state.
		//
		// Per PROPOSAL-DELETION-MARKERS.md (A.8) Amendment 2:
		//   - The new version's trie MUST include explicit entries for every
		//     path bound in parent's trie. For paths bound in parent but
		//     unbound in live, the entry binds the canonical deletion marker.
		//   - Carry-forward is automatic via canonical hashing — paths already
		//     bound to the marker in parent are still bound to the same hash
		//     in the new trie (Merkle sharing).
		//   - Re-add (parent has marker, live has entity) is classified as a
		//     `changed` path by TrieDiff and resolves correctly: the new trie
		//     binds the live entity, superseding the marker.
		//
		// First-emit: liveRoot is the new root directly. No parent to diff;
		// `removed` set is empty by definition.
		// D1 (SA-PY-8, PROPOSAL-REVISION-AUTO-VERSION-EXCLUDE-PARITY): excludes
		// reach the trie on the auto-version path too, not only at `commit`. The
		// tracked root is produced by EXTENSION-TREE's structural summary, which
		// has no knowledge of the revision `exclude` — so adopting it wholesale
		// (the pre-fix behavior) emitted versions whose trie carried excluded
		// paths that `commit` would have filtered. Filter before emitting. The
		// O(1) fast path is preserved inside filteredRoot: with no exclude and no
		// exclude_types the filtered trie IS the tracked root, adopted directly.
		filteredLive, ferr := a.filteredRoot(liveRoot, cfg)
		if _, incomplete := tree.AsIncompleteWalk(ferr); incomplete {
			// EXTENSION-TREE §3.8 R1: no version from a half-read trie.
			a.debugf("fire %s: filter tracked root: %v (no emit)", prefix, ferr)
			return
		}
		if ferr != nil {
			a.debugf("fire %s: filter tracked root: %v (falling back to liveRoot)", prefix, ferr)
			filteredLive = liveRoot
		}
		versionRoot := filteredLive
		if hasHead {
			parentVer, parentOK := loadVersionFromStore(a.cs, currentHead)
			if parentOK {
				augmented, err := emitDeletionMarkers(a.cs, parentVer.Root, filteredLive, li, prefix, cfg)
				if _, incomplete := tree.AsIncompleteWalk(err); incomplete {
					// §3.8 R1: a parent trie that does not resolve leaves the
					// markers unknowable; emitting without them would record
					// deletions as absences. No emit.
					a.debugf("fire %s: emit markers: %v (no emit)", prefix, err)
					return
				}
				if err != nil {
					a.debugf("fire %s: emit markers: %v (falling back to filteredLive)", prefix, err)
				} else {
					versionRoot = augmented
				}
			}
		}

		// The per-file spike (perfile.go): a version's records are its
		// parent's less those of the units it writes, never what the live
		// tree holds under .conflicts/ (DRAFT 4 §11.2). False in every build
		// without its tag.
		var droppedRecords []string
		var restoredRecords map[string]hash.Hash
		if hasHead {
			if parentVer, ok := loadVersionFromStore(a.cs, currentHead); ok {
				r, d, rs, err := writerRecords(a.cs, parentVer.Root, versionRoot)
				if err != nil {
					a.debugf("fire %s: the version's conflict records: %v (no emit)", prefix, err)
					return
				}
				versionRoot, droppedRecords, restoredRecords = r, d, rs
			}
		}

		// Dedup per §6.1: if current head already has the same trie root, no-op.
		// Re-check each iteration — a concurrent writer may have advanced
		// head to a version whose root matches ours, making our emit
		// redundant. Compare against versionRoot (marker-augmented), not
		// liveRoot — a peer that's already at the marker-augmented state
		// shouldn't re-emit.
		if hasHead {
			if ent, exists := a.cs.Get(currentHead); exists {
				if curVer, err := types.RevisionEntryDataFromEntity(ent); err == nil {
					if curVer.Root == versionRoot {
						a.debugf("fire %s: dedup — head root already == versionRoot %s (no emit)", prefix, versionRoot.String())
						return
					}
				}
			}
		}

		var parents []hash.Hash
		if hasHead {
			parents = []hash.Hash{currentHead}
		}
		ver := types.RevisionEntryData{
			Root:    versionRoot,
			Parents: tree.SortedParents(parents),
		}
		verEnt, err := ver.ToEntity()
		if err != nil {
			a.debugf("fire %s: build entity: %v", prefix, err)
			return
		}
		verHash, err := a.cs.Put(verEnt)
		if err != nil {
			a.debugf("fire %s: store put: %v", prefix, err)
			return
		}

		// Commit head. First-emit path uses plain Set (no prior value to
		// CAS against). Established-head path uses CompareAndSwap so a
		// concurrent merge can't silently overwrite our emit.
		if !hasHead {
			if err := writeWithContext(li, headP, verHash, ctx); err != nil {
				a.refused(prefix, "head", err)
				a.debugf("fire %s: head bind failed: %v", prefix, err)
				return
			}
		} else {
			if err := li.CompareAndSwap(headP, currentHead, verHash); err != nil {
				if a.refused(prefix, "head", err) {
					return
				}
				// CAS failed — head advanced between Get and CompareAndSwap.
				// Loop will re-read and rebuild against the new head.
				a.debugf("fire %s: CAS retry %d/%d (head advanced concurrently: %v)",
					prefix, attempt+1, maxFireRetries, err)
				continue
			}
		}

		// Branch advance: only after head commit succeeds. Same race exists
		// in principle between branch writes, but a merge that advances the
		// branch only does so after its head write — so if we won the head
		// CAS, the branch write should land cleanly. Worst case downstream
		// is a stale branch pointer that the next fire() will catch up.
		if branchNameHash, ok := li.Get(activeBranchPath(ph)); ok {
			if bent, ok := a.cs.Get(branchNameHash); ok {
				var branchName string
				if err := ecf.Decode(bent.Data, &branchName); err == nil && branchName != "" {
					if err := writeWithContext(li, branchPath(ph, branchName), verHash, ctx); err != nil {
						a.refused(prefix, "branch", err)
						a.debugf("fire %s: branch bind failed: %v", prefix, err)
					}
				}
			}
		}

		// Auto-version binds nothing under .conflicts/ (per-file DRAFT 12
		// §20.2, §11.2): a bind here would be a write made inside its own
		// trigger, at paths the triggering writer never asked to write, and
		// what it leaves decides nothing (a present record is no write). The
		// next operation that moves the head keeps the live tree in step.
		// mut_avrecordsinstep is go before arch -19-a: the records followed
		// the new head under the write's author and capability.
		if mutAVRecordsInStep && (len(droppedRecords) > 0 || len(restoredRecords) > 0) && trigger != nil {
			unitCtx := &store.MutationContext{
				AuthorHash:           trigger.AuthorHash,
				CapabilityHash:       trigger.CapabilityHash,
				CallerCapabilityHash: trigger.CallerCapabilityHash,
				HandlerPattern:       handlerPattern,
				Operation:            "auto-version",
				CascadeDepth:         &nestedDepth,
			}
			for _, rel := range droppedRecords {
				removeLive(raw, prefix+rel, unitCtx)
			}
			for rel, rec := range restoredRecords {
				if err := writeWithContext(raw, prefix+rel, rec, unitCtx); err != nil && pfTrace != nil {
					pfTrace("restore record " + prefix + rel + ": " + err.Error())
				}
			}
		}

		if attempt > 0 {
			a.debugf("fire %s: head -> %s (root %s) [succeeded after %d retries]",
				prefix, verHash.String(), versionRoot.String(), attempt)
		} else {
			a.debugf("fire %s: head -> %s (root %s)", prefix, verHash.String(), versionRoot.String())
		}
		return
	}

	// Retry budget exhausted. The candidate version is in the content store
	// (cs.Put is idempotent) but unreferenced.
	//
	// The old recovery reasoning — "the next sync-hook event for this prefix
	// will fire() again" — is UNSOUND for the last write of a burst, which has
	// no next event; relying on it is what made the last-burst-write loss
	// terminal (see the workbench 2026-08-20 review). It is not the mechanism
	// that reached this line, though: with merge/transcription ops and commit
	// holding the head section, nothing advances the head
	// underneath a fire() in progress, so a real CAS exhaustion here would
	// require a head writer that does NOT take the lock — none exists in the
	// current handler set. If that changes, the correct fix is a bounded
	// re-fire of THIS prefix, not a passive wait; do not re-introduce the
	// "next event will retry" contract. Logged loudly so it is visible if it
	// ever fires in practice.
	a.debugf("fire %s: exhausted %d CAS retries — emit abandoned (no re-fire scheduled; see comment)",
		prefix, maxFireRetries)
}

// filteredRoot applies the config's exclude / exclude_types to the tracked root
// so an auto-version's emitted trie matches what `commit` builds for the same
// state and config (SA-PY-8 / D1: excludes reach the trie on BOTH paths that
// emit a version). The O(1) adoption is preserved: with neither exclude nor
// exclude_types configured the filtered trie IS the tracked root, returned
// directly with no walk or rebuild — every non-filtering config pays nothing.
func (a *AutoVersioner) filteredRoot(liveRoot hash.Hash, cfg types.RevisionConfigData) (hash.Hash, error) {
	if len(cfg.Exclude) == 0 && len(cfg.ExcludeTypes) == 0 {
		return liveRoot, nil // O(1) — tracked root is already the filtered trie
	}
	bindings, err := trieToBindings(a.cs, liveRoot) // relPath → hash
	if err != nil {
		return hash.Hash{}, err
	}
	filtered := make([]tree.Binding, 0, len(bindings))
	for relPath, h := range bindings {
		if matchesAnyPattern(relPath, cfg.Exclude) {
			continue
		}
		if len(cfg.ExcludeTypes) > 0 {
			if ent, ok := a.cs.Get(h); ok && matchesAnyPattern(ent.Type, cfg.ExcludeTypes) {
				continue
			}
		}
		filtered = append(filtered, tree.Binding{Path: relPath, Hash: h})
	}
	return tree.BuildTrie(a.cs, filtered)
}

// LockPrefix takes the head section for a head writer that is not a
// transcription (commit), returning its release. prefix is not part of the
// section: there is one per peer.
//
// Without this coordination, a concurrent Put during a mid-apply merge can
// trigger an emit that reads `tracker.Root` reflecting partial-merge state.
// `emitDeletionMarkers` then computes paths "missing from live" against
// the parent's full state and emits phantom markers for paths the merge
// is about to apply. Under `deletion-wins` resolution, the phantom markers
// propagate cross-peer as intentional deletes — silent data loss for paths
// the user never deleted. See the workbench's deletion-markers
// phase-2 validation §4.
func (a *AutoVersioner) LockPrefix(prefix string) func() {
	return a.enterSection()
}

// BeginTranscription takes the head section for a revision transcription of
// prefix and marks the prefix as transcribed until the returned func runs,
// so OnTreeChange skips that operation's own writes to it (H-11 item 1).
// Its writes to any other prefix with a config are versioned there, inline.
func (a *AutoVersioner) BeginTranscription(prefix string) func() {
	end := a.enterSection()
	a.mu.Lock()
	a.transcribing[prefix] = true
	a.mu.Unlock()
	return func() {
		a.mu.Lock()
		delete(a.transcribing, prefix)
		a.mu.Unlock()
		end()
	}
}

// recoverApplies completes, before the peer serves, every apply a stop left
// unfinished (H-11 item 3; completeApply). Each record carries its absolute
// prefix (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-
// DELETE-NAMES-ITS-PREFIX §3f.3, G-20d-6 [MUST]), so every record is
// completed here, at start, whether or not its prefix has a revision config:
// completing it later, at the prefix's next REVISION operation, would let a
// system/tree get read the half-applied tree in between. A record that does
// not decode is reported, never completed under a guessed prefix.
func (a *AutoVersioner) recoverApplies() {
	a.mu.RLock()
	li, pid, cs := a.li, a.localPeerID, a.cs
	a.mu.RUnlock()
	if li == nil {
		return
	}
	for _, e := range li.List(store.QualifyPath(pid, "system/revision/")) {
		_, bare := store.SplitNamespace(e.Path)
		rest := strings.TrimPrefix(bare, "system/revision/")
		ph, tail, ok := strings.Cut(rest, "/")
		if !ok || tail != "applying" {
			continue
		}
		rec, _, err := readApplyRecord(applyWriter{get: li.Get, cs: cs}, ph)
		if err != nil {
			a.debugf("recover: %v (not completed)", err)
			continue
		}
		end := a.enterSection()
		err = a.completeApplyHeld(li, rec.Prefix, ph)
		end()
		if err != nil {
			a.debugf("recover %s: %v", rec.Prefix, err)
		} else {
			a.debugf("recover %s: completed the unfinished apply", rec.Prefix)
		}
	}
}

// completeApplyHeld completes the apply recorded at ph, if any, under the
// capability the apply ran under (§3j; core -C Am. 8 §14): recovery at
// startup is REVISION's own code, never the peer's own act. The record is read
// and, when withdrawn, removed under REVISION's own grant; the bindings are a
// row-1 access under the record's capability, with REVISION's serve bound as
// the ceiling. The caller holds the head section; prefix is the one the record
// names; the prefix is marked as transcribed for the completion's own writes.
func (a *AutoVersioner) completeApplyHeld(li store.LocationIndex, prefix, ph string) error {
	if _, pending := li.Get(applyingPath(ph)); !pending {
		return nil
	}
	a.mu.Lock()
	pid, identity, cs := crypto.PeerID(a.localPeerID), a.identity, a.cs
	a.transcribing[prefix] = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.transcribing, prefix)
		a.mu.Unlock()
	}()
	own := handler.OwnCodeContext(cs, li, pid, identity, handlerPattern)
	serveBound := capability.ServeBound((&Handler{}).Manifest().MaxScope, types.CapabilityTokenData{}).Grants
	standing := func(capEnt entity.Entity) *handler.HandlerContext {
		return &handler.HandlerContext{
			Origin:            handler.OriginRequest,
			Store:             cs,
			LocationIndex:     li,
			LocalPeerID:       pid,
			LocalIdentityHash: identity,
			HandlerPattern:    handlerPattern,
			HandlerGrant:      own.HandlerGrant,
			ServeBound:        serveBound,
			CallerCapability:  capEnt,
			Author:            pid,
			AuthorHash:        identity,
		}
	}
	var warnings []types.RevisionCascadeWarningData
	return completePending(own, ph, standing, &warnings)
}

// reloadConfigs rescans system/revision/config/** and rebuilds the cache.
// Coordinates tracking-config writes per §6.1: on auto_version: true we
// ensure a matching tracking-config exists (enabled); on transition to
// false we disable it. Rejects (skips with loud log) universal-tree configs
// missing required excludes per §6D.4.
func (a *AutoVersioner) reloadConfigs() {
	a.mu.RLock()
	li := a.li
	pid := a.localPeerID
	prev := a.configs
	a.mu.RUnlock()
	if li == nil {
		return
	}

	// Scan system/revision/{hash}/config entries (v3.0 layout).
	qualifiedPrefix := store.QualifyPath(pid, "system/revision/")
	allEntries := li.List(qualifiedPrefix)
	configs := make(map[string]types.RevisionConfigData, 8)
	for _, e := range allEntries {
		_, bare := store.SplitNamespace(e.Path)
		if !isRevisionConfigPath(bare) {
			continue
		}
		ent, ok := a.cs.Get(e.Hash)
		if !ok || ent.Type != types.TypeRevisionConfig {
			continue
		}
		cfg, err := types.RevisionConfigDataFromEntity(ent)
		if err != nil || cfg.Prefix == "" {
			continue
		}
		if cfg.AutoVersion != nil && *cfg.AutoVersion {
			if missing := missingRequiredExcludes(cfg, pid); len(missing) > 0 {
				a.debugf("REJECT config %s: auto_version: true missing required excludes %v",
					cfg.Prefix, missing)
				continue
			}
		}
		configs[cfg.Prefix] = cfg
	}

	a.mu.Lock()
	a.configs = configs
	a.mu.Unlock()

	// Coordinate tracking-config writes for transitions (§6.1).
	a.coordinateTrackingConfigs(prev, configs)

	a.debugf("reloaded %d revision configs", len(configs))
}

// coordinateTrackingConfigs ensures tracking-configs track the auto_version
// state per §6.1. Enabled for prefixes gaining auto_version: true; disabled
// for prefixes losing it.
func (a *AutoVersioner) coordinateTrackingConfigs(prev, curr map[string]types.RevisionConfigData) {
	a.mu.RLock()
	li := a.ownCode(a.li)
	ctx := &store.MutationContext{
		AuthorHash:     a.identity,
		CapabilityHash: a.grantHash,
		HandlerPattern: "system/revision",
		Operation:      "auto-version-coordinate",
	}
	a.mu.RUnlock()
	if li == nil {
		return
	}

	prevEnabled := func(p string) bool {
		c, ok := prev[p]
		return ok && c.AutoVersion != nil && *c.AutoVersion
	}
	currEnabled := func(p string) bool {
		c, ok := curr[p]
		return ok && c.AutoVersion != nil && *c.AutoVersion
	}

	for prefix := range curr {
		if currEnabled(prefix) && !prevEnabled(prefix) {
			a.ensureTrackingConfig(li, ctx, prefix, true)
		}
	}
	for prefix := range prev {
		if prevEnabled(prefix) && !currEnabled(prefix) {
			a.ensureTrackingConfig(li, ctx, prefix, false)
		}
	}
}

// ensureTrackingConfig writes a tracking-config entity for the prefix at
// system/tree/tracking-config/{key} with the given enabled state. key is the
// prefix with trailing slash stripped and slashes replaced by `-` for flat
// storage. Idempotent: writes the same hash on repeat calls.
func (a *AutoVersioner) ensureTrackingConfig(li store.LocationIndex, ctx *store.MutationContext, prefix string, enabled bool) {
	cfg := types.TrackingConfigData{Prefix: prefix, Enabled: enabled}
	ent, err := cfg.ToEntity()
	if err != nil {
		a.debugf("coordinate %s: build tracking-config: %v", prefix, err)
		return
	}
	h, err := a.cs.Put(ent)
	if err != nil {
		a.debugf("coordinate %s: store tracking-config: %v", prefix, err)
		return
	}
	key := trackingConfigKey(prefix)
	if err := writeWithContext(li, "system/tree/tracking-config/"+key, h, ctx); err != nil {
		a.refused(prefix, "tracking-config", err)
		a.debugf("coordinate %s: tracking-config bind failed: %v", prefix, err)
		return
	}
	a.debugf("coordinate %s: tracking-config enabled=%v", prefix, enabled)
}

// trackingConfigKey computes the tracking-config binding key from an absolute prefix.
func trackingConfigKey(prefix string) string {
	return PrefixHash(prefix)
}

// requiredExcludeSubtrees are §6.1's required-exclude paths as subtrees of
// the local namespace. Each is required as <subtree>/* (§2.4 form 2 crosses
// "/" at any depth, so system/revision/* already covers
// system/revision/head/{H}/… — was "**" until arch 9ee84f3).
var requiredExcludeSubtrees = []string{
	"system/revision",
	"system/tree/root",
	"system/tree/tracking-config",
	"system/history",
	"system/clock",
}

// missingRequiredExcludes checks a prefix against §6.1's required-exclude
// list. Returns the patterns, in the config's own frame, that its exclude
// list does not cover. A prefix that reaches no protected path passes.
//
// The prefix is judged as THIS peer resolves it (localSystemTreePrefix): a
// stored prefix is absolute, /{local}/…, and reading the string as written
// sees {local} as its first segment — which encompasses no system/… path, so
// every local prefix but "/" passed with no excludes at all. And the
// patterns are judged in the prefix's frame (requiredInFrame): §2.4 makes
// exclude patterns relative to the prefix, and OnTreeChange matches them that
// way, so a system/ config's required system/history/* is history/*.
func missingRequiredExcludes(cfg types.RevisionConfigData, localPeerID string) []string {
	var missing []string
	for _, sub := range requiredExcludeSubtrees {
		if pattern, reached := requiredInFrame(cfg.Prefix, localPeerID, sub); reached && !excludeCovers(cfg.Exclude, pattern) {
			missing = append(missing, pattern)
		}
	}
	return missing
}

// requiredInFrame is the exclude pattern, in prefix's own frame, that keeps
// the local subtree sub out of a version, and whether the prefix reaches sub
// at all. A prefix above sub needs sub's remainder; a prefix at or inside sub
// lies wholly in it and needs "*" (rust ROUTING-2026-11-07-a §2, row 8's
// third spelling).
//
// "/" is the same rule (REVISION 3.17 DRAFT 3 H-6, ruled in arch
// ROUTING-2026-11-07-b Q2, py SA-PY-120): every address begins with a peer
// id, so under "/" the subject of a local history write is
// {local}/system/history/x and the pattern is {local}/system/history/*.
// excludeCovers then admits {local}/system/*, {local}/* and *. The
// peer-relative system/* that go accepted here until cut B covers nothing.
func requiredInFrame(prefix, localPeerID, sub string) (string, bool) {
	if prefix == "/" {
		return localPeerID + "/" + sub + "/*", true
	}
	p, local := localSystemTreePrefix(prefix, localPeerID)
	switch {
	case !local:
		return "", false
	case p == "":
		return sub + "/*", true
	case strings.HasPrefix(sub, p+"/"):
		return strings.TrimPrefix(sub, p+"/") + "/*", true
	case p == sub || strings.HasPrefix(p, sub+"/"):
		return "*", true
	}
	return "", false
}

// excludeCovers reports whether an exclude list keeps pattern's subtree out:
// the pattern itself, "*", or a <literal>/* subtree that contains it (so
// system/* covers system/history/*, the §6.1 RECOMMENDED shorthand).
func excludeCovers(excludes []string, pattern string) bool {
	lit := strings.TrimSuffix(pattern, "/*")
	for _, e := range excludes {
		if e == pattern || e == "*" {
			return true
		}
		if pattern != "*" && strings.HasSuffix(e, "/*") && strings.HasPrefix(lit+"/", strings.TrimSuffix(e, "*")) {
			return true
		}
	}
	return false
}

// ownCode wraps li in REVISION's own-code index (handler.OwnCodeContext):
// auto-version's emit and the config hook are REVISION's own code, run on
// writes any principal (or a sync) made under the prefix, so every write
// they make is judged against REVISION's grant (core -C Am. 8 §14). The
// caller holds a.mu for reading. nil stays nil.
func (a *AutoVersioner) ownCode(li store.LocationIndex) store.LocationIndex {
	if li == nil {
		return nil
	}
	return handler.OwnCodeContext(a.cs, li, crypto.PeerID(a.localPeerID), a.identity, handlerPattern).LocationIndex
}

// refused reports a write REVISION's grant refused, always, not only under
// the debug log: a refusal is a grant that does not cover what auto-version
// writes, and nothing else would surface it. It returns whether err is one.
func (a *AutoVersioner) refused(prefix, what string, err error) bool {
	if !errors.Is(err, handler.ErrOwnCodeWriteDenied) {
		return false
	}
	log.Printf("[auto-version] %s: the %s write was refused by REVISION's grant: %v", prefix, what, err)
	return true
}

func (a *AutoVersioner) debugf(format string, args ...interface{}) {
	if a.debugLog != nil {
		a.debugLog.Printf("[auto-version] "+format, args...)
	}
}

// localSystemTreePrefix reads a prefix in the local peer's frame for the §6.1
// reentrancy checks, returning its peer-relative form with no surrounding
// slashes ("" = the whole local namespace) and whether it reaches the local
// tree at all. "/" is universal and reaches it; /{local} and /{local}/… are
// local; a relative prefix is local; any other absolute prefix names a foreign
// namespace, whose system/ paths are not the ones auto-version writes (it
// writes only under the local system/revision/).
func localSystemTreePrefix(prefix, localPeerID string) (string, bool) {
	if !strings.HasPrefix(prefix, "/") {
		return strings.TrimSuffix(prefix, "/"), true
	}
	rest := strings.TrimPrefix(prefix, "/")
	if rest == "" {
		return "", true
	}
	ns, tail, _ := strings.Cut(rest, "/")
	if ns != localPeerID {
		return "", false
	}
	return strings.TrimSuffix(tail, "/"), true
}

// isSelfManagedPath returns true for paths that auto-version MUST NOT react
// to. Revision metadata paths, tree-root outputs, and tracking-config all
// qualify (§6.1 Reentrancy).
func isSelfManagedPath(bare string) bool {
	switch {
	case strings.HasPrefix(bare, "system/revision/"):
		return true
	case tree.IsRootStoragePath(bare):
		// system/tree/root itself is "/"'s tracked root (H-5 rule 5).
		return true
	case strings.HasPrefix(bare, "system/tree/tracking-config/"):
		return true
	}
	return false
}

// writeWithContext writes via ContextualWriter when available so downstream
// consumers (subscription, history) see the authoring MutationContext.
// Returns the underlying storage error so callers can surface partial-apply
// state per V7 §2688.
func writeWithContext(li store.LocationIndex, p string, h hash.Hash, ctx *store.MutationContext) error {
	if cw, ok := li.(store.ContextualWriter); ok {
		_, err := cw.SetWithContext(p, h, ctx)
		return err
	}
	return li.Set(p, h)
}

// Uses matchesAnyPattern from snapshot.go for glob matching.

package revision

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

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

// One act is one version (EXTENSION-REVISION 3.17 H-11, PROPOSAL-A-KEPT-
// VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX
// §3e.3 [MUST]). merge (fast-forward and three-way, and the pull that wraps
// it), cherry-pick and revert move the tree from the version at head to the
// version they name, and that is the only version they produce:
//
//  1. their bindings are applied with auto-version suppressed for their own
//     prefix (AutoVersioner.OnTreeChange skips a transcription's own writes
//     for the prefix it holds), inside the per-prefix serialization;
//  2. head, and the active branch, advance ONCE, after the last binding
//     lands. Nothing is orphaned, because nothing is minted in between;
//  3. an apply that does not finish is completed before the prefix is
//     served. go's store has no atomic multi-path batch (every binding is its
//     own write, with its own sync-hook cascade), so the transcription records
//     the apply at system/revision/{H}/applying before the first binding —
//     its prefix, the version applied and `from` (§3f.3) — and removes it
//     after head advances. completeApply finishes one found there: at
//     AutoVersioner.Load (startup, before the peer serves, for every record
//     whatever its prefix's config) and before any revision operation of the
//     prefix. Completing it is the peer's own act, never a caller's (§3f.3).

const (
	// opRecoverApply is the mutation operation of a completed apply.
	opRecoverApply = "recover-apply"
)

// transcriptionOps are the revision operations whose writes to their own
// prefix are recorded by their own version, not by auto-version (§6.1's
// carve-out, H-11 item 1). checkout is here as before: it already wrote its
// own version entity and suppressed per-write emits.
var transcriptionOps = map[string]bool{
	"merge":        true,
	"checkout":     true,
	"cherry-pick":  true,
	"revert":       true,
	opRecoverApply: true,
}

// applyingPath is where a transcription records the apply in progress.
func applyingPath(ph string) string {
	return "system/revision/" + ph + "/applying"
}

// applyStopHook is a test seam: called before each step of an apply, it
// returns true to simulate the peer stopping there. at is "bind" (before the
// i-th binding), "head" (after the last binding, before head advances) or
// "record" (after head advances, before the record is removed).
var applyStopHook func(at string, i int) bool

// applyGapHook is a test seam: called with each path the apply has decided
// to bind (its live value read and found to be `from`'s), before the write.
var applyGapHook func(path string)

var errApplyStopped = errors.New("apply stopped (test seam)")

func stopAt(at string, i int) bool { return applyStopHook != nil && applyStopHook(at, i) }

// applyWriter is how an apply writes: a handler operation through its
// HandlerContext, recovery at startup through the auto-versioner's index.
type applyWriter struct {
	get    func(path string) (hash.Hash, bool)
	set    func(path string, h hash.Hash) error
	remove func(path string) error
	// setIf and removeIf write a binding only while the path still holds
	// what the apply read there (zero: nothing). A mismatch is
	// *store.CasError: a live write landed between the read and the write
	// (A-16c-1).
	setIf    func(path string, expected, h hash.Hash) error
	removeIf func(path string, expected hash.Hash) error
	// list, when set, is every live binding under a prefix, keyed by its
	// path below that prefix (the per-file spike's record sweep, §11.2).
	list func(prefix string) map[string]hash.Hash
	cs   store.ContentStore
	cas  func(path string, expected, new hash.Hash) error
	// bindOK, when set, is checked before each binding: a completion's
	// row-1 check against the apply's capability (§3j.2). False stops the
	// apply with errApplyWithdrawn. A first apply checked every binding
	// before its first write (authorizeTranscription) and leaves it nil.
	bindOK func(path string) bool
	// release, when set, ends every retention at a path whose record this
	// writer removed (handler.ReleaseBound): the apply record's proof ends
	// with the record, whether or not a commit observer is wired
	// (binding-admission §24.1).
	release func(path string) error
	// recorded, when set, is called once the record is bound.
	recorded func()
}

// errApplyWithdrawn is §3j.2: the apply's capability no longer holds, or does
// not cover a binding, so the completion binds nothing more.
var errApplyWithdrawn = errors.New("the capability the apply ran under no longer authorizes it (§3j.2)")

// transcriptionStep is one binding of a transcription: Path (relative to the
// prefix) moves from the value `from`'s trie binds there (zero: none) to the
// value the target's trie binds, To (a deletion marker is an unbind).
type transcriptionStep struct {
	Path string
	From hash.Hash
	To   hash.Hash
}

// transcriptionDiff is the set of bindings that moves the tree from version
// root `from` to version root `to`, sorted by path: added and changed paths
// at their target hash, each with the value `from` binds there. Paths only
// `from` binds are preserved: absence is not deletion (§4.4.4 Amendment 3),
// and a live path neither trie binds is not touched.
func transcriptionDiff(cs store.ContentStore, from, to hash.Hash) ([]transcriptionStep, error) {
	if from.IsZero() {
		empty, err := tree.BuildTrie(cs, nil)
		if err != nil {
			return nil, err
		}
		from = empty
	}
	added, removed, changed, _, err := tree.TrieDiff(cs, from, to)
	if err != nil {
		// EXTENSION-TREE §3.8 R1: a half-read trie is not a shorter apply.
		return nil, err
	}
	out := make([]transcriptionStep, 0, len(added)+len(changed))
	if perFile {
		// The per-file spike (perfile.go): a display (a kept copy, a record)
		// from binds and the target does not has ended, and is unbound like
		// a marker, only where live still holds from's value (§11.3). Any
		// other path the target omits keeps what it had: absence is no
		// opinion (§10.5).
		for p, h := range removed {
			if isDisplayPath(p) && !mutPfDisplayKept {
				out = append(out, transcriptionStep{Path: p, From: h, To: types.CanonicalDeletionMarkerHash()})
			}
		}
	}
	for p, h := range added {
		out = append(out, transcriptionStep{Path: p, To: h})
	}
	for p, ch := range changed {
		out = append(out, transcriptionStep{Path: p, From: ch.BaseHash, To: ch.TargetHash})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// liveHolds reports whether a live binding (cur, bound) is the trie value v.
// A zero v (the trie binds nothing there) and a deletion marker are both
// "unbound".
func liveHolds(cur hash.Hash, bound bool, v hash.Hash) bool {
	if v.IsZero() || types.IsDeletionMarker(v) {
		return !bound
	}
	return bound && cur == v
}

// writeApplyRecord records the apply at system/revision/{H}/applying: the
// absolute prefix, the version applied, and from (PROPOSAL-A-KEPT-VERSION-
// KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX §3f.3,
// G-20d-6 [MUST]). {H} is a hash, so recovery reads the prefix from the
// record, and a prefix with no revision config is completed too.
//
// capability is the capability the apply ran under (§3j.2), zero on the
// peer's own act.
func writeApplyRecord(w applyWriter, prefix, ph string, from, target, capability hash.Hash) error {
	ent, err := types.RevisionApplyingData{Prefix: prefix, Version: target, From: from, Capability: capability}.ToEntity()
	if err != nil {
		return err
	}
	if _, err := w.cs.Put(ent); err != nil {
		return err
	}
	if err := w.set(applyingPath(ph), ent.ContentHash); err != nil {
		return err
	}
	if w.recorded != nil {
		w.recorded()
	}
	return nil
}

// readApplyRecord reads the apply recorded at system/revision/{ph}/applying.
// A record that is not held, does not decode, or names a prefix whose hash is
// not ph is an error, never an apply to skip.
func readApplyRecord(w applyWriter, ph string) (types.RevisionApplyingData, bool, error) {
	rh, ok := w.get(applyingPath(ph))
	if !ok {
		return types.RevisionApplyingData{}, false, nil
	}
	ent, ok := w.cs.Get(rh)
	if !ok {
		return types.RevisionApplyingData{}, true, fmt.Errorf("apply record %s at %s is not held", rh, applyingPath(ph))
	}
	rec, err := types.RevisionApplyingDataFromEntity(ent)
	if err != nil {
		return types.RevisionApplyingData{}, true, fmt.Errorf("apply record at %s: %w", applyingPath(ph), err)
	}
	if PrefixHash(rec.Prefix) != ph {
		return types.RevisionApplyingData{}, true, fmt.Errorf("apply record at %s names prefix %q, whose hash is not %s", applyingPath(ph), rec.Prefix, ph)
	}
	return rec, true, nil
}

// applyVersion records the apply, writes the bindings that move the prefix
// from version `from` (zero: none) to `target`, advances head (and the active
// branch) once, and removes the record. The caller holds the prefix (h.mu and
// the auto-versioner's per-prefix lock) and has checked that head is `from`.
//
// Each binding is conditional, on first apply and on replay (PROPOSAL-A-KEPT-
// VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX
// §3f.3, G-20d-7 [MUST]; §4.4.4 invariant (1) extended to every path the two
// versions share): path p is bound only if it still holds the value `from`'s
// trie binds there. It is skipped if it already holds the target's value, and
// otherwise a live write landed there and is left alone. A per-prefix lock
// serializes the auto-version emit, not a direct `put`, so the race exists
// without a crash too; a replay of a stopped apply re-binds only what the
// stop left at `from`.
func applyVersion(w applyWriter, prefix, ph string, from, target, capability hash.Hash) error {
	if err := writeApplyRecord(w, prefix, ph, from, target, capability); err != nil {
		return fmt.Errorf("record apply: %w", err)
	}
	var fromRoot hash.Hash
	if !from.IsZero() {
		fv, ok := loadVersionFromStore(w.cs, from)
		if !ok {
			return fmt.Errorf("load version %s", from)
		}
		fromRoot = fv.Root
	}
	tv, ok := loadVersionFromStore(w.cs, target)
	if !ok {
		return fmt.Errorf("load version %s", target)
	}
	steps, err := transcriptionDiff(w.cs, fromRoot, tv.Root)
	if err != nil {
		if iw, ok := tree.AsIncompleteWalk(err); ok {
			return iw.WithDeclarer(fromRoot, from).WithDeclarer(tv.Root, target)
		}
		return err
	}
	var recordSteps []string
	for i, b := range steps {
		if stopAt("bind", i) {
			return errApplyStopped
		}
		p := prefix + b.Path
		if isReservedPath(p) {
			continue
		}
		if perFile && strings.HasPrefix(b.Path, conflictsDir) {
			recordSteps = append(recordSteps, b.Path) // §11.2: pfRecords, below
			continue
		}
		cur, bound := w.get(p)
		if pfTrace != nil && strings.Contains(b.Path, conflictsDir) && !liveHolds(cur, bound, b.To) && !liveHolds(cur, bound, b.From) {
			pfTrace(fmt.Sprintf("transcribe %s→%s: skip %s: live %v(%v) from %v to %v", from, target, b.Path, cur, bound, b.From, b.To))
		}
		if liveHolds(cur, bound, b.To) || !liveHolds(cur, bound, b.From) {
			// Already the target's value, or a live write the transcription
			// did not read from `from`: neither is rebound.
			continue
		}
		if w.bindOK != nil && !w.bindOK(p) {
			return errApplyWithdrawn
		}
		if applyGapHook != nil {
			applyGapHook(p)
		}
		// The write is conditional on the read above: a put is not in the
		// head section, so one can land between the two, and an
		// unconditional write lost it at S5/5 (A-16c-1). A mismatch is that
		// live write, which stands, as the check above leaves one it sees.
		var read hash.Hash
		if bound {
			read = cur
		}
		switch {
		case mutApplyRW && types.IsDeletionMarker(b.To):
			err = w.remove(p)
		case mutApplyRW:
			err = w.set(p, b.To)
		case types.IsDeletionMarker(b.To):
			err = w.removeIf(p, read)
		default:
			err = w.setIf(p, read, b.To)
		}
		var cas *store.CasError
		if errors.As(err, &cas) {
			if pfTrace != nil && strings.Contains(b.Path, conflictsDir) {
				pfTrace("transcribe: CAS lost at " + b.Path)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("bind %s: %w", p, err)
		}
	}
	if perFile {
		pfRecords(w, prefix, fromRoot, tv.Root, recordSteps)
	}
	if stopAt("head", len(steps)) {
		return errApplyStopped
	}
	if err := advanceHead(w, ph, from, target); err != nil {
		return err
	}
	if stopAt("record", len(steps)) {
		return errApplyStopped
	}
	if err := endApplyRecord(w, ph); err != nil {
		return fmt.Errorf("remove apply record: %w", err)
	}
	return nil
}

// endApplyRecord removes the apply record at ph and ends its proof: a
// record a put binds back after this carries no generation, and its
// completion binds nothing (binding-admission §24.1, row ARM-REPLAY-1).
func endApplyRecord(w applyWriter, ph string) error {
	if err := w.remove(applyingPath(ph)); err != nil {
		return err
	}
	if w.release != nil {
		return w.release(applyingPath(ph))
	}
	return nil
}

// advanceHead moves head from `from` to `target` (CAS when there was a head)
// and the active branch with it.
func advanceHead(w applyWriter, ph string, from, target hash.Hash) error {
	if !from.IsZero() && w.cas != nil {
		if err := w.cas(headPath(ph), from, target); err != nil {
			return fmt.Errorf("advance head: %w", err)
		}
	} else if err := w.set(headPath(ph), target); err != nil {
		return fmt.Errorf("advance head: %w", err)
	}
	if bh, ok := w.get(activeBranchPath(ph)); ok {
		if bent, ok := w.cs.Get(bh); ok {
			var name string
			if ecf.Decode(bent.Data, &name) == nil && name != "" {
				if err := w.set(branchPath(ph, name), target); err != nil {
					return fmt.Errorf("advance branch %s: %w", name, err)
				}
			}
		}
	}
	return nil
}

// completeApply finishes the apply recorded at system/revision/{ph}/applying,
// if there is one, from what the record carries (§3f.3): its prefix, the
// version applied, and from. Head still names `from` (it advances only after
// the last binding), so the same diff is replayed — conditionally, so what
// the stop already bound and any live write since are left as they are — and
// head then advances. A record left after head already advanced only needs
// removing. A head that is neither is an apply something else overtook: the
// record is removed and nothing more is bound. It returns the prefix the
// record names.
//
// The completion is not the peer's own act (§3j, core -C Am. 8 §14): it runs
// under the capability the apply ran under. standing re-verifies the record's
// capability now and returns the writer that binds under it, with each
// binding checked against it; holds false means it no longer holds, and err a
// store failure that could not say. A record with no capability, or one whose
// capability does not hold or stops covering a binding, completes nothing
// more: the record is removed through w, which writes under the handler's own
// grant, head stays at `from`, and what already landed stays (§3j.2).
func completeApply(w applyWriter, ph string, standing func(types.RevisionApplyingData) (applyWriter, bool, error)) (string, bool, error) {
	rec, ok, err := readApplyRecord(w, ph)
	if !ok || err != nil {
		return "", ok, err
	}
	head, hasHead := w.get(headPath(ph))
	if hasHead && head == rec.Version {
		return rec.Prefix, true, endApplyRecord(w, ph)
	}
	if hasHead == rec.From.IsZero() || (hasHead && head != rec.From) {
		// Head is neither the version applied nor its from: something else
		// moved the prefix after the apply stopped (KEPT §3r.3 item 1). The
		// record is removed and nothing more is bound; head stays. Every
		// binding that landed was conditional, so it is a live write the next
		// version records. go answered an error here, which also let a record
		// nobody armed stop the prefix's versioning on every emit.
		return rec.Prefix, true, endApplyRecord(w, ph)
	}
	if rec.Capability.IsZero() {
		return rec.Prefix, true, endApplyRecord(w, ph)
	}
	sw, holds, err := standing(rec)
	if err != nil {
		return rec.Prefix, true, err
	}
	if !holds {
		return rec.Prefix, true, endApplyRecord(w, ph)
	}
	err = applyVersion(sw, rec.Prefix, ph, rec.From, rec.Version, rec.Capability)
	if errors.Is(err, errApplyWithdrawn) {
		return rec.Prefix, true, endApplyRecord(w, ph)
	}
	return rec.Prefix, true, err
}

// standingHolds is §3j.2's re-read of the capability an apply ran under, as
// stored authority is re-read at dispatch (core §6.8 *Provenance*;
// Dispatcher.storedCapabilityStanding): held, its chain resolved from what
// was kept, structurally valid, every link valid now, no link revoked, and
// its root issued here. holds false is a verdict; err is a store failure that
// could not reach one, never read as either.
func standingHolds(cs store.ContentStore, li store.LocationIndex, local crypto.PeerID, capHash hash.Hash) (entity.Entity, bool, error) {
	dcs, dli := store.DurableContent(cs), store.DurableIndex(li)
	capEnt, ok := dcs.Get(capHash)
	if !ok {
		return entity.Entity{}, false, nil
	}
	included, err := capability.CollectChainBundle(capEnt, dcs, dli)
	if err != nil {
		return entity.Entity{}, false, nil
	}
	included[capEnt.ContentHash] = capEnt
	if capability.VerifyChainStructure(capEnt, included, local) != nil || capability.ChainValidity(capEnt, included) != nil {
		return entity.Entity{}, false, nil
	}
	revoked, err := capability.Revocation(capEnt, capability.RevocationContext{ContentStore: dcs, LocationIndex: dli, Included: included})
	if err != nil {
		return entity.Entity{}, false, err
	}
	if revoked || capability.IssuedHere(capEnt, included, dcs, dli) != nil {
		return entity.Entity{}, false, nil
	}
	return capEnt, true, nil
}

// completePending completes the apply pending at ph (completeApply): own is
// the handler's own-code context (handler.OwnCodeContext), which reads and
// removes the record; standingCtx builds the context that binds under the
// apply's capability once standingHolds has re-verified it.
func completePending(own *handler.HandlerContext, ph string, standingCtx func(capEnt entity.Entity) *handler.HandlerContext, warnings *[]types.RevisionCascadeWarningData) error {
	_, _, err := completeApply(hctxWriter(own, opRecoverApply, warnings), ph, func(rec types.RevisionApplyingData) (applyWriter, bool, error) {
		// The record is REVISION's only if REVISION kept its capability's
		// chain under it (handler.ApplyAuthority names the record). The
		// field is a claim anyone who can write the path can make, naming
		// any capability held here; the retention is not (go -10-e: §3j
		// as drafted reads the authority from the record).
		if ours, err := recordedByRevision(own, ph, rec); err != nil || !ours {
			return applyWriter{}, false, err
		}
		capEnt, holds, err := standingHolds(own.Store, own.LocationIndex, own.LocalPeerID, rec.Capability)
		if err != nil || !holds {
			return applyWriter{}, holds, err
		}
		sctx := standingCtx(capEnt)
		sw := hctxWriter(sctx, opRecoverApply, warnings)
		sw.bindOK = func(p string) bool { return sctx.CheckCallerPathIn("system/tree", "put", p) == nil }
		return sw, true, nil
	})
	return err
}

// recordedByRevision reports whether the apply record at ph is one REVISION
// wrote: a retention generation under ApplyAuthority(the record's hash) is
// held at its path. A content store that keeps no retentions can say nothing,
// and the record is not trusted.
func recordedByRevision(own *handler.HandlerContext, ph string, rec types.RevisionApplyingData) (bool, error) {
	ent, err := rec.ToEntity()
	if err != nil {
		return false, nil
	}
	abs := capability.Canonicalize(applyingPath(ph), own.LocalPeerID)
	return store.RetainsUnder(store.DurableContent(own.Store), store.BoundEffect(abs, handler.ApplyAuthority(ent.ContentHash)))
}

// standingContext is a request rooted at the apply's capability (§3j.2: a
// row-1 access under a standing capability a principal armed), on hctx's
// store and tree, with REVISION's grant and serve bound. It is built fresh,
// not copied, so nothing of the later caller whose operation reached the
// pending apply rides into it. The peer is the author.
func standingContext(hctx *handler.HandlerContext, capEnt entity.Entity) *handler.HandlerContext {
	return &handler.HandlerContext{
		Origin:            handler.OriginRequest,
		Store:             hctx.Store,
		LocationIndex:     hctx.LocationIndex,
		LocalPeerID:       hctx.LocalPeerID,
		LocalIdentityHash: hctx.LocalIdentityHash,
		HandlerPattern:    hctx.HandlerPattern,
		HandlerGrant:      hctx.HandlerGrant,
		ServeBound:        hctx.ServeBound,
		ServeBoundOf:      hctx.ServeBoundOf,
		ConstraintKeysOf:  hctx.ConstraintKeysOf,
		CallerCapability:  capEnt,
		Author:            hctx.LocalPeerID,
		AuthorHash:        hctx.LocalIdentityHash,
	}
}

// hctxWriter writes through a handler context under operation op, collecting
// cascade warnings.
func hctxWriter(hctx *handler.HandlerContext, op string, warnings *[]types.RevisionCascadeWarningData) applyWriter {
	return applyWriter{
		get: hctx.LocationIndex.Get,
		set: func(p string, h hash.Hash) error {
			cr, err := hctx.TreeSet(p, h, op)
			if err == nil {
				collectCascadeWarning(cr, p, warnings)
			}
			return err
		},
		remove: func(p string) error {
			_, _, cr, err := hctx.TreeRemove(p, op)
			if err == nil {
				collectCascadeWarning(cr, p, warnings)
			}
			return err
		},
		setIf: func(p string, expected, h hash.Hash) error {
			cr, err := hctx.TreeSetIf(p, expected, h, op)
			if err == nil {
				collectCascadeWarning(cr, p, warnings)
			}
			return err
		},
		removeIf: func(p string, expected hash.Hash) error {
			cr, err := hctx.TreeRemoveIf(p, expected, op)
			if err == nil {
				collectCascadeWarning(cr, p, warnings)
			}
			return err
		},
		list: func(pre string) map[string]hash.Hash {
			out := map[string]hash.Hash{}
			for _, e := range hctx.LocationIndex.List(pre) {
				out[trimPrefix(e.Path, pre, hctx.LocalPeerID)] = e.Hash
			}
			return out
		},
		release: hctx.ReleaseBound,
		cs:      hctx.Store,
		cas:     hctx.LocationIndex.CompareAndSwap,
	}
}

// transcribe is a revision operation's apply: under the prefix's
// serialization it checks head is still `from` and applies `target`
// (applyVersion). It returns a response only when the operation must answer
// with it: a head that moved answers stale() — every caller's is `200` with
// `stale_local_head_retry` (§3f.3: required, not a choice; §4.4.4 invariant
// (2)) — before anything is applied.
func (h *Handler) transcribe(hctx *handler.HandlerContext, prefix, op string, from, target hash.Hash, warnings *[]types.RevisionCascadeWarningData, stale func() *handler.Response) *handler.Response {
	ph := PrefixHash(prefix)
	unlock := h.beginTranscription(prefix)
	defer unlock()

	cur, has := hctx.LocationIndex.Get(headPath(ph))
	if has != !from.IsZero() || (has && cur != from) {
		return stale()
	}
	if resp := authorizeTranscription(hctx, prefix, op, from, target); resp != nil {
		return resp
	}
	w := hctxWriter(hctx, op, warnings)
	// §3j.2: the record carries the capability the bindings were checked
	// against, and the handler keeps its chain while the record is bound, so
	// a completion after a restart re-verifies it from what was kept.
	//
	// A peer-root apply has no caller's capability. It arms a standing one
	// for itself (KEPT §3n.1): a root the local peer signs, granting `put` on
	// the prefix's bindings, recorded at issuance. Its completion is then the
	// same row-1 access as any other apply's, and revoking that root withdraws
	// it. Without a wired signing key it records none, as before.
	var applyCap hash.Hash
	var capEnt, capSig entity.Entity
	switch {
	case !hctx.PeerOwnAct() && !hctx.NoAuthority():
		capEnt = hctx.CallerCapability
	case hctx.PeerOwnAct():
		if kp, identity, ok := h.authority(); ok {
			var err error
			if capEnt, capSig, err = peerRootApplyCapability(hctx, kp, identity, prefix); err != nil {
				return walkFailure(op+": arm the peer-root apply's capability", err)
			}
		}
	}
	if !capEnt.ContentHash.IsZero() {
		applyCap = capEnt.ContentHash
		recEnt, err := types.RevisionApplyingData{Prefix: prefix, Version: target, From: from, Capability: applyCap}.ToEntity()
		if err != nil {
			return walkFailure(op+": record the apply", err)
		}
		retention, err := hctx.BeginBoundRetention(store.QualifyPath(string(hctx.LocalPeerID), applyingPath(ph)), handler.ApplyAuthority(recEnt.ContentHash))
		if err != nil {
			return walkFailure(op+": keep the apply's capability", err)
		}
		defer retention.Abandon()
		if err := hctx.KeepCapability(capEnt, retention.Effect()); err != nil {
			return walkFailure(op+": keep the apply's capability", err)
		}
		if !capSig.ContentHash.IsZero() {
			// Held now (retained above), so its signature can be kept, and
			// recorded at issuance like every root the local peer grants.
			_, identity, _ := h.authority()
			if _, err := hctx.KeepSignature(capSig, identity); err != nil {
				return walkFailure(op+": keep the armed capability's signature", err)
			}
			if err := hctx.RecordIssuance(capEnt); err != nil {
				return walkFailure(op+": record the armed capability's issuance", err)
			}
		}
		w.recorded = func() { _ = retention.Bound() }
	}
	if err := applyVersion(w, prefix, ph, from, target, applyCap); err != nil {
		// The record stays: the apply is completed before the prefix is
		// next served, and at startup.
		return walkFailure(op+": apply", err)
	}
	return nil
}

// peerRootApplyCapability mints the standing capability a peer-root apply
// arms for its own completion (KEPT §3n.1): granter and grantee the local
// peer, whose revision handler exercises it; `put` on the bindings of the
// prefix being applied and nothing else; no expiry, since it ends when the
// record does. It is stored; its signature is returned to be kept once the
// root is held.
func peerRootApplyCapability(hctx *handler.HandlerContext, kp crypto.Keypair, identity entity.Entity, prefix string) (entity.Entity, entity.Entity, error) {
	capEnt, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"put"}},
			Resources:  types.CapabilityScope{Include: []string{prefix + "*"}},
		}},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   identity.ContentHash,
		CreatedAt: uint64(time.Now().UnixMilli()),
		Nonce:     capability.NewNonce(),
	}.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	sig, err := types.SignatureData{Target: capEnt.ContentHash, Signer: identity.ContentHash, Signature: kp.Sign(capEnt.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	if _, err := hctx.Store.Put(capEnt); err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	return capEnt, sig, nil
}

// completePendingApply is H-11 item 3 on the handler's road: before a
// revision operation of the prefix runs, an apply left unfinished there (a
// running peer whose binding failed) is completed under the capability it ran
// under, never as the peer's own act and never under this later caller's
// (§3j; core -C Am. 8 §14). The caller holds h.mu.
func (h *Handler) completePendingApply(hctx *handler.HandlerContext, prefix string) *handler.Response {
	ph := PrefixHash(prefix)
	if _, ok := hctx.LocationIndex.Get(applyingPath(ph)); !ok {
		return nil
	}
	unlock := h.beginTranscription(prefix)
	defer unlock()
	var warnings []types.RevisionCascadeWarningData
	own := handler.OwnCodeContext(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID, hctx.LocalIdentityHash, handlerPattern)
	standing := func(capEnt entity.Entity) *handler.HandlerContext { return standingContext(hctx, capEnt) }
	if err := completePending(own, ph, standing, &warnings); err != nil {
		return walkFailure("complete the unfinished apply at "+prefix, err)
	}
	return nil
}

// settlePrefix is completePendingApply for an operation that does not
// otherwise hold h.mu: it takes h.mu only when an apply is pending, so a
// prefix with none pays one index read.
func (h *Handler) settlePrefix(hctx *handler.HandlerContext, prefix string) *handler.Response {
	if _, ok := hctx.LocationIndex.Get(applyingPath(PrefixHash(prefix))); !ok {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.completePendingApply(hctx, prefix)
}

// beginTranscription takes the prefix's auto-version serialization and marks
// the prefix as being transcribed, so auto-version skips this operation's own
// writes to it. No-op without an auto-versioner.
func (h *Handler) beginTranscription(prefix string) func() {
	if h.av == nil {
		return func() {}
	}
	return h.av.BeginTranscription(prefix)
}

package revision

import (
	"errors"
	"fmt"
	"sort"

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

var errApplyStopped = errors.New("apply stopped (test seam)")

func stopAt(at string, i int) bool { return applyStopHook != nil && applyStopHook(at, i) }

// applyWriter is how an apply writes: a handler operation through its
// HandlerContext, recovery at startup through the auto-versioner's index.
type applyWriter struct {
	get    func(path string) (hash.Hash, bool)
	set    func(path string, h hash.Hash) error
	remove func(path string) error
	cs     store.ContentStore
	cas    func(path string, expected, new hash.Hash) error
}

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
	added, _, changed, _, err := tree.TrieDiff(cs, from, to)
	if err != nil {
		// EXTENSION-TREE §3.8 R1: a half-read trie is not a shorter apply.
		return nil, err
	}
	out := make([]transcriptionStep, 0, len(added)+len(changed))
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
func writeApplyRecord(w applyWriter, prefix, ph string, from, target hash.Hash) error {
	ent, err := types.RevisionApplyingData{Prefix: prefix, Version: target, From: from}.ToEntity()
	if err != nil {
		return err
	}
	if _, err := w.cs.Put(ent); err != nil {
		return err
	}
	return w.set(applyingPath(ph), ent.ContentHash)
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
func applyVersion(w applyWriter, prefix, ph string, from, target hash.Hash) error {
	if err := writeApplyRecord(w, prefix, ph, from, target); err != nil {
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
	for i, b := range steps {
		if stopAt("bind", i) {
			return errApplyStopped
		}
		p := prefix + b.Path
		if isReservedPath(p) {
			continue
		}
		cur, bound := w.get(p)
		if liveHolds(cur, bound, b.To) || !liveHolds(cur, bound, b.From) {
			// Already the target's value, or a live write the transcription
			// did not read from `from`: neither is rebound.
			continue
		}
		if types.IsDeletionMarker(b.To) {
			err = w.remove(p)
		} else {
			err = w.set(p, b.To)
		}
		if err != nil {
			return fmt.Errorf("bind %s: %w", p, err)
		}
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
	if err := w.remove(applyingPath(ph)); err != nil {
		return fmt.Errorf("remove apply record: %w", err)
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
// removing. A head that is neither is an apply this peer cannot finish: an
// error, never a skip. It returns the prefix the record names.
func completeApply(w applyWriter, ph string) (string, bool, error) {
	rec, ok, err := readApplyRecord(w, ph)
	if !ok || err != nil {
		return "", ok, err
	}
	head, hasHead := w.get(headPath(ph))
	if hasHead && head == rec.Version {
		return rec.Prefix, true, w.remove(applyingPath(ph))
	}
	if hasHead == rec.From.IsZero() || (hasHead && head != rec.From) {
		return rec.Prefix, true, fmt.Errorf("apply of %s at %s: head is %s, neither the version applied nor its from %s", rec.Version, rec.Prefix, head, rec.From)
	}
	return rec.Prefix, true, applyVersion(w, rec.Prefix, ph, rec.From, rec.Version)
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
		cs:  hctx.Store,
		cas: hctx.LocationIndex.CompareAndSwap,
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
	if err := applyVersion(hctxWriter(hctx, op, warnings), prefix, ph, from, target); err != nil {
		// The record stays: the apply is completed before the prefix is
		// next served, and at startup.
		return walkFailure(op+": apply", err)
	}
	return nil
}

// peerOwnAct is hctx as the peer's own act (core -C Amendment 1): no caller
// capability, the dispatch marked OriginPeer, and the peer as author.
// Completing an unfinished apply re-applies bindings authorized before the
// apply's first write; it records the peer as their author and is never
// done under a later caller's authority (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-
// BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX §3f.3, §3f.5).
func peerOwnAct(hctx *handler.HandlerContext) *handler.HandlerContext {
	own := *hctx
	own.Origin = handler.OriginPeer
	own.CallerCapability = entity.Entity{}
	own.PropagatedCallerCapability = entity.Entity{}
	own.Author = hctx.LocalPeerID
	own.AuthorHash = hctx.LocalIdentityHash
	return &own
}

// completePendingApply is H-11 item 3 on the handler's road: before a
// revision operation of the prefix runs, an apply left unfinished there (a
// running peer whose binding failed) is completed, as the peer's own act.
// The caller holds h.mu.
func (h *Handler) completePendingApply(hctx *handler.HandlerContext, prefix string) *handler.Response {
	ph := PrefixHash(prefix)
	if _, ok := hctx.LocationIndex.Get(applyingPath(ph)); !ok {
		return nil
	}
	unlock := h.beginTranscription(prefix)
	defer unlock()
	var warnings []types.RevisionCascadeWarningData
	if _, _, err := completeApply(hctxWriter(peerOwnAct(hctx), opRecoverApply, &warnings), ph); err != nil {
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

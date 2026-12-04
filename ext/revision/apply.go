package revision

import (
	"errors"
	"fmt"
	"sort"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// One act is one version (EXTENSION-REVISION 3.17 H-11, PROPOSAL-A-KEPT-
// VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX
// §3e.3 [MUST]). merge (fast-forward and three-way, and the pull that wraps
// it, and the push-integrate that is a merge carrying a source_envelope),
// cherry-pick and revert move the tree from the version at head to the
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
//     the version it is applying at system/revision/{H}/applying before the
//     first binding, and removes it after head advances. completeApply
//     finishes one found there: at AutoVersioner.Load (startup) and before
//     any revision transcription of the prefix.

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

// applyingPath is where a transcription records the version it is applying.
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

// transcriptionDiff is the set of bindings that moves the tree from version
// root `from` to version root `to`, sorted by path: added and changed paths
// at their target hash (a deletion marker is an unbind, applied by the
// writer). Paths only `from` binds are preserved: absence is not deletion
// (§4.4.4 Amendment 3), and a live path neither trie binds is not touched.
func transcriptionDiff(cs store.ContentStore, from, to hash.Hash) ([]tree.Binding, error) {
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
	out := make([]tree.Binding, 0, len(added)+len(changed))
	for p, h := range added {
		out = append(out, tree.Binding{Path: p, Hash: h})
	}
	for p, ch := range changed {
		out = append(out, tree.Binding{Path: p, Hash: ch.TargetHash})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// applyVersion records the apply, writes the bindings that move the prefix
// from version `from` (zero: none) to `target`, advances head (and the active
// branch) once, and removes the record. The caller holds the prefix (h.mu and
// the auto-versioner's per-prefix lock) and has checked that head is `from`.
func applyVersion(w applyWriter, prefix, ph string, from, target hash.Hash) error {
	if err := w.set(applyingPath(ph), target); err != nil {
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
	bindings, err := transcriptionDiff(w.cs, fromRoot, tv.Root)
	if err != nil {
		if iw, ok := tree.AsIncompleteWalk(err); ok {
			return iw.WithDeclarer(fromRoot, from).WithDeclarer(tv.Root, target)
		}
		return err
	}
	for i, b := range bindings {
		if stopAt("bind", i) {
			return errApplyStopped
		}
		if isReservedPath(prefix + b.Path) {
			continue
		}
		if types.IsDeletionMarker(b.Hash) {
			err = w.remove(prefix + b.Path)
		} else {
			err = w.set(prefix+b.Path, b.Hash)
		}
		if err != nil {
			return fmt.Errorf("bind %s: %w", prefix+b.Path, err)
		}
	}
	if stopAt("head", len(bindings)) {
		return errApplyStopped
	}
	if err := advanceHead(w, ph, from, target); err != nil {
		return err
	}
	if stopAt("record", len(bindings)) {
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

// completeApply finishes an apply recorded for the prefix, if there is one.
// Head still names the version the apply started from (it advances only
// after the last binding), so the same diff is re-applied — re-applying a
// version's bindings is idempotent — and head then advances. A record left
// after head already advanced only needs removing.
func completeApply(w applyWriter, prefix, ph string) (bool, error) {
	target, ok := w.get(applyingPath(ph))
	if !ok {
		return false, nil
	}
	head, hasHead := w.get(headPath(ph))
	if hasHead && head == target {
		return true, w.remove(applyingPath(ph))
	}
	var from hash.Hash
	if hasHead {
		from = head
	}
	return true, applyVersion(w, prefix, ph, from, target)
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
// serialization it checks head is still `from`, persists what a staged
// envelope carried that `target` reaches, and applies `target` (applyVersion).
// It returns a response only when the operation must answer with it: a head
// that moved answers stale_local_head_retry before anything is applied.
func (h *Handler) transcribe(hctx *handler.HandlerContext, prefix, op string, from, target hash.Hash, stage *stagedEnvelope, warnings *[]types.RevisionCascadeWarningData, stale func() *handler.Response) *handler.Response {
	ph := PrefixHash(prefix)
	unlock := h.beginTranscription(prefix)
	defer unlock()

	cur, has := hctx.LocationIndex.Get(headPath(ph))
	if has != !from.IsZero() || (has && cur != from) {
		return stale()
	}
	if err := stage.persist(target); err != nil {
		resp, _ := handler.NewErrorResponse(500, "storage_error", op+": persist the version taken: "+err.Error())
		return resp
	}
	if err := applyVersion(hctxWriter(hctx, op, warnings), prefix, ph, from, target); err != nil {
		// The record stays: the apply is completed before the prefix is
		// next transcribed, and at startup.
		return walkFailure(op+": apply", err)
	}
	return nil
}

// completePendingApply is H-11 item 3 on the handler's road: before a
// transcription of the prefix runs, an apply left unfinished there is
// completed. The caller holds h.mu.
func (h *Handler) completePendingApply(hctx *handler.HandlerContext, prefix string) *handler.Response {
	ph := PrefixHash(prefix)
	if _, ok := hctx.LocationIndex.Get(applyingPath(ph)); !ok {
		return nil
	}
	unlock := h.beginTranscription(prefix)
	defer unlock()
	var warnings []types.RevisionCascadeWarningData
	if _, err := completeApply(hctxWriter(hctx, opRecoverApply, &warnings), prefix, ph); err != nil {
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

package revision

import (
	"fmt"
	"sort"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// pfRecordStep is one write `commit (records)` makes in the live tree
// (EXTENSION-REVISION §9.5, per-file §11.2): at rel (trie-relative, under
// .conflicts/), the value the live tree held when the commit read it, and the
// version's record there (zero: the version binds none, or the marker, so the
// live tree binds nothing).
type pfRecordStep struct {
	rel      string
	from, to hash.Hash
}

// commitRecordSteps is what keeps the live tree's records in step with a
// commit's version root (per-file §11.2, Keeping the live tree in step:
// "an operation that moves the head binds the head's records"): every live
// record the version does not bind is unbound (a written unit's marker, a
// record the base never bound), and one it binds with other bytes is replaced
// (§12.3's writer's trap). A record the version binds and the live tree lacks
// is an accept, which the version binds as the marker (§13.2), so there is no
// step that binds a missing record.
func commitRecordSteps(hctx *handler.HandlerContext, prefix string, root hash.Hash) ([]pfRecordStep, error) {
	dir := prefix + conflictsDir
	live := map[string]hash.Hash{}
	for _, e := range hctx.LocationIndex.List(dir) {
		live[conflictsDir+trimPrefix(e.Path, dir, hctx.LocalPeerID)] = e.Hash
	}
	keys := make([]string, 0, len(live))
	for k := range live {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rw := newPfWalk(hctx.Store, nil)
	var steps []pfRecordStep
	for _, k := range keys {
		cur, want := live[k], rw.at(root, k)
		if rw.err != nil {
			return nil, rw.err
		}
		if cur == want || (mutCommitRecordsKeep && !want.IsZero()) {
			continue
		}
		steps = append(steps, pfRecordStep{rel: k, from: cur, to: want})
	}
	return steps, nil
}

// authorizeRecordSteps is §9.5's caller-authorized row for `commit
// (records)`: each step is a `put` the caller's capability must cover, checked
// before the commit's first write. A denial refuses the whole commit.
func authorizeRecordSteps(hctx *handler.HandlerContext, prefix string, steps []pfRecordStep) *handler.Response {
	if mutCommitRecordsAllow {
		return nil
	}
	rels := make([]string, len(steps))
	for i, s := range steps {
		rels[i] = s.rel
	}
	return authorizeBindingWrites(hctx, prefix, "commit", rels)
}

// bindRecordSteps writes the steps once the head has moved, as the caller's
// writes, each a compare-and-swap on the value the commit read: a write that
// landed after the read stands. A step left unwritten is no failure of the
// commit: a record present in the live tree is no write (§11.2's first
// bullet), and the next operation that moves the head transcribes it.
func bindRecordSteps(hctx *handler.HandlerContext, prefix string, steps []pfRecordStep) {
	if mutCommitRecordsNone || len(steps) == 0 {
		return
	}
	var warnings []types.RevisionCascadeWarningData
	w := hctxWriter(hctx, "commit", &warnings)
	for _, s := range steps {
		p := prefix + s.rel
		var err error
		if s.to.IsZero() {
			err = w.removeIf(p, s.from)
		} else {
			err = w.setIf(p, s.from, s.to)
		}
		if err != nil && pfTrace != nil {
			pfTrace(fmt.Sprintf("commit records %s: %v", p, err))
		}
	}
}

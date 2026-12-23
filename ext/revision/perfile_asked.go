package revision

import (
	"sort"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// A merge a person asks for (per-file §5, P-4, read with §15.2 and §15.3):
// `merge` or `pull` with a per-call value is the sync merge of §3, then the
// caller's decision at each conflict it leaves open. Built from rust's
// (`perfile::asked`, rust -17-f §2), the only other build, so the two agree
// on every reading rust's PF-ASKED-* entries record:
//
//   - source-wins / target-wins take the frontier writes reachable from one
//     head and not the other, where they bind one entity (the marker for a
//     delete). No such write, or several entities: the conflict stays open
//     (PF-ASKED-SIDE). Sides are read by reachability whatever merge_order
//     says (PF-ASKED-ORDER).
//   - Any other per-call value outranks the rule record's for that path; a
//     decision where that rule decides without a record, open where it
//     leaves one (PF-ASKED-OTHER-VALUES).
//   - A decision is a write: the version is unmarked, its parents are the
//     cover, it binds the marker at the decided record (§15.2), and the
//     decided unit's kept copies end (§11.3, PF-ASKED-COPIES). A decision
//     that keeps what the sync merge shows is a write too: it closes the
//     record.
//   - Nothing decided, no version: the answer is the sync merge's.
//   - A one-member cover decides too (rust -18-a §1): a fast-forward to a
//     version that carries an open conflict is the sync merge of §3, and
//     the caller's decision there is a writing version over that member.
//
// A follow never asks (§5): it goes in with no per-call value.

// pfCall is a merge's per-call values; asked reports whether there are any.
type pfCall struct {
	strategy, deletion string
	kbFields           []string
	kbOrder, kbBeside  string
}

func pfCallOf(p types.RevisionMergeParamsData) pfCall {
	return pfCall{strategy: p.Strategy, deletion: p.DeletionResolution,
		kbFields: p.KeepBothFields, kbOrder: p.KeepBothOrder, kbBeside: p.KeepBothOrderBeside}
}

func (c pfCall) asked() bool {
	return c.strategy != "" || c.deletion != "" || c.kbFields != nil || c.kbOrder != "" || c.kbBeside != ""
}

// under is the rule at p with the call's values in it: each value the call
// names outranks the record's.
func (c pfCall) under(base *ruleRecord, p string) *ruleRecord {
	st := strategyThreeWay
	dr := ""
	var r ruleRecord
	if base != nil {
		st = base.strategyFor(p).strategy
		if e, ok := base.match(p); ok {
			dr = e.deletionResolution
		}
		r.keepBothFields, r.keepBothOrder, r.keepBothOrderBeside = base.keepBothFields, base.keepBothOrder, base.keepBothOrderBeside
	}
	if c.strategy != "" {
		st = mergeStrategy(c.strategy)
	}
	if c.deletion != "" {
		dr = c.deletion
	}
	if c.kbFields != nil {
		r.keepBothFields = c.kbFields
	}
	if c.kbOrder != "" {
		r.keepBothOrder = c.kbOrder
	}
	if c.kbBeside != "" {
		r.keepBothOrderBeside = c.kbBeside
	}
	r.entries = []ruleEntry{{pattern: p, strategy: st, deletionResolution: dr}}
	return &r
}

// askedMerge decides what m leaves open under call. local is the caller's
// head, remote the version it goes in to. It answers the writing version
// (zero: nothing decided) and the paths still open.
func (w *pfWalk) askedMerge(m pfMerge, local, remote hash.Hash, call pfCall) (hash.Hash, []string) {
	if len(m.open) == 0 || (len(m.cover) < 2 && mutPfAskedTwoOnly) {
		return hash.Hash{}, m.open
	}
	base := w.ruleIn(m.root)
	marker := types.CanonicalDeletionMarkerHash()
	var puts []tree.Binding
	var unbind, open []string
	for _, p := range m.open {
		F := w.frontierFound(p, m.cover)
		var pick hash.Hash
		switch mergeStrategy(call.strategy) {
		case strategySourceWins:
			pick = w.side(p, F, remote, local)
		case strategyTargetWins:
			pick = w.side(p, F, local, remote)
		default:
			st := w.decide(p, F, call.under(base, p))
			switch {
			case st.record != nil:
			case !st.bind.IsZero():
				pick = st.bind
			case st.del:
				pick = marker
			}
		}
		if w.err != nil {
			return hash.Hash{}, nil
		}
		if pick.IsZero() {
			open = append(open, p)
			continue
		}
		if u := w.unitOf(m.root, p); u != nil {
			for _, c := range u.members {
				if c == p || c == conflictsDir+p {
					continue
				}
				if mutAskedCopiesMarked {
					// §11.3 as a mutation: the decided unit's copies bind
					// the marker instead of ending (py P-19a-2).
					puts = append(puts, tree.Binding{Path: c, Hash: marker})
					continue
				}
				unbind = append(unbind, c)
			}
		}
		puts = append(puts, tree.Binding{Path: p, Hash: pick}, tree.Binding{Path: conflictsDir + p, Hash: marker})
	}
	if len(puts) == 0 {
		return hash.Hash{}, open
	}
	sort.Slice(puts, func(i, j int) bool { return puts[i].Path < puts[j].Path })
	sort.Strings(unbind)
	if err := putMarker(w.cs, puts); err != nil {
		w.fail(err)
		return hash.Hash{}, nil
	}
	root, err := tree.TriePutAll(w.cs, m.root, puts)
	for _, k := range unbind {
		if err == nil {
			root, err = tree.TrieRemove(w.cs, root, k)
		}
	}
	if err == nil {
		// §12.3, §15.2: the base state's records, less the decided units'.
		root, _, _, err = writerRecords(w.cs, m.root, root)
	}
	if err != nil {
		w.fail(err)
		return hash.Hash{}, nil
	}
	ent, err := types.RevisionEntryData{Root: root, Parents: tree.SortedParents(m.cover)}.ToEntity()
	if err != nil {
		w.fail(err)
		return hash.Hash{}, nil
	}
	v, err := w.cs.Put(ent)
	if err != nil {
		w.fail(err)
		return hash.Hash{}, nil
	}
	return v, open
}

// side is the one entity the writes in F reachable from `from` and not from
// `not` bind at p (the marker for a delete); zero where there is no such
// write, or several entities among them (PF-ASKED-SIDE).
func (w *pfWalk) side(p string, F []hash.Hash, from, not hash.Hash) hash.Hash {
	if from.IsZero() {
		return hash.Hash{}
	}
	reaches := func(n, v hash.Hash) bool { return n == v || w.descends(n, v) }
	ents := map[hash.Hash]bool{}
	for _, v := range F {
		if !not.IsZero() && reaches(not, v) {
			continue
		}
		if reaches(from, v) {
			e := w.entAt(v, p)
			if e.IsZero() {
				e = types.CanonicalDeletionMarkerHash()
			}
			ents[e] = true
		}
	}
	if len(ents) != 1 {
		return hash.Hash{}
	}
	for e := range ents {
		return e
	}
	return hash.Hash{}
}

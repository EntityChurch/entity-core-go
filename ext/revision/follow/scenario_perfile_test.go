package follow

import (
	"sort"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/revision"

	"github.com/fxamacker/cbor/v2"
)

// setRule is the per-file base's setup: p0 writes the scenario's rule into
// the folder, at .merge-rule (DRAFT 2 §9.3: a sync merge reads the rule
// record bound in the writes, never a per-call rule), and every peer holds
// it before the first round.
func (w *world) setRule() {
	revision.SetSpikeTrace(func(m string) { w.t.Log("SPIKE " + m) })
	rule := map[string]any{"pattern": "*", "strategy": w.strategy(), "deletion_resolution": w.deletionResolution()}
	raw, err := ecf.Encode(map[string]any{"rules": []any{rule}})
	if err != nil {
		w.t.Fatal(err)
	}
	e, err := entity.NewEntity(types.TypeRevisionMergeRule, cbor.RawMessage(raw))
	if err != nil {
		w.t.Fatal(err)
	}
	w.peers[0].put(w.t, ".merge-rule", &e)
	deadline := time.Now().Add(tSettle)
	for {
		all := true
		for _, c := range w.peers {
			if w.late(indexOf(w.peers, c)) {
				continue
			}
			if c.files()[".merge-rule"] != e.ContentHash {
				all = false
			}
		}
		if all {
			break
		}
		if time.Now().After(deadline) {
			w.t.Fatalf("the rule did not reach every peer in %s", tSettle)
		}
		time.Sleep(50 * time.Millisecond)
	}
	w.still(tStill/2, tSettle)
}

func indexOf(peers []*costPeer, c *costPeer) int {
	for i, p := range peers {
		if p == c {
			return i
		}
	}
	return -1
}

// records is every conflict record this peer's folder binds, by path: the
// record travels in the version (DRAFT 2 §4).
func (m *meshPeer) records() map[string]revision.FrontierConflict {
	out := map[string]revision.FrontierConflict{}
	for name, h := range m.files() {
		if !strings.HasPrefix(name, ".conflicts/") {
			continue
		}
		ent, ok := m.cs.Get(h)
		if !ok {
			continue
		}
		if rec, ok := revision.FrontierConflictFromEntity(ent); ok {
			out[strings.TrimPrefix(name, ".conflicts/")] = rec
		}
	}
	return out
}

// logRecords is logConflicts for the per-file base: each record a peer's
// folder binds, and each write K5 finds lost there.
func (w *world) logRecords() {
	reach := w.s.Graph.reach()
	for y, c := range w.peers {
		recs := c.records()
		via := 0
		for _, wr := range w.writes {
			if wr.Superseded || !reach[wr.Peer][y] || holds(c, wr.Hash) {
				continue
			}
			if namedInOwnConflict(c, *wr) {
				via++
				continue
			}
			w.t.Logf("K5: p%d's round-%d write at %s (%s) is, at p%d, in no record its folder binds", wr.Peer, wr.Round, wr.Path, short(wr.Hash), y)
		}
		paths := make([]string, 0, len(recs))
		for p := range recs {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
			var names []string
			for _, m := range recs[p].Frontier {
				names = append(names, short(m.Entity))
			}
			w.t.Logf("K5: p%d's folder records an open conflict at %s (frontier %s, shown %s)", y, p, strings.Join(names, " "), short(recs[p].Shown))
		}
		w.t.Logf("K5: p%d, %d record(s), %d write(s) held only in a record", y, len(recs), via)
	}
}

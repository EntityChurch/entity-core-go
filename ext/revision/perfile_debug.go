package revision

import (
	"fmt"
	"sort"
	"strings"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// PathHistory is every version under head, oldest first, as the per-file
// merge reads it at one path (arch -17-a §2 lead 3): the version, whether it
// is derived, its parents, what it binds at path, the conflict record it
// binds for path, whether it writes path, and — for a version with more than
// one parent — the frontier at path under its parents and that frontier's
// per-path base. It is a diagnostic for a many-peer red: a lost write is read
// off it without a rerun. A version not held ends the listing with a line
// saying so; it is never skipped.
func PathHistory(cs store.ContentStore, head hash.Hash, path string) []string {
	w := newPfWalk(cs, nil)
	short := func(h hash.Hash) string {
		if h.IsZero() {
			return "--------"
		}
		return fmt.Sprintf("%x", h.Bytes()[1:5])
	}
	shorts := func(hs []hash.Hash) string {
		var s []string
		for _, h := range hs {
			s = append(s, short(h))
		}
		return "[" + strings.Join(s, " ") + "]"
	}
	var order []hash.Hash
	seen := map[hash.Hash]bool{}
	stack := []hash.Hash{head}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if v.IsZero() || seen[v] {
			continue
		}
		seen[v] = true
		e, ok := w.entry(v)
		if !ok {
			return append(pathHistoryLines(w, order, path, short, shorts), "version "+short(v)+" NOT HELD: the listing stops here")
		}
		order = append(order, v)
		stack = append(stack, e.Parents...)
	}
	return pathHistoryLines(w, order, path, short, shorts)
}

// pathHistoryLines is PathHistory's listing of order, oldest first.
func pathHistoryLines(w *pfWalk, order []hash.Hash, path string, short func(hash.Hash) string, shorts func([]hash.Hash) string) []string {
	sort.SliceStable(order, func(i, j int) bool { return w.gen(order[i]) < w.gen(order[j]) })
	var out []string
	for _, v := range order {
		e, _ := w.entry(v)
		h, found := w.raw(e.Root, path)
		bind := "unbound"
		if found {
			bind = short(h)
			if types.IsDeletionMarker(h) {
				bind = "MARKER"
			}
		}
		rec := ""
		if r := w.record(e.Root, path); r != nil {
			var ms []string
			for _, m := range r.Frontier {
				ms = append(ms, short(m.Version)+":"+short(m.Entity))
			}
			rec = fmt.Sprintf(" record{shown %s; %s}", short(r.Shown), strings.Join(ms, " "))
		}
		kind := "W"
		if e.Derived {
			kind = "D"
		}
		line := fmt.Sprintf("g%-3d %s %s parents %s binds %s%s", w.gen(v), kind, short(v), shorts(e.Parents), bind, rec)
		if !e.Derived {
			line += fmt.Sprintf(" writes=%v", w.writes(v, path))
		}
		if len(e.Parents) > 1 {
			F, open := w.frontierOf(path, e.Parents)
			B, at := w.perPathBase(path, F)
			line += fmt.Sprintf(" F %s open %s B %s at %s", shorts(F), shorts(open), shorts(B), short(at))
		}
		if w.err != nil {
			line += " WALK FAILED: " + w.err.Error()
			w.err = nil
		}
		out = append(out, line)
	}
	return out
}

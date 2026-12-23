package follow

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// The many-peer scenario set, phase 1 (arch REQUIREMENTS-2026-12-15-a, B-570):
// a scenario is a follow GRAPH plus a workload plus events, run in one process
// over real TCP, each peer the stack entity-peer runs for a folder (mesh_test).
// It is occasional, never in the release gate:
//
//	MANY_PEER=1 go test -run TestScenario -v -timeout 60m ./ext/revision/follow/
//
// MANY_PEER_ONLY=S1,S5 runs those; MANY_PEER_SEED fixes the seed;
// MANY_PEER_REPS runs each scenario that many times (a red rate);
// MANY_PEER_REPORT=<file> writes the report there as markdown;
// MANY_PEER_HARNESS_MUTATION=mutual|drop-edge runs under a wiring mutation.
// A code mutation is a build tag: -tags mut_pairmint (the storm's mint) or
// mut_oneparent (a merge that keeps only its local parent).
//
// An edge X → Y means Y follows X: content flows from X to Y (REVISION §6.3).

// Graph is the parameter: N peers and the directed follow edges over them.
type Graph struct {
	Name  string
	N     int
	Edges [][2]int
}

func (g Graph) String() string {
	var es []string
	for _, e := range g.Edges {
		es = append(es, fmt.Sprintf("%d→%d", e[0], e[1]))
	}
	return fmt.Sprintf("%s N=%d [%s]", g.Name, g.N, strings.Join(es, " "))
}

// reach is reach[x][y]: a write at x flows to y (x reaches itself).
func (g Graph) reach() [][]bool {
	r := make([][]bool, g.N)
	for x := range r {
		r[x] = make([]bool, g.N)
		r[x][x] = true
		stack := []int{x}
		for len(stack) > 0 {
			u := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			for _, e := range g.Edges {
				if e[0] == u && !r[x][e[1]] {
					r[x][e[1]] = true
					stack = append(stack, e[1])
				}
			}
		}
	}
	return r
}

// components is the strongly connected components of two or more peers.
func (g Graph) components() [][]int {
	r := g.reach()
	seen := make([]bool, g.N)
	var out [][]int
	for x := 0; x < g.N; x++ {
		if seen[x] {
			continue
		}
		c := []int{x}
		seen[x] = true
		for y := x + 1; y < g.N; y++ {
			if !seen[y] && r[x][y] && r[y][x] {
				c = append(c, y)
				seen[y] = true
			}
		}
		if len(c) > 1 {
			out = append(out, c)
		}
	}
	return out
}

func both(a, b int) [][2]int { return [][2]int{{a, b}, {b, a}} }

// The named shapes (§4), each generated from an adjacency list.
func lineGraph(n int, twoWay bool) Graph {
	g := Graph{Name: "one-way line", N: n}
	if twoWay {
		g.Name = "two-way line"
	}
	for i := 0; i+1 < n; i++ {
		if twoWay {
			g.Edges = append(g.Edges, both(i, i+1)...)
		} else {
			g.Edges = append(g.Edges, [2]int{i, i + 1})
		}
	}
	return g
}

func starGraph(n int) Graph {
	g := Graph{Name: "star at 0", N: n}
	for i := 1; i < n; i++ {
		g.Edges = append(g.Edges, both(0, i)...)
	}
	return g
}

func ringGraph(n int) Graph {
	g := Graph{Name: "one-way ring", N: n}
	for i := 0; i < n; i++ {
		g.Edges = append(g.Edges, [2]int{i, (i + 1) % n})
	}
	return g
}

func meshGraph(n int) Graph {
	g := Graph{Name: "full mesh", N: n}
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			if i != j {
				g.Edges = append(g.Edges, [2]int{i, j})
			}
		}
	}
	return g
}

func treeGraph(n, k int) Graph {
	g := Graph{Name: fmt.Sprintf("tree fan-out %d", k), N: n}
	for i := 1; i < n; i++ {
		g.Edges = append(g.Edges, both((i-1)/k, i)...)
	}
	return g
}

// twoMeshes is two meshes of a and b peers joined by one one-way edge from
// the first's peer 0 to the second's first peer.
func twoMeshes(a, b int) Graph {
	g := Graph{Name: fmt.Sprintf("two meshes %d+%d, one one-way edge", a, b), N: a + b}
	for _, m := range [][2]int{{0, a}, {a, a + b}} {
		for i := m[0]; i < m[1]; i++ {
			for j := m[0]; j < m[1]; j++ {
				if i != j {
					g.Edges = append(g.Edges, [2]int{i, j})
				}
			}
		}
	}
	g.Edges = append(g.Edges, [2]int{0, a})
	return g
}

// Overlap is how writers' paths meet.
type Overlap string

const (
	Disjoint Overlap = "disjoint"  // every write its own path
	SamePath Overlap = "same-path" // one path, different content at each writer
	SameEdit Overlap = "same-edit" // one path, the same content at each writer (Am. 10's case)
	Mixed    Overlap = "mixed"     // a disjoint write and a same-path write each round
	// Shared is B-568's workload: the round's first write the same edit at
	// every writer, the rest disjoint.
	Shared Overlap = "shared-edit"
)

// Event happens at the start of a round.
type Event struct {
	Kind string // "cut", "restore", "offline", "online", "join"
	X, Y int    // cut/restore: the edge X → Y; offline/online/join: X
}

// Scenario is one row of the catalog (§4).
type Scenario struct {
	ID, Title string
	Graph     Graph
	// Late are peers wired only by a join event: their edges in Graph wait.
	Late     []int
	Writers  []int // nil: every peer
	Rounds   int
	PerRound int
	Overlap  Overlap
	// Burst: a round's writers write at once; otherwise one after another,
	// spaced by up to SpreadMs milliseconds drawn from the seed.
	Burst    bool
	SpreadMs int
	// Settle: wait for every peer's head to stop moving after each round.
	Settle bool
	// Churn: at each round one peer drawn from the seed goes offline or
	// comes back (S11).
	Churn bool
	// Onset: stop at the first round whose heads do not stand still within
	// 10 s, and report it (M3).
	Onset  bool
	Events map[int][]Event
	Checks []string // K1…K7
	// Deletes: under SamePath, the last writer deletes the path on odd
	// rounds instead of writing it (S16).
	Deletes bool
	// DeletionResolution is every follow's per-call deletion_resolution;
	// empty is preserve-on-conflict.
	DeletionResolution string
	// Strategy is every follow's per-call strategy; empty is keep-both.
	// Under manual a conflict stays open, and K5 counts a write named in
	// the peer's own open conflict there as held (FOLLOWING Am. 13 §24.5).
	Strategy string
}

// Write is one put, and what is known about it.
type Write struct {
	Peer, Round int
	Path        string
	Hash        hash.Hash
	Disjoint    bool
	// After is the writer's head right after the put: the auto-version that
	// holds it, or a version minted at the writer that descends from it.
	After hash.Hash
	// Superseded: a later put at this path was made at a peer that bound
	// exactly this write there, so the later one descends from it (K5).
	Superseded bool
}

// Result is one run of one scenario.
type Result struct {
	S         Scenario
	Seed      int64
	Mutation  string
	Claims    map[string]string // "pass" or "FAIL: why"
	Writes    int
	Versions  []int // minted per peer over the run
	After     []int // minted per peer after the last write
	Bytes     int   // entity data bytes held for the first time, all peers
	Entities  int
	SettleDur time.Duration
	Elapsed   time.Duration
	// OnsetRound is M3: the first round that did not stand still (-1: none).
	OnsetRound int
	// K6 is each peer's (cross-links it minted at its root, content
	// versions under its head), where the heads reached one root.
	K6 [][2]int
	// Heads is each peer's head, its root and its parents', when the run
	// did not settle or a component named two heads: for triage.
	Heads []string
	Note  string
}

func (r Result) red() bool {
	for _, v := range r.Claims {
		if v != "pass" {
			return true
		}
	}
	return false
}

// world is a running scenario.
type world struct {
	t       *testing.T
	s       Scenario
	rng     *rand.Rand
	peers   []*costPeer
	active  map[[2]int]*Follow // edge → its running follow
	offline map[int]bool
	joined  map[int]bool
	gen     int
	mu      sync.Mutex
	writes  []*Write
	deletes []*Write // a delete's Hash is the deletion marker
	// resolved counts the (write, peer) pairs K5 found superseded by a later
	// recorded write that descends from them (resolvedBy).
	resolved int
	mut      string
}

func harnessMutation() string { return os.Getenv("MANY_PEER_HARNESS_MUTATION") }

// mutation is what this run is under: a code mutation's build tag, a
// wiring mutation, or "none".
func mutation() string {
	var m []string
	if codeBase != "" {
		m = append(m, "base:"+codeBase)
	}
	if codeMutation != "" {
		m = append(m, codeMutation)
	}
	if h := harnessMutation(); h != "" {
		m = append(m, "harness:"+h)
	}
	if len(m) == 0 {
		return "none"
	}
	return strings.Join(m, "+")
}

// codeMutation is set by a mut_* build tag's file.
var codeMutation string

// codeBase is set by a base switch's build tag file: "per-file" under
// -tags spike_perfile (the per-file DRAFT 2 spike, arch -16-f A-16f-1). Under
// it the rule travels in the folder (.merge-rule, written once at setup), a
// follow passes no per-call rule, and a conflict is the record bound at
// .conflicts/{path} in the folder, not the peer-local store.
var codeBase string

func perFileBase() bool { return codeBase == "per-file" }

// fetchCountReport, set in a counting build (fetchcount_test.go), returns
// what this process's fetch responders served since its last call and
// resets the counts (arch -16-n A-16n-1).
var fetchCountReport func() string

func (w *world) late(i int) bool {
	for _, l := range w.s.Late {
		if l == i {
			return !w.joined[i]
		}
	}
	return false
}

// wired is the edges the harness installs: the graph's, under a wiring
// mutation: every edge both ways (mutual: a peer that pushes upstream,
// K2's known-bad), or the graph's last edge left out (drop-edge, K1's).
func (w *world) wired() [][2]int {
	es := append([][2]int(nil), w.s.Graph.Edges...)
	switch harnessMutation() {
	case "mutual":
		have := map[[2]int]bool{}
		for _, e := range es {
			have[e] = true
		}
		for _, e := range w.s.Graph.Edges {
			if r := [2]int{e[1], e[0]}; !have[r] {
				es = append(es, r)
				have[r] = true
			}
		}
	case "drop-edge":
		if len(es) > 0 {
			es = es[:len(es)-1]
		}
	}
	return es
}

func (w *world) startEdge(e [2]int) {
	if _, on := w.active[e]; on || w.offline[e[0]] || w.offline[e[1]] || w.late(e[0]) || w.late(e[1]) {
		return
	}
	x, y := w.peers[e[0]], w.peers[e[1]]
	w.gen++
	spec := Spec{
		Name:               fmt.Sprintf("f-%s-%d", x.name, w.gen),
		Prefix:             folder,
		Remote:             x.p.PeerID(),
		Strategy:           w.strategy(),
		DeletionResolution: w.deletionResolution(),
	}
	if perFileBase() {
		spec.Strategy, spec.DeletionResolution = "", ""
	}
	// No retry: a first pull racing the remote's going-in is the product's
	// to get right (per-file DRAFT 5 §12.4; go -16-j G-16j-4 had a counted
	// harness retry here, taken out at arch -16-n A-16n-2).
	f, err := Start(context.Background(), y.p, spec)
	if err != nil {
		w.t.Fatalf("[%s] follow %s: %v", y.name, x.name, err)
	}
	w.active[e] = f
}

func (w *world) stopEdge(e [2]int) {
	f, on := w.active[e]
	if !on {
		return
	}
	if err := f.Stop(context.Background()); err != nil {
		w.t.Logf("[%s] stop follow of %s: %v", w.peers[e[1]].name, w.peers[e[0]].name, err)
	}
	delete(w.active, e)
}

func (w *world) edgesOf(i int) [][2]int {
	var out [][2]int
	for _, e := range w.wired() {
		if e[0] == i || e[1] == i {
			out = append(out, e)
		}
	}
	return out
}

func (w *world) apply(ev Event) {
	switch ev.Kind {
	case "cut":
		w.stopEdge([2]int{ev.X, ev.Y})
	case "restore":
		w.startEdge([2]int{ev.X, ev.Y})
	case "offline":
		w.offline[ev.X] = true
		for _, e := range w.edgesOf(ev.X) {
			w.stopEdge(e)
		}
	case "online", "join":
		delete(w.offline, ev.X)
		w.joined[ev.X] = true
		for _, e := range w.edgesOf(ev.X) {
			w.startEdge(e)
		}
	default:
		w.t.Fatalf("unknown event %q", ev.Kind)
	}
}

// path and content of write i of round r at peer p under the overlap.
func (w *world) writeAt(p, r, i int) (string, string) {
	o := w.s.Overlap
	switch {
	case o == Mixed && i%2 == 0, o == Shared && i > 0:
		o = Disjoint
	case o == Mixed:
		o = SamePath
	case o == Shared:
		o = SameEdit
	}
	switch o {
	case SamePath:
		if ws := w.writers(); w.s.Deletes && r%2 == 1 && len(ws) > 0 && p == ws[len(ws)-1] {
			return fmt.Sprintf("shared/s%d.txt", i), "" // a delete
		}
		return fmt.Sprintf("shared/s%d.txt", i), fmt.Sprintf("seed %d round %d write %d at p%d", w.rng.Int63(), r, i, p)
	case SameEdit:
		return fmt.Sprintf("same/e%d.txt", i), fmt.Sprintf("round %d edit %d", r, i)
	default:
		return fmt.Sprintf("p%d/r%d-%d.txt", p, r, i), fmt.Sprintf("round %d write %d at p%d", r, i, p)
	}
}

func (w *world) strategy() string {
	if w.s.Strategy != "" {
		return w.s.Strategy
	}
	return "keep-both"
}

func (w *world) deletionResolution() string {
	if w.s.DeletionResolution != "" {
		return w.s.DeletionResolution
	}
	return "preserve-on-conflict"
}

// put writes text at path, or deletes path where text is empty.
func (w *world) put(p int, path, text string, round int) {
	m := w.peers[p]
	if text == "" {
		if m.remove(w.t, path) {
			w.mu.Lock()
			w.deletes = append(w.deletes, &Write{Peer: p, Round: round, Path: path, Hash: types.CanonicalDeletionMarkerHash()})
			w.mu.Unlock()
		}
		return
	}
	e := file(text)
	prev, had := m.files()[path]
	m.put(w.t, path, &e)
	wr := &Write{Peer: p, Round: round, Path: path, Hash: e.ContentHash, After: m.head(), Disjoint: strings.HasPrefix(path, "p")}
	w.mu.Lock()
	if had {
		for _, o := range w.writes {
			if o.Path == path && o.Hash == prev {
				o.Superseded = true
			}
		}
	}
	w.writes = append(w.writes, wr)
	w.mu.Unlock()
}

func (w *world) writers() []int {
	ws := w.s.Writers
	if ws == nil {
		for i := 0; i < w.s.Graph.N; i++ {
			ws = append(ws, i)
		}
	}
	var out []int
	for _, p := range ws {
		if !w.late(p) {
			out = append(out, p)
		}
	}
	return out
}

func (w *world) round(r int) {
	type job struct {
		p          int
		path, text string
	}
	var jobs [][]job
	for _, p := range w.writers() {
		var js []job
		for i := 0; i < w.s.PerRound; i++ {
			path, text := w.writeAt(p, r, i)
			js = append(js, job{p, path, text})
		}
		jobs = append(jobs, js)
	}
	if w.s.Burst {
		var wg sync.WaitGroup
		for _, js := range jobs {
			wg.Add(1)
			go func(js []job) {
				defer wg.Done()
				for _, j := range js {
					w.put(j.p, j.path, j.text, r)
				}
			}(js)
		}
		wg.Wait()
		return
	}
	w.rng.Shuffle(len(jobs), func(i, j int) { jobs[i], jobs[j] = jobs[j], jobs[i] })
	for _, js := range jobs {
		for _, j := range js {
			w.put(j.p, j.path, j.text, r)
			if w.s.SpreadMs > 0 {
				time.Sleep(time.Duration(w.rng.Intn(w.s.SpreadMs)) * time.Millisecond)
			}
		}
	}
}

func (w *world) versions() []int {
	out := make([]int, len(w.peers))
	for i, p := range w.peers {
		out[i] = p.cs.snapshot()[types.TypeRevisionEntry]
	}
	return out
}

// still waits until no peer's head moves for `quiet`, up to `limit`, and
// reports how long it took from the call to the last move.
func (w *world) still(quiet, limit time.Duration) (time.Duration, bool) {
	start := time.Now()
	heads := make([]hash.Hash, len(w.peers))
	lastMove := start
	for {
		moved := false
		for i, p := range w.peers {
			if h := p.head(); h != heads[i] {
				heads[i], moved = h, true
			}
		}
		if moved {
			lastMove = time.Now()
		}
		if time.Since(lastMove) >= quiet {
			return lastMove.Sub(start), true
		}
		if time.Since(start) > limit {
			return time.Since(start), false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// heads is each peer's head as triage reads it: the head, its root, and
// each parent with its own root and parent count, and the files.
func (w *world) heads() []string {
	short := func(h hash.Hash) string { x := h.String(); return x[len(x)-8:] }
	var out []string
	for _, c := range w.peers {
		h := c.head()
		line := fmt.Sprintf("%s head %s", c.name, short(h))
		if e, ok := c.cs.Get(h); ok {
			if d, err := types.RevisionEntryDataFromEntity(e); err == nil {
				line += " root " + short(d.Root) + " parents"
				for _, p := range d.Parents {
					pe, ok := c.cs.Get(p)
					if !ok {
						line += " " + short(p) + "(not held)"
						continue
					}
					pd, _ := types.RevisionEntryDataFromEntity(pe)
					line += fmt.Sprintf(" %s(root %s, %d parents)", short(p), short(pd.Root), len(pd.Parents))
				}
			}
		}
		out = append(out, line+" · files "+describe(c.files())+liveVsRoot(c))
	}
	return out
}

// liveVsRoot names each path where the live folder and the head's trie
// differ (a marker is unbound): a transcription or emit that left live
// behind the version it advanced head to.
func liveVsRoot(c *costPeer) string {
	d, ok := entryOf(c, c.head())
	if !ok {
		return ""
	}
	root, err := tree.CollectAllBindings(c.cs, d.Root, "")
	if err != nil {
		return " · root unreadable: " + err.Error()
	}
	live := c.files()
	var diff []string
	for k, v := range root {
		if types.IsDeletionMarker(v) {
			continue
		}
		if live[k] != v {
			diff = append(diff, fmt.Sprintf("%s (live %s, root %s)", k, short(live[k]), short(v)))
		}
	}
	for k, v := range live {
		if r, ok := root[k]; !ok || types.IsDeletionMarker(r) {
			diff = append(diff, fmt.Sprintf("%s (live %s, root unbound)", k, short(v)))
		}
	}
	sort.Strings(diff)
	if len(diff) == 0 {
		return ""
	}
	return " · LIVE≠ROOT " + strings.Join(diff, "; ")
}

// ancestor reports whether a is head or an ancestor of it, in cs.
func ancestor(c *costPeer, a, head hash.Hash) bool {
	if a.IsZero() || head.IsZero() {
		return false
	}
	seen := map[hash.Hash]bool{}
	stack := []hash.Hash{head}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if v == a {
			return true
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		e, ok := c.cs.Get(v)
		if !ok {
			continue
		}
		d, err := types.RevisionEntryDataFromEntity(e)
		if err != nil {
			continue
		}
		stack = append(stack, d.Parents...)
	}
	return false
}

// writingVersion is the version at peer c that made the recorded write or
// delete o: one parent, binding o's entity (or the marker) at o's path where
// the parent binds something else. Zero when none is under c's head.
func writingVersion(c *costPeer, o *Write) hash.Hash {
	at := func(v hash.Hash) (hash.Hash, bool) {
		d, ok := entryOf(c, v)
		if !ok {
			return hash.Hash{}, false
		}
		h, _, err := tree.TrieGet(c.cs, d.Root, o.Path)
		return h, err == nil
	}
	seen := map[hash.Hash]bool{}
	stack := []hash.Hash{c.head()}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if v.IsZero() || seen[v] {
			continue
		}
		seen[v] = true
		d, ok := entryOf(c, v)
		if !ok {
			continue
		}
		if len(d.Parents) == 1 && !d.Derived {
			if h, ok := at(v); ok && h == o.Hash {
				if ph, ok := at(d.Parents[0]); ok && ph != o.Hash {
					return v
				}
			}
		}
		stack = append(stack, d.Parents...)
	}
	return hash.Hash{}
}

// resolvedBy reports whether wr is superseded at peer c by a later write to
// its path that descends from it (per-file §2.2): a put or a delete the
// harness itself recorded, made at a peer holding wr in its history. A write
// the live tree made without the harness (an auto-version of what a merge
// left) never supersedes, so a transcription that drops a write is still a
// K5. The answer names the superseding write.
func (w *world) resolvedBy(c *costPeer, wr *Write) (string, bool) {
	vw := writingVersion(w.peers[wr.Peer], wr)
	if vw.IsZero() {
		return "", false
	}
	for _, list := range [][]*Write{w.writes, w.deletes} {
		for _, o := range list {
			if o == wr || o.Path != wr.Path {
				continue
			}
			vo := writingVersion(w.peers[o.Peer], o)
			if vo.IsZero() || vo == vw {
				continue
			}
			if ancestor(c, vw, vo) || ancestor(w.peers[o.Peer], vw, vo) {
				what := "write"
				if types.IsDeletionMarker(o.Hash) {
					what = "delete"
				}
				return fmt.Sprintf("p%d's round-%d %s", o.Peer, o.Round, what), true
			}
		}
	}
	return "", false
}

// lostErrors counts the lost-error markers every peer bound (an error a
// dispatch had no caller to hand to), and names their codes.
func lostErrors(peers []*costPeer) (int, string) {
	n := 0
	codes := map[string]int{}
	for _, c := range peers {
		// The continuation binds its markers peer-relative; either form is
		// read, so a marker is never missed by its spelling.
		seen := map[string]bool{}
		for _, pre := range []string{"system/runtime/chain-errors/lost/", "/" + string(c.p.PeerID()) + "/system/runtime/chain-errors/lost/"} {
			for _, e := range c.li.List(pre) {
				if seen[e.Path] {
					continue
				}
				seen[e.Path] = true
				n++
				parts := strings.Split(strings.TrimPrefix(e.Path, pre), "/")
				code := "?"
				if len(parts) >= 3 {
					code = parts[2]
				}
				codes[code]++
			}
		}
	}
	var out []string
	for k, v := range codes {
		out = append(out, fmt.Sprintf("%s ×%d", k, v))
	}
	sort.Strings(out)
	return n, strings.Join(out, ", ")
}

// under reports whether every version in a's cover is head or an ancestor
// of head in c's store. a's cover is read at the writer, which minted a: a
// derived version's parents are its cover (per-file §10.4), any other
// version is its own. A derived a that its writer replaced before any peer
// fetched it is held nowhere else, and is placed by its cover all the same.
// A cover member the walk cannot read is reported in why, never read as
// absent.
func under(writer, c *costPeer, a, head hash.Hash) (bool, string) {
	cover := []hash.Hash{a}
	if d, ok := entryOf(writer, a); !ok {
		return false, fmt.Sprintf("%x not held at its writer", a.Bytes()[1:5])
	} else if d.Derived && len(d.Parents) > 0 {
		cover = d.Parents
	}
	for _, m := range cover {
		if !ancestor(c, m, head) {
			if _, ok := entryOf(c, m); !ok {
				return false, fmt.Sprintf("%x, under %x, not held", m.Bytes()[1:5], a.Bytes()[1:5])
			}
			return false, fmt.Sprintf("%x, under %x, is no ancestor of the head", m.Bytes()[1:5], a.Bytes()[1:5])
		}
	}
	return true, ""
}

// entryOf is the version entry for v in c's store.
func entryOf(c *costPeer, v hash.Hash) (types.RevisionEntryData, bool) {
	e, ok := c.cs.Get(v)
	if !ok {
		return types.RevisionEntryData{}, false
	}
	d, err := types.RevisionEntryDataFromEntity(e)
	return d, err == nil
}

func rootOf(c *costPeer, v hash.Hash) hash.Hash {
	d, _ := entryOf(c, v)
	return d.Root
}

// isCrossLink: a version with parents whose every parent has its root (a
// cross-link, FOLLOWING Am. 10 §21.3). Every other version is a content
// version: a write, a merge of two different roots, a first version.
func isCrossLink(c *costPeer, d types.RevisionEntryData) bool {
	if len(d.Parents) == 0 {
		return false
	}
	for _, p := range d.Parents {
		if pd, ok := entryOf(c, p); !ok || pd.Root != d.Root {
			return false
		}
	}
	return true
}

// crossLinksMinted counts, per peer, the cross-links at its head's root
// that it held first of all the peers.
func crossLinksMinted(peers []*costPeer) []int {
	out := make([]int, len(peers))
	for i, c := range peers {
		root := rootOf(c, c.head())
		for _, v := range c.cs.heldVersions() {
			d, ok := entryOf(c, v)
			if !ok || d.Root != root || !isCrossLink(c, d) {
				continue
			}
			mine, _ := c.cs.heldSince(v)
			first := true
			for j, o := range peers {
				if j == i {
					continue
				}
				if at, ok := o.cs.heldSince(v); ok && (at.Before(mine) || (at.Equal(mine) && j < i)) {
					first = false
					break
				}
			}
			if first {
				out[i]++
			}
		}
	}
	return out
}

// contentUnder counts the content versions in head's ancestry, head included.
func contentUnder(c *costPeer, head hash.Hash) int {
	seen := map[hash.Hash]bool{}
	stack := []hash.Hash{head}
	n := 0
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if v.IsZero() || seen[v] {
			continue
		}
		seen[v] = true
		d, ok := entryOf(c, v)
		if !ok {
			continue
		}
		if !isCrossLink(c, d) {
			n++
		}
		stack = append(stack, d.Parents...)
	}
	return n
}

// namedInOwnConflict: c records an open conflict at wr's path whose local
// or remote is wr's entity (§24.5). Conflict entities are peer-local, so
// only c's own record counts: one held by another peer is not shown here.
func namedInOwnConflict(c *costPeer, wr Write) bool {
	if perFileBase() {
		rec, ok := c.records()[wr.Path]
		return ok && rec.Names(wr.Hash)
	}
	cf, ok := c.conflicts()[wr.Path]
	return ok && (cf.Local == wr.Hash || cf.Remote == wr.Hash)
}

// namedInOwnChain: wr's entity is named by a conflict c superseded at wr's
// path, and not by the one open there. Reported, never counted: §24.5's K5
// reads the open record.
func namedInOwnChain(c *costPeer, wr Write) bool {
	chain := c.conflictChain(wr.Path)
	for i, cf := range chain {
		if i > 0 && (cf.Local == wr.Hash || cf.Remote == wr.Hash) {
			return true
		}
	}
	return false
}

// logConflicts reports, per peer, each conflict that peer records open, how
// many writes K5 counted held only through it (§24.5), and for each write
// K5 finds lost there, whether a conflict the peer superseded still names it.
func (w *world) logConflicts() {
	if perFileBase() {
		w.logRecords()
		return
	}
	reach := w.s.Graph.reach()
	for y, c := range w.peers {
		cfs := c.conflicts()
		viaConflict := 0
		for _, wr := range w.writes {
			if !wr.Superseded && !holds(c, wr.Hash) && namedInOwnConflict(c, *wr) {
				viaConflict++
			}
			if wr.Superseded || !reach[wr.Peer][y] || holds(c, wr.Hash) || namedInOwnConflict(c, *wr) {
				continue
			}
			where := "in no conflict record at this peer, open or superseded"
			if namedInOwnChain(c, *wr) {
				where = "only in a conflict this peer superseded"
			}
			w.t.Logf("K5: p%d's round-%d write at %s (%s) is, at p%d, %s (chain of %d)", wr.Peer, wr.Round, wr.Path, short(wr.Hash), y, where, len(c.conflictChain(wr.Path)))
		}
		paths := make([]string, 0, len(cfs))
		for p := range cfs {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
			cf := cfs[p]
			w.t.Logf("K5: p%d records an open conflict at %s (local %s, remote %s)", y, p, short(cf.Local), short(cf.Remote))
		}
		w.t.Logf("K5: p%d, %d open conflict(s), %d write(s) held only in its own conflict record", y, len(cfs), viaConflict)
	}
}

func short(h hash.Hash) string {
	if h.IsZero() {
		return "absent"
	}
	return fmt.Sprintf("%x", h.Bytes()[1:5])
}

func holds(c *costPeer, h hash.Hash) bool {
	for _, v := range c.files() {
		if v == h {
			return true
		}
	}
	return false
}

// oneHeadWithin polls until every component of g names one head, up to
// limit, and reports how long that took.
func (w *world) oneHeadWithin(g Graph, limit time.Duration) (time.Duration, bool) {
	start := time.Now()
	for {
		one := true
		for _, comp := range g.components() {
			h0 := w.peers[comp[0]].head()
			for _, y := range comp[1:] {
				if w.peers[y].head() != h0 {
					one = false
				}
			}
		}
		if one {
			return time.Since(start), true
		}
		if time.Since(start) > limit {
			return limit, false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

const (
	tLate   = 30 * time.Second
	tSettle = 60 * time.Second
	tStill  = 1500 * time.Millisecond
	tQuiet  = 2 * time.Second
)

// run runs s once under seed.
func runScenario(t *testing.T, s Scenario, seed int64) Result {
	start := time.Now()
	w := &world{t: t, s: s, rng: rand.New(rand.NewSource(seed)), active: map[[2]int]*Follow{},
		offline: map[int]bool{}, joined: map[int]bool{}}
	res := Result{S: s, Seed: seed, Mutation: mutation(), Claims: map[string]string{}, OnsetRound: -1}
	if fetchCountReport != nil {
		fetchCountReport() // the counts are process-wide: start this run's at zero
	}
	for i := 0; i < s.Graph.N; i++ {
		w.peers = append(w.peers, newCostPeer(t, fmt.Sprintf("p%d", i)))
	}
	for _, a := range w.peers {
		for _, b := range w.peers {
			if a != b {
				if err := a.p.RegisterRemote(b.p.PeerID(), b.p.Addr().String()); err != nil {
					t.Fatal(err)
				}
			}
		}
		a.autoVersion(t)
	}
	t.Cleanup(func() {
		for e := range w.active {
			w.stopEdge(e)
		}
	})
	for _, e := range w.wired() {
		w.startEdge(e)
	}
	if perFileBase() {
		w.setRule()
	}
	v0 := w.versions()
	for r := 0; r < s.Rounds; r++ {
		for _, ev := range s.Events[r] {
			w.apply(ev)
		}
		if s.Churn && r > 0 {
			p := w.rng.Intn(s.Graph.N)
			if w.offline[p] {
				w.apply(Event{Kind: "online", X: p})
			} else {
				w.apply(Event{Kind: "offline", X: p})
			}
		}
		w.round(r)
		if s.Onset {
			if _, still := w.still(tStill/2, 10*time.Second); !still {
				res.OnsetRound = r
				break
			}
		} else if s.Settle {
			w.still(tStill/2, tSettle)
		}
	}
	// Everything back: every peer online, every cut edge restored, every
	// late peer joined; the end state is the graph's.
	for _, ev := range s.Events[s.Rounds] {
		w.apply(ev)
	}
	for p := range w.offline {
		w.apply(Event{Kind: "online", X: p})
	}
	for _, e := range w.wired() {
		w.startEdge(e)
	}
	vLast := w.versions()
	settle, ok := w.still(tStill, tSettle)
	res.SettleDur = settle
	if !ok {
		res.Note = fmt.Sprintf("heads still moving after %s", tSettle)
	}
	// K7: quiet.
	vSettled := w.versions()
	time.Sleep(tQuiet)
	vQuiet := w.versions()

	g := s.Graph
	reach := g.reach()
	res.Writes = len(w.writes)
	if s.Deletes {
		w.t.Logf("%s: %d deletes landed", s.ID, len(w.deletes))
	}
	res.Versions = make([]int, len(w.peers))
	res.After = make([]int, len(w.peers))
	for i, p := range w.peers {
		res.Versions[i] = vQuiet[i] - v0[i]
		res.After[i] = vQuiet[i] - vLast[i]
		res.Bytes += p.cs.heldBytes()
		for _, n := range p.cs.snapshot() {
			res.Entities += n
		}
	}
	fail := func(k, why string) {
		if _, done := res.Claims[k]; !done {
			res.Claims[k] = "FAIL: " + why
		}
	}
	w.supersededFromHistory()
	if s.Strategy == "manual" || perFileBase() {
		w.logConflicts()
	}
	defer func() {
		if w.resolved > 0 {
			w.t.Logf("K5: %d (write, peer) pairs superseded by a later recorded write that descends from them, where the parent's binding read alone would have counted them lost", w.resolved)
		}
	}()
	for _, k := range s.Checks {
		switch k {
		case "K1", "K5":
			for _, wr := range w.writes {
				if k == "K1" && !wr.Disjoint {
					continue // K1 on the disjoint writes; K5 on every write
				}
				if wr.Superseded {
					continue
				}
				for y, c := range w.peers {
					if reach[wr.Peer][y] && !holds(c, wr.Hash) && !(k == "K5" && namedInOwnConflict(c, *wr)) {
						if k == "K5" && perFileBase() {
							if by, ok := w.resolvedBy(c, wr); ok {
								// per-file §2.2: a write leaves the display
								// when a later write to its path descends
								// from it. Logged and counted, never silent.
								w.resolved++
								w.t.Logf("K5: p%d's round-%d write at %s is, at p%d, superseded by %s, which descends from it (a resolution)", wr.Peer, wr.Round, wr.Path, y, by)
								continue
							}
						}
						fail(k, fmt.Sprintf("p%d does not hold p%d's round-%d write at %s (%x, after %x)", y, wr.Peer, wr.Round, wr.Path, wr.Hash.Bytes()[1:5], wr.After.Bytes()[1:5]))
						w.traceLost(y, wr)
					}
				}
			}
		case "K2":
			// A hash some peer reaching y also wrote (the same edit made
			// apart) is y's by that road, not this write's.
			reachedBy := func(h hash.Hash, y int) bool {
				for _, o := range w.writes {
					if o.Hash == h && reach[o.Peer][y] {
						return true
					}
				}
				return false
			}
			for _, wr := range w.writes {
				for y, c := range w.peers {
					if !reach[wr.Peer][y] && !reachedBy(wr.Hash, y) && (holds(c, wr.Hash) || ancestor(c, wr.After, c.head())) {
						fail(k, fmt.Sprintf("p%d holds p%d's round-%d write, and p%d does not reach it", y, wr.Peer, wr.Round, wr.Peer))
					}
				}
			}
		case "K3":
			comps := g.components()
			if len(comps) == 0 {
				fail(k, "the graph has no component of two or more peers: a check that reads nothing")
			}
			for _, comp := range comps {
				h0, f0 := w.peers[comp[0]].head(), describe(w.peers[comp[0]].files())
				for _, y := range comp[1:] {
					if w.peers[y].head() != h0 {
						fail(k, fmt.Sprintf("p%d and p%d, one component, name two heads", comp[0], y))
					} else if describe(w.peers[y].files()) != f0 {
						fail(k, fmt.Sprintf("p%d and p%d name one head and hold different files", comp[0], y))
					}
				}
			}
		case "K4":
			// After is the writer's head read after the put, which a merge
			// landing in between makes a derived version; a derived version
			// is no ancestor of the one that replaces it, so After is placed
			// by its cover (arch -17-a §2 lead 2; per-file §12.4): every
			// version under it is an ancestor of the head. How often the
			// plain-ancestry reading would have been a false red is logged.
			derivedAfter, byAncestryOnly := 0, 0
			for _, wr := range w.writes {
				for y, c := range w.peers {
					if !reach[wr.Peer][y] {
						continue
					}
					ok, why := under(w.peers[wr.Peer], c, wr.After, c.head())
					if !ok {
						fail(k, fmt.Sprintf("p%d's version after its round-%d write is not under p%d's head (%s)", wr.Peer, wr.Round, y, why))
					}
					if d, held := entryOf(w.peers[wr.Peer], wr.After); held && d.Derived {
						derivedAfter++
						if ok && !ancestor(c, wr.After, c.head()) {
							byAncestryOnly++
						}
					}
				}
			}
			w.t.Logf("K4: %d (write, peer) pairs placed a derived After; %d of them are no ancestor of the head, under it by cover only", derivedAfter, byAncestryOnly)
		case "K6":
			// Restated by arch -15-r §2: once every peer's heads have one
			// root, the cross-links each mints ≤ the content versions under
			// its head. A cross-link is attributed to the peer that held it
			// first: a version exists at its minter before any peer can
			// fetch it. (Two peers minting one cross-link apart is one mint
			// here, so the count can only be low by such coincidences.)
			oneRoot := true
			for _, comp := range g.components() {
				r0 := rootOf(w.peers[comp[0]], w.peers[comp[0]].head())
				for _, y := range comp[1:] {
					if rootOf(w.peers[y], w.peers[y].head()) != r0 {
						oneRoot = false
					}
				}
			}
			if !oneRoot {
				fail(k, "not reached: the heads of one component never had one root (K3)")
				break
			}
			minted := crossLinksMinted(w.peers)
			for i, c := range w.peers {
				content := contentUnder(c, c.head())
				res.K6 = append(res.K6, [2]int{minted[i], content})
				if minted[i] > content {
					fail(k, fmt.Sprintf("p%d minted %d cross-links at its root, more than the %d content versions under its head", i, minted[i], content))
				}
			}
		case "K7":
			if !ok {
				fail(k, res.Note)
			}
			for i := range w.peers {
				if vQuiet[i] != vSettled[i] {
					fail(k, fmt.Sprintf("p%d minted %d versions in %s after settling", i, vQuiet[i]-vSettled[i], tQuiet))
				}
			}
		default:
			t.Fatalf("unknown claim %q", k)
		}
		if _, done := res.Claims[k]; !done {
			res.Claims[k] = "pass"
		}
	}
	if len(w.writes) == 0 {
		res.Claims["writes"] = "FAIL: the run wrote nothing, so every claim read nothing"
	}
	// No operation failed with no caller to tell: every error a follow's
	// dispatch had nobody to hand to is bound as a lost-error marker, and
	// none is expected. 440 pulls a run refused their own head (404
	// version_not_found) and were retried silently, while every claim
	// passed (go -17-a, admission at a moved reference).
	if n, codes := lostErrors(w.peers); n > 0 {
		res.Claims["silent"] = fmt.Sprintf("FAIL: %d operations failed with no caller to tell (%s)", n, codes)
	}
	if !ok || strings.HasPrefix(res.Claims["K3"], "FAIL") {
		res.Heads = w.heads()
		for y, c := range w.peers {
			if strings.Contains(liveVsRoot(c), ".conflicts/") {
				for p := range c.files() {
					if strings.HasPrefix(p, ".conflicts/") {
						w.traceLost(y, &Write{Path: p})
					}
				}
			}
		}
	}
	// A red K3 is LATE or NEVER, and the two are different findings: on
	// 2026-12-16 three "split" S5/5 runs were five peers reaching one head
	// seconds after the stillness window, behind merges stalled for up to
	// 23 s. Keep watching for tLate and say which. The claim stays FAIL.
	if strings.HasPrefix(res.Claims["K3"], "FAIL") {
		if after, one := w.oneHeadWithin(g, tLate); one {
			res.Claims["K3"] += fmt.Sprintf(" (late: one head %s after the verdict)", after.Round(10*time.Millisecond))
		} else {
			res.Claims["K3"] += fmt.Sprintf(" (never: still two heads %s after the verdict)", tLate)
		}
	}
	res.Elapsed = time.Since(start)
	if fetchCountReport != nil {
		t.Logf("fetch: %s", fetchCountReport())
	}
	return res
}

// harnessDigest is the sha256 of this package's test sources: what a
// report's numbers were measured with. Taken once, at the first ask (the
// start of a run), so an edit made while a run is going is not reported as
// the source it ran.
func harnessDigest() string {
	digestOnce.Do(func() { digest = readHarnessDigest() })
	return digest
}

var (
	digestOnce sync.Once
	digest     string
)

func readHarnessDigest() string {
	dir, err := os.Getwd() // the package directory under test; see revisionDir
	if err != nil {
		return "unreadable: " + err.Error()
	}
	names, _ := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if len(names) == 0 {
		return "unreadable: no harness sources in " + dir
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			return "unreadable: " + err.Error()
		}
		fmt.Fprintf(h, "%s\x00%d\x00", filepath.Base(n), len(b))
		h.Write(b)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func (r Result) row() string {
	var cs []string
	for _, k := range r.S.Checks {
		v := r.Claims[k]
		if v == "pass" {
			cs = append(cs, k+" ✓")
		} else {
			cs = append(cs, k+" ✗")
		}
	}
	if v, ok := r.Claims["writes"]; ok {
		cs = append(cs, v)
	}
	if _, ok := r.Claims["silent"]; ok {
		cs = append(cs, "silent ✗")
	}
	minted, after := 0, 0
	for i := range r.Versions {
		minted += r.Versions[i]
		after += r.After[i]
	}
	perWrite := func(n int) string {
		if r.Writes == 0 {
			return "—"
		}
		return strconv.FormatFloat(float64(n)/float64(r.Writes), 'f', 1, 64)
	}
	onset := "—"
	if r.S.Onset {
		onset = "none"
		if r.OnsetRound >= 0 {
			onset = fmt.Sprintf("round %d", r.OnsetRound)
		}
	}
	// K6: the peer that minted the most cross-links at its root, against
	// the content versions under its head.
	k6 := "—"
	if len(r.K6) > 0 {
		best := r.K6[0]
		for _, c := range r.K6[1:] {
			if c[0] > best[0] {
				best = c
			}
		}
		k6 = fmt.Sprintf("%d/%d", best[0], best[1])
	}
	return fmt.Sprintf("| %s | %s | %d | %s | %s | %d | %s | %s | %s | %d | %s | %s | %s | %s |",
		r.S.ID, r.Mutation, r.Seed, strings.Join(cs, " "), workload(r.S), r.Writes,
		perWrite(minted), perWrite(r.Bytes), perWrite(r.Entities), after, k6,
		r.SettleDur.Round(10*time.Millisecond), onset, r.Elapsed.Round(100*time.Millisecond))
}

func workload(s Scenario) string {
	w := fmt.Sprintf("%d×%d %s", s.Rounds, s.PerRound, s.Overlap)
	if s.Burst {
		w += " burst"
	}
	if s.Settle {
		w += " settled"
	}
	if s.Churn {
		w += " churn"
	}
	return w
}

const reportHeader = "| id | mutation | seed | claims | workload | writes | M1 versions/write | M1 bytes/write | M1 entities/write | minted after last write | K6 cross-links minted / content under head | M2 settle | M3 onset | elapsed |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"

// report holds every result of a test binary's run, written at the end.
var report struct {
	mu   sync.Mutex
	rows []Result
}

func record(t *testing.T, r Result) {
	report.mu.Lock()
	report.rows = append(report.rows, r)
	report.mu.Unlock()
	t.Logf("%s\n%s", reportHeader, r.row())
	for _, k := range r.S.Checks {
		if v := r.Claims[k]; v != "pass" {
			t.Logf("%s %s: %s", r.S.ID, k, v)
		}
	}
	if r.Note != "" {
		t.Logf("%s: %s", r.S.ID, r.Note)
	}
	for _, h := range r.Heads {
		t.Logf("%s %s", r.S.ID, h)
	}
}

func writeReport(t *testing.T) {
	path := os.Getenv("MANY_PEER_REPORT")
	report.mu.Lock()
	defer report.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "# Many-peer scenario set, phase 1: report\n\nharness %s · %s · GOMAXPROCS %d\n\nbuild: %s\n\n", harnessDigest(), runtime.Version(), runtime.GOMAXPROCS(0), takeBuildStamp())
	fmt.Fprintf(&b, "Per-edge latency and jitter are not injected in phase 1 (loopback TCP); messages sent are not counted. A skip is a failure.\n\n")
	seen := map[string]bool{}
	for _, r := range report.rows {
		if !seen[r.S.ID] {
			seen[r.S.ID] = true
			fmt.Fprintf(&b, "- **%s** %s: %s\n", r.S.ID, r.S.Title, r.S.Graph)
		}
	}
	fmt.Fprintf(&b, "\n%s\n", reportHeader)
	reds := map[string][2]int{}
	for _, r := range report.rows {
		fmt.Fprintln(&b, r.row())
		k := r.S.ID + " under " + r.Mutation
		c := reds[k]
		c[1]++
		if r.red() {
			c[0]++
		}
		reds[k] = c
	}
	var keys []string
	for k := range reds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintf(&b, "\n## Red rates\n\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "- %s: red %d/%d\n", k, reds[k][0], reds[k][1])
	}
	fmt.Fprintf(&b, "\n## Reds\n\n")
	for _, r := range report.rows {
		for _, k := range r.S.Checks {
			if v := r.Claims[k]; v != "pass" {
				fmt.Fprintf(&b, "- %s seed %d under %s, %s: %s\n", r.S.ID, r.Seed, r.Mutation, k, v)
			}
		}
		for _, k := range []string{"writes", "silent"} {
			if v, ok := r.Claims[k]; ok {
				fmt.Fprintf(&b, "- %s seed %d, %s: %s\n", r.S.ID, r.Seed, k, v)
			}
		}
	}
	if path == "" {
		t.Log(b.String())
		return
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Errorf("write the report: %v", err)
	}
	t.Logf("report written to %s", path)
}

// traceLost logs every change peer y's sync hooks saw at a lost write's path
// (A-16c-1): the value replaced, the value bound and the operation, with the
// lost write marked, so the change that took it off the path is named.
func (w *world) traceLost(y int, wr *Write) {
	short := func(h hash.Hash) string {
		switch {
		case h.IsZero():
			return "--------"
		case h == wr.Hash:
			return "LOST    "
		}
		return fmt.Sprintf("%x", h.Bytes()[1:5])
	}
	evs := w.peers[y].trace.at(wr.Path)
	w.t.Logf("K5 trace: p%d at %s, %d changes (LOST = p%d's round-%d write %x):", y, wr.Path, len(evs), wr.Peer, wr.Round, wr.Hash.Bytes()[1:5])
	for i, e := range evs {
		w.t.Logf("  %3d %s %s -> %s  %s", i, e.at.Format("15:04:05.000000"), short(e.prev), short(e.next), e.op)
	}
	// arch -17-a §2 lead 3: the history the merge read, so a lost write is
	// traced from the log, never re-run for.
	for _, z := range []int{y, wr.Peer} {
		c := w.peers[z]
		w.t.Logf("K5 history: p%d at %s under its head %x (W writing, D derived; F frontier and B per-path base under a merge's parents):", z, wr.Path, c.head().Bytes()[1:5])
		for _, l := range revision.PathHistory(c.cs, c.head(), wr.Path) {
			w.t.Logf("    %s", l)
		}
		if z == wr.Peer {
			break
		}
	}
}

// supersededFromHistory marks every write a later put overwrote, read from
// the put's own version: the binding at its path in that version's parent.
// put's read of the path before writing races a merge landing between the
// read and the write; what the write replaced is then a write it never saw,
// and K5 would count it lost. Each case the read missed is logged.
func (w *world) supersededFromHistory() {
	mark := func(why, path string, prev hash.Hash) {
		for _, o := range w.writes {
			if o.Path == path && o.Hash == prev && !o.Superseded {
				o.Superseded = true
				w.t.Logf("K5: %s replaced p%d's round-%d write at %s", why, o.Peer, o.Round, path)
			}
		}
	}
	// Every delete binds the one marker hash, so a delete is not found by its
	// hash: each one-parent version under the deleter's head that binds the
	// marker where its parent did not is one of its deletes.
	done := map[string]bool{}
	for _, d := range w.deletes {
		key := fmt.Sprintf("%d %s", d.Peer, d.Path)
		if done[key] {
			continue
		}
		done[key] = true
		for _, prev := range deletedBy(w.peers[d.Peer], d.Path) {
			mark(fmt.Sprintf("a delete at p%d", d.Peer), d.Path, prev)
		}
	}
	for _, wr := range w.writes {
		c := w.peers[wr.Peer]
		prev, ok := overwrittenBy(c, wr)
		if !ok {
			// The read before the put is all K5 has for this write.
			w.t.Logf("K5: no version of p%d's round-%d put at %s under its head; supersession read before the put only", wr.Peer, wr.Round, wr.Path)
			continue
		}
		if prev.IsZero() || prev == wr.Hash {
			continue
		}
		mark(fmt.Sprintf("p%d's round-%d put, which its read before the put did not see,", wr.Peer, wr.Round), wr.Path, prev)
	}
}

// deletedBy is every entity a delete at path replaced in c's history: the
// binding in the parent of each one-parent version that binds the deletion
// marker there where its parent does not.
func deletedBy(c *costPeer, path string) []hash.Hash {
	marker := types.CanonicalDeletionMarkerHash()
	at := func(v hash.Hash) hash.Hash {
		d, ok := entryOf(c, v)
		if !ok {
			return hash.Hash{}
		}
		h, _, _ := tree.TrieGet(c.cs, d.Root, path)
		return h
	}
	var out []hash.Hash
	seen := map[hash.Hash]bool{}
	stack := []hash.Hash{c.head()}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if v.IsZero() || seen[v] {
			continue
		}
		seen[v] = true
		d, ok := entryOf(c, v)
		if !ok {
			continue
		}
		if len(d.Parents) == 1 && at(v) == marker {
			if prev := at(d.Parents[0]); prev != marker && !prev.IsZero() {
				out = append(out, prev)
			}
		}
		stack = append(stack, d.Parents...)
	}
	return out
}

// overwrittenBy is what wr's put replaced at its path: the binding there in
// the parent of the version that put made (one parent, binding wr there,
// the parent not; a first version replaced nothing). False when no such
// version is found under c's head.
func overwrittenBy(c *costPeer, wr *Write) (hash.Hash, bool) {
	at := func(v hash.Hash) (hash.Hash, bool) {
		d, ok := entryOf(c, v)
		if !ok {
			return hash.Hash{}, false
		}
		h, found, err := tree.TrieGet(c.cs, d.Root, wr.Path)
		if err != nil {
			return hash.Hash{}, false
		}
		if !found {
			return hash.Hash{}, true
		}
		return h, true
	}
	seen := map[hash.Hash]bool{}
	stack := []hash.Hash{c.head()}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if v.IsZero() || seen[v] {
			continue
		}
		seen[v] = true
		d, ok := entryOf(c, v)
		if !ok {
			continue
		}
		if len(d.Parents) == 0 {
			if h, ok := at(v); ok && h == wr.Hash {
				return hash.Hash{}, true // a first version: it replaced nothing
			}
		}
		if len(d.Parents) == 1 {
			if h, ok := at(v); ok && h == wr.Hash {
				if ph, ok := at(d.Parents[0]); ok && ph != wr.Hash {
					return ph, true
				}
			}
		}
		stack = append(stack, d.Parents...)
	}
	return hash.Hash{}, false
}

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
	"go.entitychurch.org/entity-core-go/core/types"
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
	mut     string
}

func harnessMutation() string { return os.Getenv("MANY_PEER_HARNESS_MUTATION") }

// mutation is what this run is under: a code mutation's build tag, a
// wiring mutation, or "none".
func mutation() string {
	var m []string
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
	f, err := Start(context.Background(), y.p, Spec{
		Name:               fmt.Sprintf("f-%s-%d", x.name, w.gen),
		Prefix:             folder,
		Remote:             x.p.PeerID(),
		Strategy:           "keep-both",
		DeletionResolution: "preserve-on-conflict",
	})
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
		return fmt.Sprintf("shared/s%d.txt", i), fmt.Sprintf("seed %d round %d write %d at p%d", w.rng.Int63(), r, i, p)
	case SameEdit:
		return fmt.Sprintf("same/e%d.txt", i), fmt.Sprintf("round %d edit %d", r, i)
	default:
		return fmt.Sprintf("p%d/r%d-%d.txt", p, r, i), fmt.Sprintf("round %d write %d at p%d", r, i, p)
	}
}

func (w *world) put(p int, path, text string, round int) {
	m := w.peers[p]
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
		out = append(out, line+" · files "+describe(c.files()))
	}
	return out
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

func holds(c *costPeer, h hash.Hash) bool {
	for _, v := range c.files() {
		if v == h {
			return true
		}
	}
	return false
}

const (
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
					if reach[wr.Peer][y] && !holds(c, wr.Hash) {
						fail(k, fmt.Sprintf("p%d does not hold p%d's round-%d write at %s", y, wr.Peer, wr.Round, wr.Path))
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
			for _, wr := range w.writes {
				for y, c := range w.peers {
					if reach[wr.Peer][y] && !ancestor(c, wr.After, c.head()) {
						fail(k, fmt.Sprintf("p%d's version after its round-%d write is not an ancestor of p%d's head", wr.Peer, wr.Round, y))
					}
				}
			}
		case "K6":
			for i := range w.peers {
				if res.After[i] > res.Writes {
					fail(k, fmt.Sprintf("p%d minted %d versions after the last write, more than the %d written", i, res.After[i], res.Writes))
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
	if !ok || strings.HasPrefix(res.Claims["K3"], "FAIL") {
		res.Heads = w.heads()
	}
	res.Elapsed = time.Since(start)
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
	_, self, _, _ := runtime.Caller(0)
	dir := filepath.Dir(self)
	names, _ := filepath.Glob(filepath.Join(dir, "*_test.go"))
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
	return fmt.Sprintf("| %s | %s | %d | %s | %s | %d | %s | %s | %s | %d | %s | %s | %s |",
		r.S.ID, r.Mutation, r.Seed, strings.Join(cs, " "), workload(r.S), r.Writes,
		perWrite(minted), perWrite(r.Bytes), perWrite(r.Entities), after,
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

const reportHeader = "| id | mutation | seed | claims | workload | writes | M1 versions/write | M1 bytes/write | M1 entities/write | minted after last write | M2 settle | M3 onset | elapsed |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|"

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
	fmt.Fprintf(&b, "# Many-peer scenario set, phase 1: report\n\nharness %s · %s · GOMAXPROCS %d\n\n", harnessDigest(), runtime.Version(), runtime.GOMAXPROCS(0))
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
		if v, ok := r.Claims["writes"]; ok {
			fmt.Fprintf(&b, "- %s seed %d: %s\n", r.S.ID, r.Seed, v)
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

package follow

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Measurement for arch -13-n §3a item 2: REVISION alone under the case's
// burst. Numbers only; nothing here is a proposal. Gated, because it is a
// measurement, not a test:
//
//	LINK_COST=1 go test -run TestRevisionCost -v -timeout 60m ./ext/revision/follow/
//
// LINK_COST_FILES sets the work-tree file count (default 2000); the .git
// directory is 1500 objects plus four files beside them.

// countingStore counts every entity it holds for the first time, by type.
type countingStore struct {
	*store.MemoryContentStore
	mu     sync.Mutex
	byType map[string]int
	// bytes is the data bytes of every entity held for the first time.
	bytes int
	// versions is every system/revision/entry held, in the order first held,
	// and when each was first held.
	versions []hash.Hash
	firstAt  map[hash.Hash]time.Time
}

func newCountingStore() *countingStore {
	return &countingStore{MemoryContentStore: store.NewMemoryContentStore(), byType: map[string]int{}}
}

func (c *countingStore) Put(e entity.Entity) (hash.Hash, error) {
	if !c.MemoryContentStore.Has(e.ContentHash) {
		c.mu.Lock()
		c.byType[e.Type]++
		c.bytes += len(e.Data)
		if e.Type == types.TypeRevisionEntry {
			c.versions = append(c.versions, e.ContentHash)
			if c.firstAt == nil {
				c.firstAt = map[hash.Hash]time.Time{}
			}
			c.firstAt[e.ContentHash] = time.Now()
		}
		c.mu.Unlock()
	}
	return c.MemoryContentStore.Put(e)
}

func (c *countingStore) heldBytes() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bytes
}

func (c *countingStore) heldVersions() []hash.Hash {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]hash.Hash(nil), c.versions...)
}

// heldSince is when v was first held here; ok false if it never was.
func (c *countingStore) heldSince(v hash.Hash) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	at, ok := c.firstAt[v]
	return at, ok
}

func (c *countingStore) snapshot() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int, len(c.byType))
	for k, v := range c.byType {
		out[k] = v
	}
	return out
}

// costPeer is a mesh peer whose stores are measured.
type costPeer struct {
	*meshPeer
	cs *countingStore
	li *store.MemoryLocationIndex
}

func newCostPeer(t *testing.T, name string) *costPeer {
	cs, li := newCountingStore(), store.NewMemoryLocationIndex()
	return &costPeer{meshPeer: newMeshPeerOn(t, name, cs, li), cs: cs, li: li}
}

// sample is what a peer holds at one instant.
type sample struct {
	byType            map[string]int
	liTotal, liFolder int
	liRevision        int
	head              hash.Hash
}

func (c *costPeer) sample() sample {
	local := "/" + string(c.p.PeerID()) + "/"
	return sample{
		byType:     c.cs.snapshot(),
		liTotal:    c.li.LenPrefix(""),
		liFolder:   c.li.LenPrefix(local + folder),
		liRevision: c.li.LenPrefix(local + "system/revision/"),
		head:       c.head(),
	}
}

// delta is what was written between two samples: new entities by type, and
// the change in bindings.
func delta(before, after sample) string {
	var types []string
	total := 0
	for k, v := range after.byType {
		if d := v - before.byType[k]; d > 0 {
			types = append(types, fmt.Sprintf("%s %d", k, d))
			total += d
		}
	}
	sort.Strings(types)
	return fmt.Sprintf("entities +%d [%s]; bindings %+d (folder %+d, system/revision %+d)",
		total, strings.Join(types, ", "), after.liTotal-before.liTotal, after.liFolder-before.liFolder, after.liRevision-before.liRevision)
}

// workTree is the case: a .git directory and a work tree. Names are
// deterministic; contents carry a generation so a change is a new record.
func workTree(files int) []string {
	names := []string{".git/HEAD", ".git/config", ".git/index", ".git/refs/heads/master"}
	for i := 0; i < 1500; i++ {
		names = append(names, fmt.Sprintf(".git/objects/%02x/%038x", i%256, i))
	}
	for i := 0; i < files; i++ {
		names = append(names, fmt.Sprintf("src/d%02d/f%04d.txt", i/100, i))
	}
	return names
}

func linkCostFiles(t *testing.T) int {
	if v := os.Getenv("LINK_COST_FILES"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	return 2000
}

// TestRevisionCost_AutoVersionAndCommitOnce is arch -13-n §3a item 2,
// REVISION alone: the case's burst applied as tree writes to files/f1/ on one
// peer, one put per file as a watcher binds them. Peer a versions every
// write (auto_version); peer b versions nothing until one commit after each
// burst. No follow, no second prefix.
func TestRevisionCost_AutoVersionAndCommitOnce(t *testing.T) {
	if os.Getenv("LINK_COST") == "" {
		t.Skip("set LINK_COST=1 to run")
	}
	files := linkCostFiles(t)
	names := workTree(files)
	auto, once := newCostPeer(t, "auto"), newCostPeer(t, "once")
	local := func(m *costPeer) string { return "/" + string(m.p.PeerID()) + "/" }
	for _, m := range []*costPeer{auto, once} {
		var err error
		m.admin, m.adminSig, err = mintRoot(m.p, m.p.Identity().ContentHash, []types.GrantEntry{
			{Handlers: types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{local(m) + folder + "*"}},
				Operations: types.CapabilityScope{Include: []string{"get", "put"}}},
			{Handlers: types.CapabilityScope{Include: []string{"system/revision"}},
				Resources:  types.CapabilityScope{Include: []string{local(m) + folder, local(m) + folder + "*"}},
				Operations: types.CapabilityScope{Include: []string{"config", "status", "commit"}}},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	auto.autoVersion(t)
	off := false
	cfg, _ := types.RevisionConfigParamsData{Name: "folder", Action: "set",
		Config: &types.RevisionConfigData{Prefix: folder, AutoVersion: &off}}.ToEntity()
	if st, res := once.exec(t, "system/revision", "config", cfg, &types.ResourceTarget{Targets: []string{folder}}); st != 200 {
		t.Fatalf("config once: %d %s", st, errorCode(res))
	}
	commit := func(m *costPeer) (time.Duration, uint) {
		params, _ := types.RevisionCommitParamsData{Prefix: folder}.ToEntity()
		start := time.Now()
		st, _ := m.exec(t, "system/revision", "commit", params, &types.ResourceTarget{Targets: []string{folder}})
		return time.Since(start), st
	}
	limit := 20 * time.Minute
	phase := func(m *costPeer, label string, writes []string, gen int, remove bool) bool {
		t.Helper()
		s := m.sample()
		start := time.Now()
		for i, n := range writes {
			if remove {
				m.put(t, n, nil)
			} else {
				e := file(fmt.Sprintf("%s generation %d", n, gen))
				m.put(t, n, &e)
			}
			if (i+1)%500 == 0 {
				t.Logf("  [%s] %s: %d of %d after %s", m.name, label, i+1, len(writes), time.Since(start).Round(time.Millisecond))
			}
			if time.Since(start) > limit {
				t.Logf("[%s] %s: stopped at %d of %d writes after %s", m.name, label, i+1, len(writes), limit)
				t.Logf("  %s", delta(s, m.sample()))
				return false
			}
		}
		wrote := time.Since(start)
		line := fmt.Sprintf("[%s] %s: %d writes in %s", m.name, label, len(writes), wrote.Round(time.Millisecond))
		if m == once {
			took, st := commit(m)
			line += fmt.Sprintf("; one commit answered %d in %s", st, took.Round(time.Millisecond))
		}
		t.Logf("%s", line)
		t.Logf("  %s", delta(s, m.sample()))
		return true
	}
	changed := []string{".git/index", ".git/refs/heads/master"}
	for i := 0; i < 3; i++ {
		changed = append(changed, fmt.Sprintf(".git/objects/ff/%038x", 100000+i))
	}
	for i := 0; i < 300 && i < files; i++ {
		changed = append(changed, fmt.Sprintf("src/d%02d/f%04d.txt", i/100, i))
	}
	var vendor []string
	for i := 0; i < 200; i++ {
		vendor = append(vendor, fmt.Sprintf("vendor/lib/f%03d.txt", i))
	}
	for _, m := range []*costPeer{once, auto} {
		if !phase(m, fmt.Sprintf("P0 the case, %d files", len(names)), names, 0, false) {
			continue
		}
		phase(m, fmt.Sprintf("P1 %d changed", len(changed)), changed, 1, false)
		phase(m, "P2 a directory of 200 copied in", vendor, 0, false)
		phase(m, "P3 one deleted", []string{"src/d00/f0000.txt"}, 0, true)
		phase(m, "P4 the 200 copied in deleted", vendor, 0, true)
		t.Logf("[%s] end: %d entities held, %d bindings (%d under the folder, %d under system/revision)",
			m.name, m.cs.Len(), m.li.LenPrefix(""), m.li.LenPrefix(local(m)+folder), m.li.LenPrefix(local(m)+"system/revision/"))
	}
}

// TestRevisionCost_WhoRewritesTheTrieOnADelete is the trace behind the
// measurement above: one delete in a 3504-file folder, counted in three
// postures. Gated with LINK_COST=1.
func TestRevisionCost_WhoRewritesTheTrieOnADelete(t *testing.T) {
	if os.Getenv("LINK_COST") == "" {
		t.Skip("set LINK_COST=1 to run")
	}
	names := workTree(linkCostFiles(t))
	for _, posture := range []string{"no revision config", "auto_version off", "auto_version on"} {
		m := newCostPeer(t, strings.ReplaceAll(posture, " ", "-"))
		switch posture {
		case "auto_version on":
			m.autoVersion(t)
		case "auto_version off":
			off := false
			cfg, _ := types.RevisionConfigParamsData{Name: "folder", Action: "set",
				Config: &types.RevisionConfigData{Prefix: folder, AutoVersion: &off}}.ToEntity()
			if st, res := m.exec(t, "system/revision", "config", cfg, &types.ResourceTarget{Targets: []string{folder}}); st != 200 {
				t.Fatalf("config: %d %s", st, errorCode(res))
			}
		}
		for _, n := range names {
			e := file(n)
			m.put(t, n, &e)
		}
		time.Sleep(200 * time.Millisecond)
		s := m.sample()
		start := time.Now()
		m.put(t, "src/d00/f0000.txt", nil)
		time.Sleep(200 * time.Millisecond)
		t.Logf("%s: one delete in %s; %s", posture, time.Since(start).Round(time.Millisecond), delta(s, m.sample()))
		s = m.sample()
		e := file("a new file")
		m.put(t, "src/new.txt", &e)
		time.Sleep(200 * time.Millisecond)
		t.Logf("%s: one add; %s", posture, delta(s, m.sample()))
	}
}

package hostfilesystem

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// Measurement for arch -13-n §3a item 1: the root alone, the watcher's work
// for a burst. Numbers only; nothing here is a proposal. Gated, because it is
// a measurement, not a test:
//
//	MEASURE_BURST=1 go test -run TestBurstCost_TheRootAlone -v -timeout 30m ./ext/hostfilesystem/
//
// The root is a real directory under ~/.cache/scratch (not /tmp, which is
// tmpfs here), removed after.

type burstStore struct {
	*store.MemoryContentStore
	mu     sync.Mutex
	byType map[string]int
}

func (c *burstStore) Put(e entity.Entity) (hash.Hash, error) {
	if !c.MemoryContentStore.Has(e.ContentHash) {
		c.mu.Lock()
		c.byType[e.Type]++
		c.mu.Unlock()
	}
	return c.MemoryContentStore.Put(e)
}

func (c *burstStore) snapshot() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]int{}
	for k, v := range c.byType {
		out[k] = v
	}
	return out
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) count(sub string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Count(s.b.String(), sub)
}

func TestBurstCost_TheRootAlone(t *testing.T) {
	if os.Getenv("MEASURE_BURST") == "" {
		t.Skip("set MEASURE_BURST=1 to run")
	}
	home, _ := os.UserHomeDir()
	base := filepath.Join(home, ".cache", "scratch")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "hfs-burst-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	write := func(rel, text string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	body := func(rel string, gen int) string {
		return fmt.Sprintf("%s generation %d\n%s", rel, gen, strings.Repeat("x", 900))
	}
	var work []string
	for _, n := range []string{".git/HEAD", ".git/config", ".git/index", ".git/refs/heads/master"} {
		work = append(work, n)
	}
	for i := 0; i < 1500; i++ {
		work = append(work, fmt.Sprintf(".git/objects/%02x/%038x", i%256, i))
	}
	for i := 0; i < 2000; i++ {
		work = append(work, fmt.Sprintf("src/d%02d/f%04d.txt", i/100, i))
	}
	for _, n := range work {
		write(n, body(n, 0))
	}

	logs := &syncBuf{}
	cs := &burstStore{MemoryContentStore: store.NewMemoryContentStore(), byType: map[string]int{}}
	li := store.NewMemoryLocationIndex()
	h := testHandler(log.New(logs, "", 0))
	if err := h.AddRoot("r", RootConfigData{FilesystemRoot: dir}, cs, li); err != nil {
		t.Fatal(err)
	}
	filesOwnGrant(t, h, cs, li)
	t.Cleanup(func() { _ = h.Close() })

	// bound is the root as the tree holds it: relative path → content hash
	// of the file entry's blob.
	bound := func() map[string]hash.Hash {
		out := map[string]hash.Hash{}
		for _, e := range li.List("") {
			i := strings.Index(e.Path, "host/filesystem/r/")
			if i < 0 {
				continue
			}
			ent, ok := cs.Get(e.Hash)
			if !ok || ent.Type != TypeBundleFile {
				continue
			}
			d, err := BundleFileDataFromEntity(ent)
			if err != nil {
				continue
			}
			out[e.Path[i+len("host/filesystem/r/"):]] = d.Content
		}
		return out
	}
	// onDisk is what the root should hold: every regular file's canonical blob.
	onDisk := func() map[string]hash.Hash {
		out := map[string]hash.Hash{}
		_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
			if err != nil || info == nil || info.IsDir() || isModeProbe(p) {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			blob, _, err := content.BuildCanonical(b)
			if err != nil {
				return nil
			}
			rel, _ := filepath.Rel(dir, p)
			out[filepath.ToSlash(rel)] = blob.ContentHash
			return nil
		})
		return out
	}
	differ := func(want, got map[string]hash.Hash) int {
		n := 0
		for k, v := range want {
			if got[k] != v {
				n++
			}
		}
		for k := range got {
			if _, ok := want[k]; !ok {
				n++
			}
		}
		return n
	}
	type snap struct {
		byType   map[string]int
		bindings int
		logs     int
	}
	take := func() snap { return snap{cs.snapshot(), li.LenPrefix(""), logs.count("\n")} }
	report := func(label string, before snap, took time.Duration, matched bool, left int) {
		after := take()
		var types []string
		total := 0
		for k, v := range after.byType {
			if d := v - before.byType[k]; d > 0 {
				types = append(types, fmt.Sprintf("%s %d", k, d))
				total += d
			}
		}
		sort.Strings(types)
		t.Logf("%s: tree matched the disk after %s (matched %v, %d paths differ); entities +%d [%s]; bindings %+d (now %d); overflow reported %d times; watcher errors %d",
			label, took.Round(time.Millisecond), matched, left, total, strings.Join(types, ", "), after.bindings-before.bindings, after.bindings,
			logs.count("overflow"), logs.count("watcher error"))
	}
	settle := func(label string, before snap, start time.Time, limit time.Duration) {
		t.Helper()
		want := onDisk()
		for {
			left := differ(want, bound())
			if left == 0 {
				report(label, before, time.Since(start), true, 0)
				return
			}
			if time.Since(start) > limit {
				report(label, before, time.Since(start), false, left)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := take()
	start := time.Now()
	if err := h.StartWatching(ctx, "r", cs, li, hash.Hash{}); err != nil {
		t.Fatal(err)
	}
	t.Logf("P0 start: the initial scan of %d files returned after %s", len(work), time.Since(start).Round(time.Millisecond))
	settle(fmt.Sprintf("P0 the case (%d files, .git included), indexed at start", len(work)), s, start, 5*time.Minute)

	changed := []string{".git/index", ".git/refs/heads/master"}
	for i := 0; i < 3; i++ {
		changed = append(changed, fmt.Sprintf(".git/objects/ff/%038x", 100000+i))
	}
	for i := 0; i < 300; i++ {
		changed = append(changed, fmt.Sprintf("src/d%02d/f%04d.txt", i/100, i))
	}
	s, start = take(), time.Now()
	for _, n := range changed {
		write(n, body(n, 1))
	}
	t.Logf("P1 written to disk in %s", time.Since(start).Round(time.Millisecond))
	settle(fmt.Sprintf("P1 %d files changed at once", len(changed)), s, start, 5*time.Minute)

	s, start = take(), time.Now()
	for i := 0; i < 200; i++ {
		write(fmt.Sprintf("vendor/lib/f%03d.txt", i), body("vendor", i))
	}
	settle("P2 a directory of 200 files copied in", s, start, 5*time.Minute)

	s, start = take(), time.Now()
	if err := os.Remove(filepath.Join(dir, "src/d00/f0000.txt")); err != nil {
		t.Fatal(err)
	}
	settle("P3 one file deleted", s, start, 5*time.Minute)

	// P4 is beyond the case: a burst meant to overflow the kernel's queue
	// (max_queued_events), to see whether this watcher recovers (0.2 §10.2).
	s, start = take(), time.Now()
	for i := 0; i < 20000; i++ {
		write(fmt.Sprintf("burst/d%03d/f%05d.txt", i/200, i), body("burst", i))
	}
	t.Logf("P4 20000 files written to disk in %s", time.Since(start).Round(time.Millisecond))
	settle("P4 20000 files at once (an overflow probe, beyond the case)", s, start, 3*time.Minute)
}

// TestBurstDiag_ADirectoryCopiedIn repeats P2 ten times on a fresh root and
// names each path the tree never matches: missing, or bound to other bytes.
//
//	MEASURE_BURST=1 go test -run TestBurstDiag_ADirectoryCopiedIn -v ./ext/hostfilesystem/
func TestBurstDiag_ADirectoryCopiedIn(t *testing.T) {
	if os.Getenv("MEASURE_BURST") == "" {
		t.Skip("set MEASURE_BURST=1 to run")
	}
	home, _ := os.UserHomeDir()
	dir, err := os.MkdirTemp(filepath.Join(home, ".cache", "scratch"), "hfs-diag-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	logs := &syncBuf{}
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	h := testHandler(log.New(logs, "", 0))
	if err := h.AddRoot("r", RootConfigData{FilesystemRoot: dir}, cs, li); err != nil {
		t.Fatal(err)
	}
	filesOwnGrant(t, h, cs, li)
	t.Cleanup(func() { _ = h.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := h.StartWatching(ctx, "r", cs, li, hash.Hash{}); err != nil {
		t.Fatal(err)
	}
	lost := 0
	var lostPaths []string
	for round := 0; round < 10; round++ {
		want := map[string]hash.Hash{}
		for i := 0; i < 200; i++ {
			rel := fmt.Sprintf("copy%d/lib/f%03d.txt", round, i)
			b := []byte(fmt.Sprintf("%s\n%s", rel, strings.Repeat("x", 900)))
			p := filepath.Join(dir, rel)
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
			blob, _, _ := content.BuildCanonical(b)
			want[rel] = blob.ContentHash
		}
		time.Sleep(4 * time.Second)
		for rel, w := range want {
			hv, ok := li.Get(RootPrefix("r") + rel)
			if !ok {
				lost++
				lostPaths = append(lostPaths, rel)
				t.Logf("round %d: %s missing", round, rel)
				continue
			}
			ent, _ := cs.Get(hv)
			d, err := BundleFileDataFromEntity(ent)
			if err != nil || d.Content != w {
				lost++
				t.Logf("round %d: %s bound to other bytes", round, rel)
			}
		}
	}
	t.Logf("lost %d of 2000; watcher log lines: %d", lost, logs.count("\n"))
	all := func() string { logs.mu.Lock(); defer logs.mu.Unlock(); return logs.b.String() }()
	for _, rel := range lostPaths {
		for _, l := range strings.Split(all, "\n") {
			if strings.Contains(l, rel) || strings.Contains(l, "error") {
				t.Logf("log %s: %s", rel, l)
			}
		}
	}
}

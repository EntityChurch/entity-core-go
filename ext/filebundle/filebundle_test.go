package filebundle

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/ext/content"

	"github.com/fxamacker/cbor/v2"
)

// The T1 fixture (FILE-BUNDLE §9 T1): an executable file, a link, an empty
// directory, and a name with a decomposed character, plus two plain files.
// Defined as bytes so a second implementation can build the same entries.
const decomposed = "café.txt" // "e" + U+0301 COMBINING ACUTE ACCENT: NFD, never normalized (§2)

var t1Files = []struct {
	path       string
	body       string
	executable bool
}{
	{"README.md", "hello\n", false},
	{"bin/tool", "#!/bin/sh\necho tool\n", true},
	{"lib/libx.so.1", "x", false},
	{decomposed, "decomposed\n", false},
}

const t1LinkPath, t1LinkTarget = "lib/libx.so", "libx.so.1"
const t1EmptyDir = "empty"

// T1Name is the T1 fixture's bundle name at derivation 1. **Two implementations
// reach it**: go here, and core-rust's own entity_sdk_file_bundle::name_of over
// the same entries, run by go 2026-12-15 in a scratch crate against core-rust
// f71b9e7a read-only (go -15-d §2; rust's own G-13r-2 run is still asked). A
// moved value is a new derivation (§2.2), never a refactor.
const T1Name = "001222392f3df04b0656436a90f5feb5dba3ca704633a3f42b20f0e51c76843dc1"

// The same run's two other names, each rust's value: a one-file bundle of the
// bytes "x" with the flag set (§2.2's second case), and the empty bundle.
const (
	OneFileXExecutableName = "00f7161c6075a3bee7e09e1ae3fe97b85066248fd51b7a72f87339539585a874dc"
	EmptyBundleName        = "006a22fe736e2fc785166138fc5694b508f1df0c0db87746e9e89a62253ac94997"
)

// The vectors core-rust's name_of computed, reached by go's Name.
func TestT1_RustsVectors(t *testing.T) {
	if got := hexOf(mustName(t, Entries{"": File(blobOf(t, "x"), true)})); got != OneFileXExecutableName {
		t.Errorf("one file: go %s, rust %s", got, OneFileXExecutableName)
	}
	empty, err := EmptyName()
	if err != nil {
		t.Fatal(err)
	}
	if got := hexOf(empty); got != EmptyBundleName {
		t.Errorf("empty: go %s, rust %s", got, EmptyBundleName)
	}
}

func blobOf(t *testing.T, body string) hash.Hash {
	t.Helper()
	h, err := content.CanonicalBlobHashIn(Floor, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func t1Entries(t *testing.T) Entries {
	t.Helper()
	e := Entries{}
	for _, f := range t1Files {
		e[f.path] = File(blobOf(t, f.body), f.executable)
	}
	e[t1LinkPath] = Link([]byte(t1LinkTarget))
	e[t1EmptyDir] = Directory()
	return e
}

func writeT1(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range t1Files {
		p := filepath.Join(dir, filepath.FromSlash(f.path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o644)
		if f.executable {
			mode = 0o744
		}
		if err := os.WriteFile(p, []byte(f.body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // the umask does not decide the fixture
			t.Fatal(err)
		}
	}
	if err := os.Symlink(t1LinkTarget, filepath.Join(dir, filepath.FromSlash(t1LinkPath))); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, t1EmptyDir), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func mustName(t *testing.T, e Entries) hash.Hash {
	t.Helper()
	h, _, err := Name(e)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// T1: one fixture, as entries and as a directory read directly, one name;
// and that name is the pinned vector.
func TestT1_OneFixtureOneName(t *testing.T) {
	fromEntries := mustName(t, t1Entries(t))
	b, err := LiftDir(writeT1(t), store.NewMemoryContentStore())
	if err != nil {
		t.Fatal(err)
	}
	if b.Name != fromEntries {
		t.Fatalf("lifted %x, entries %x", b.Name.Bytes(), fromEntries.Bytes())
	}
	if !b.Lossless() {
		t.Fatalf("a probed, writable fixture lifts losslessly; report: %v", b.Report)
	}
	if got := hexOf(fromEntries); got != T1Name {
		t.Fatalf("T1's name moved: %s, pinned %s (a moved name is a new derivation, §2.2)", got, T1Name)
	}
	if _, ok := b.Entries[decomposed]; !ok {
		t.Fatalf("the decomposed name was normalized or dropped; entries: %v", keys(b.Entries))
	}
}

// T2: two bundles that differ only in one file's executable flag have two
// names, as bundles and as single files.
func TestT2_OneFlagTwoNames(t *testing.T) {
	a := t1Entries(t)
	b := t1Entries(t)
	f := b["README.md"]
	f.Executable = true
	b["README.md"] = f
	if mustName(t, a) == mustName(t, b) {
		t.Fatal("a flag moved no name")
	}
	one := Entries{"": File(blobOf(t, "x"), false)}
	two := Entries{"": File(blobOf(t, "x"), true)}
	if mustName(t, one) == mustName(t, two) {
		t.Fatal("a one-file bundle's flag moved no name")
	}
}

// §2.2's second case: a bundle that is one file is named by its entry's hash.
func TestSingleFileIsItsEntry(t *testing.T) {
	e := File(blobOf(t, "x"), true)
	ent, err := e.Entity(Floor)
	if err != nil {
		t.Fatal(err)
	}
	if got := mustName(t, Entries{"": e}); got != ent.ContentHash {
		t.Fatalf("a one-file bundle's name is its entry's hash")
	}
}

// The empty bundle is EXTENSION-TREE §3's empty-root node.
func TestEmptyBundleIsTheEmptyRoot(t *testing.T) {
	want, err := tree.BuildTrieFormat(store.NewMemoryContentStore(), nil, Floor)
	if err != nil {
		t.Fatal(err)
	}
	got, err := EmptyName()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatal("the empty bundle is not the empty-root node")
	}
}

// T3a: a directory entry with a binding below it is redundant and leaves the
// name as it is without it.
func TestT3a_RedundantDirectoryLeavesTheName(t *testing.T) {
	with := Entries{"d": Directory(), "d/g": File(blobOf(t, "g"), false)}
	without := Entries{"d/g": File(blobOf(t, "g"), false)}
	if mustName(t, with) != mustName(t, without) {
		t.Fatal("a redundant directory moved the name")
	}
	if _, ok := Bindings(with)["d"]; ok {
		t.Fatal("Bindings kept the redundant directory")
	}
}

// T3 / W3–W5: each refused, naming the path and the rule.
func TestT3_IllFormedSetsAreRefused(t *testing.T) {
	blob := blobOf(t, "x")
	cases := map[string]struct {
		e    Entries
		rule string
	}{
		"below a file":          {Entries{"a": File(blob, false), "a/y": File(blob, false)}, "W3"},
		"below a link":          {Entries{"a": Link([]byte("t")), "a/y": File(blob, false)}, "W3"},
		"directory at the root": {Entries{"": Directory()}, "W4"},
		"root file and more":    {Entries{"": File(blob, false), "b": File(blob, false)}, "W3"},
		"dot dot":               {Entries{"a/../../x": File(blob, false)}, "W5"}, // T23
		"dot":                   {Entries{"a/./b": File(blob, false)}, "W5"},
		"lone dot dot":          {Entries{"..": File(blob, false)}, "W5"},
		"empty segment":         {Entries{"a//b": File(blob, false)}, "W5"},
		"control byte":          {Entries{"a\x01b": File(blob, false)}, "W5"},
		"not UTF-8":             {Entries{"a\xffb": File(blob, false)}, "W5"},
	}
	for name, c := range cases {
		_, _, err := Name(c.e)
		var nb *NotABundleError
		if !errors.As(err, &nb) {
			t.Errorf("%s: want a refusal, got %v", name, err)
			continue
		}
		if !strings.Contains(err.Error(), c.rule) {
			t.Errorf("%s: the refusal does not name %s: %v", name, c.rule, err)
		}
	}
}

// W2: executable false, executable null and an extra key are refused; a text
// link target is refused; another type is refused (W1).
func TestW2_DecodeRefusesWhatTheTypeDoesNot(t *testing.T) {
	blob := blobOf(t, "x")
	mk := func(typ string, v any) entity.Entity {
		raw, err := ecf.Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		e, err := entity.NewEntityFormat(Floor, typ, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	bad := map[string]entity.Entity{
		"executable false": mk(TypeFile, map[string]any{"content": blob, "executable": false}),
		"executable null":  mk(TypeFile, map[string]any{"content": blob, "executable": nil}),
		"extra key":        mk(TypeFile, map[string]any{"content": blob, "size": 1}),
		"no content":       mk(TypeFile, map[string]any{}),
		"text target":      mk(TypeLink, map[string]any{"target": "libx.so.1"}),
		"directory field":  mk(TypeDirectory, map[string]any{"x": 1}),
		"another type":     mk("app/files/file", map[string]any{"content": blob}),
	}
	for name, e := range bad {
		if _, err := Decode(e); !errors.Is(err, ErrNotAnEntry) {
			t.Errorf("%s: decoded (%v)", name, err)
		}
	}
	for _, e := range []Entry{File(blob, true), File(blob, false), Link([]byte{0xff, 0}), Directory()} {
		ent, err := e.Entity(Floor)
		if err != nil {
			t.Fatal(err)
		}
		back, err := Decode(ent)
		if err != nil || !back.Equal(e) {
			t.Errorf("%s did not round-trip: %v", e.Kind, err)
		}
	}
}

// T4: a link's target is bytes, never followed; one pointing outside the
// bundle stays a link; a non-UTF-8 target round-trips through the entity.
func TestT4_LinkIsCarriedNeverFollowed(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("must not be read"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "out")); err != nil {
		t.Fatal(err)
	}
	ms := store.NewMemoryContentStore()
	b, err := LiftDir(dir, ms)
	if err != nil {
		t.Fatal(err)
	}
	e := b.Entries["out"]
	if e.Kind != KindLink || string(e.Target) != filepath.Join(outside, "secret") {
		t.Fatalf("the link was not carried as a link: %+v", e)
	}
	if ms.Has(blobOf(t, "must not be read")) {
		t.Fatal("the link was followed: the target's bytes were stored")
	}
}

var time0 = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// T5: the composed and decomposed spellings of one name are two entries.
func TestT5_TwoSpellingsTwoEntries(t *testing.T) {
	blob := blobOf(t, "x")
	composed := "café.txt"
	e := Entries{composed: File(blob, false), decomposed: File(blob, false)}
	one := Entries{composed: File(blob, false)}
	if mustName(t, e) == mustName(t, one) {
		t.Fatal("two spellings collapsed into one entry")
	}
}

// T6 / §3.1: owner-execute decides; 0611 is not executable and 0744 is.
func TestT6_OwnerExecuteDecides(t *testing.T) {
	dir := t.TempDir()
	for name, mode := range map[string]os.FileMode{"a": 0o744, "b": 0o700, "c": 0o654, "d": 0o611, "e": 0o645} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(name), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	b, err := LiftDir(dir, store.NewMemoryContentStore())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"a": true, "b": true, "c": false, "d": false, "e": false}
	for name, exec := range want {
		if got := b.Entries[name].Executable; got != exec {
			t.Errorf("%s: executable %v, want %v", name, got, exec)
		}
	}
	// 0611 and 0645 carry an execute bit that is not the owner's: reported dropped.
	for _, name := range []string{"d", "e"} {
		if !reported(b.Report, name+": dropped") {
			t.Errorf("%s's group/other execute bits were not reported: %v", name, b.Report)
		}
	}
}

// T19: two writers who write the same bytes at different times bind one entry.
func TestT19_SameBytesOneEntry(t *testing.T) {
	d1, d2 := t.TempDir(), t.TempDir()
	for i, d := range []string{d1, d2} {
		p := filepath.Join(d, "f")
		if err := os.WriteFile(p, []byte("same"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, time0.AddDate(i, 0, 0), time0.AddDate(i, 0, 0)); err != nil {
			t.Fatal(err)
		}
	}
	b1, err := LiftDir(d1, store.NewMemoryContentStore())
	if err != nil {
		t.Fatal(err)
	}
	b2, err := LiftDir(d2, store.NewMemoryContentStore())
	if err != nil {
		t.Fatal(err)
	}
	if b1.Name != b2.Name {
		t.Fatal("a time moved the name")
	}
}

// A special file and a name that is not UTF-8 are refused and reported, and
// the lift goes on without them; the production is then not lossless.
func TestLiftRefusesAndReports(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad\xff"), []byte("bad"), 0o644); err != nil {
		t.Skip("this file system refuses a non-UTF-8 name:", err)
	}
	b, err := LiftDir(dir, store.NewMemoryContentStore())
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Entries) != 1 || b.Lossless() || !reported(b.Report, "not UTF-8") {
		t.Fatalf("entries %v, report %v", keys(b.Entries), b.Report)
	}
}

// Every chunk, blob and trie node a lift names reaches the sink: a holder can
// serve the whole closure from it (§2.3, §6).
func TestLiftHoldsWhatItNames(t *testing.T) {
	ms := store.NewMemoryContentStore()
	b, err := LiftDir(writeT1(t), ms)
	if err != nil {
		t.Fatal(err)
	}
	collected := map[hash.Hash]entity.Entity{}
	if err := tree.CollectTrieNodes(ms, b.Name, collected); err != nil {
		t.Fatalf("the name's trie is not held: %v", err)
	}
	for rel, e := range b.Entries {
		if e.Kind == KindFile && !ms.Has(e.Content) {
			t.Errorf("%s's blob is not held", rel)
		}
	}
}

func hexOf(h hash.Hash) string {
	const digits = "0123456789abcdef"
	b := h.Bytes()
	out := make([]byte, 0, 2*len(b))
	for _, x := range b {
		out = append(out, digits[x>>4], digits[x&0xf])
	}
	return string(out)
}

func keys(e Entries) []string { return sortedKeys(e) }

func reported(report []string, sub string) bool {
	for _, r := range report {
		if strings.Contains(r, sub) {
			return true
		}
	}
	return false
}

package filebundle

import (
	"errors"
	"fmt"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// held stores body as a canonical blob in cs and returns its hash.
func held(t *testing.T, cs store.ContentStore, body string) hash.Hash {
	t.Helper()
	h, err := content.StoreCanonical([]byte(body), cs)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func listingOf(t *testing.T, e Entries, cs store.ContentStore) hash.Hash {
	t.Helper()
	root, listings, err := Listing(e, cs)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range listings {
		if _, err := cs.Put(l); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// §2.4: one entry per child, sorted bytewise, a directory bound empty or
// inferred naming its own listing, `executable` only when true, a link's
// target as bytes, a file's size its blob's total_size.
func TestListing_OneEntryPerChildSortedAndEachDirectoryNamesItsOwn(t *testing.T) {
	cs := store.NewMemoryContentStore()
	e := Entries{
		"b.txt":       File(held(t, cs, "bee"), false),
		"a.sh":        File(held(t, cs, "#!/bin/sh\n"), true),
		"Z":           File(held(t, cs, "upper sorts first"), false),
		"src/net/x.c": File(held(t, cs, "x"), false),
		"src/main.c":  File(held(t, cs, "int main;"), false),
		"link":        Link([]byte("src/main.c")),
		"empty":       Directory(),
		"src":         Directory(), // redundant: src has children
	}
	root := listingOf(t, e, cs)
	top, err := ListDir(cs, root, "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range top {
		names = append(names, c.Name)
	}
	if fmt.Sprint(names) != "[Z a.sh b.txt empty link src]" {
		t.Fatalf("root lists %v", names)
	}
	by := map[string]ListingEntry{}
	for _, c := range top {
		by[c.Name] = c
	}
	if c := by["a.sh"]; c.Kind != KindFile || !c.Executable || c.Size != 10 {
		t.Errorf("a.sh: %+v", c)
	}
	if c := by["b.txt"]; c.Executable || c.Size != 3 {
		t.Errorf("b.txt: %+v", c)
	}
	if c := by["link"]; c.Kind != KindLink || string(c.Target) != "src/main.c" {
		t.Errorf("link: %+v", c)
	}
	empty, err := ListDir(cs, root, "empty")
	if err != nil || len(empty) != 0 {
		t.Errorf("empty: %v %v", empty, err)
	}
	net, err := ListDir(cs, root, "src/net")
	if err != nil || len(net) != 1 || net[0].Name != "x.c" {
		t.Errorf("src/net: %v %v", net, err)
	}
	// executable absent, never false, on the wire.
	le, _ := cs.Get(root)
	var m map[string][]map[string]cbor.RawMessage
	if err := ecf.Decode(le.Data, &m); err != nil {
		t.Fatal(err)
	}
	for _, c := range m["entries"] {
		var name string
		_ = ecf.Decode(c["name"], &name)
		if _, has := c["executable"]; has != (name == "a.sh") {
			t.Errorf("%s carries executable: %v", name, has)
		}
	}
	// An empty bundle's listing is entries: [].
	er, _, err := Listing(Entries{}, cs)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := ecf.Encode(map[string][]any{"entries": {}}); true {
		want, _ := entity.NewEntity(TypeListing, cbor.RawMessage(got))
		if er != want.ContentHash {
			t.Error("an empty bundle's listing is not entries: []")
		}
	}
}

// §2.4: the listing is a function of the bindings the name is computed over,
// so one more redundant directory entry, or a deletion marker's absence,
// changes nothing; and a change at a/b/c moves exactly a/b, a and the root.
func TestListing_ADeepChangeMovesItsPathToTheRootAndNothingElse(t *testing.T) {
	cs := store.NewMemoryContentStore()
	base := Entries{"a/b/c": File(held(t, cs, "1"), false), "a/d": File(held(t, cs, "d"), false), "e/f": File(held(t, cs, "f"), false)}
	_, before, err := Listing(base, cs)
	if err != nil {
		t.Fatal(err)
	}
	withDir := Entries{"a": Directory()}
	for k, v := range base {
		withDir[k] = v
	}
	r1, _, _ := Listing(base, cs)
	r2, _, _ := Listing(withDir, cs)
	if r1 != r2 {
		t.Error("a redundant directory entry moved the listing")
	}
	changed := Entries{}
	for k, v := range base {
		changed[k] = v
	}
	changed["a/b/c"] = File(held(t, cs, "2"), false)
	_, after, err := Listing(changed, cs)
	if err != nil {
		t.Fatal(err)
	}
	had := map[hash.Hash]bool{}
	for _, l := range before {
		had[l.ContentHash] = true
	}
	moved := 0
	for _, l := range after {
		if !had[l.ContentHash] {
			moved++
		}
	}
	if len(before) != 4 || len(after) != 4 || moved != 3 {
		t.Fatalf("listings %d → %d, %d new; want 4 → 4 (root, a, a/b, e), 3 new (a/b, a, root)", len(before), len(after), moved)
	}
}

// §2.4's fixed split: 1024 children are entries; 1025 are two pages of 1024
// and 1; 2048 are two full pages. ListDir reads them back in order.
func TestListing_MoreThan1024ChildrenArePagesOfExactly1024(t *testing.T) {
	cs := store.NewMemoryContentStore()
	blob := held(t, cs, "x")
	for _, n := range []int{1024, 1025, 2048} {
		e := Entries{}
		for i := range n {
			e[fmt.Sprintf("d/f%05d", i)] = File(blob, false)
		}
		root := listingOf(t, e, cs)
		top, err := ListDir(cs, root, "")
		if err != nil || len(top) != 1 {
			t.Fatalf("%d: root %v %v", n, top, err)
		}
		de, _ := cs.Get(top[0].Listing)
		l, err := DecodeListing(de)
		if err != nil {
			t.Fatal(err)
		}
		wantPages := map[int]int{1024: 0, 1025: 2, 2048: 2}[n]
		if len(l.Pages) != wantPages {
			t.Fatalf("%d children: %d pages, want %d", n, len(l.Pages), wantPages)
		}
		got, err := ListDir(cs, root, "d")
		if err != nil || len(got) != n || got[0].Name != "f00000" || got[n-1].Name != fmt.Sprintf("f%05d", n-1) {
			t.Fatalf("%d children: listed %d (%v)", n, len(got), err)
		}
	}
}

// §2.4's MUSTs on the reader's side: a listing that carries both fields or
// neither, one page, children out of order or named twice, `executable:
// false`, or a field of no entry type is not a listing.
func TestListing_DecodeRefusesWhatSection24DoesNotAdmit(t *testing.T) {
	h := blobOf(t, "x")
	f := func(name string) map[string]any { return map[string]any{"name": name, "content": h, "size": 1} }
	bad := map[string]any{
		"both":            map[string]any{"entries": []any{}, "pages": []hash.Hash{h, h}},
		"neither":         map[string]any{},
		"one page":        map[string]any{"pages": []hash.Hash{h}},
		"out of order":    map[string]any{"entries": []any{f("b"), f("a")}},
		"named twice":     map[string]any{"entries": []any{f("a"), f("a")}},
		"executable no":   map[string]any{"entries": []any{map[string]any{"name": "a", "content": h, "size": 1, "executable": false}}},
		"two kinds":       map[string]any{"entries": []any{map[string]any{"name": "a", "content": h, "size": 1, "listing": h}}},
		"a path":          map[string]any{"entries": []any{f("a/b")}},
		"unknown field":   map[string]any{"entries": []any{map[string]any{"name": "a", "target": []byte("x"), "mode": 1}}},
		"a file sizeless": map[string]any{"entries": []any{map[string]any{"name": "a", "content": h}}},
	}
	for what, data := range bad {
		raw, err := ecf.Encode(data)
		if err != nil {
			t.Fatal(err)
		}
		e, _ := entity.NewEntity(TypeListing, cbor.RawMessage(raw))
		if _, err := DecodeListing(e); !errors.Is(err, ErrBadListing) {
			t.Errorf("%s: %v, want ErrBadListing", what, err)
		}
	}
	good, _ := ecf.Encode(map[string]any{"entries": []any{f("a"), f("b")}})
	e, _ := entity.NewEntity(TypeListing, cbor.RawMessage(good))
	if _, err := DecodeListing(e); err != nil {
		t.Errorf("a good listing: %v", err)
	}
}

// A bundle rooted at a file has no directory to list, and a file whose blob
// is not held has no size to list.
func TestListing_AFileRootHasNoListingAndAnUnheldBlobIsSaid(t *testing.T) {
	cs := store.NewMemoryContentStore()
	if _, _, err := Listing(Entries{"": File(held(t, cs, "x"), false)}, cs); !errors.Is(err, ErrNoListing) {
		t.Errorf("a file root: %v", err)
	}
	if _, _, err := Listing(Entries{"a": File(blobOf(t, "never stored"), false)}, cs); !errors.Is(err, ErrListingNotHeld) {
		t.Errorf("an unheld blob: %v", err)
	}
}

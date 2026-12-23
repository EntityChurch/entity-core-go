package repos

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/ext/filebundle"
)

func names(es []filebundle.ListingEntry) []string {
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.Name)
	}
	return out
}

// The listing go computes for C26's fixture under its exclude: what a second
// implementation's listing of the same version must be (FILE-BUNDLE §2.4:
// two parties of one home format compute one root).
const c26ListingRoot = "008ccf40956e641faccde1b4012d2aadb09975e89b0c68d54c557f2dbb635924c5"

// Am. 4 §13a.1: a commit keeps its version's listing: the record at
// app/repos/listings/{version_hex}, signed, naming the version's bundle
// name and the root listing, bound at app/file-bundle/listing/{name_hex}.
// A reader lists a directory from it, every file checked, and gets what a
// walk of the version gives.
func TestRepos_ACommitKeepsItsVersionsListingAndADirectoryIsListedFromIt(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	repo := testRepo("listed")
	repo.Exclude = []string{".git/*", "*.o"}
	c, err := h.CreateFromDir(ctx, repo, c26Tree(t), nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	le, err := h.Read(ctx, h.Me(), ListingKey(c.Version))
	if err != nil || le == nil {
		t.Fatalf("no listing record: %v", err)
	}
	sig, _ := h.Read(ctx, h.Me(), SignatureKey(h.Me(), le.ContentHash))
	r := ReadListing(h.Me(), c.Version, *le, sig)
	if r.Refused != nil || r.Unattributed != "" || r.Listing.Bundle != c.Bundle {
		t.Fatalf("the record: %+v", r)
	}
	if bound, err := h.Read(ctx, h.Me(), filebundle.ListingKey(c.Bundle)); err != nil || bound == nil || bound.ContentHash != r.Listing.Listing {
		t.Fatalf("the root listing is not bound at its bundle name: %v %v", bound, err)
	}
	if got := hex.EncodeToString(r.Listing.Listing.Bytes()); got != c26ListingRoot {
		t.Errorf("C26's root listing: %s, pinned %s", got, c26ListingRoot)
	}
	for dir, want := range map[string]string{"": "[.gitignore README empty src]", "src": "[main.c]", "empty": "[]"} {
		v, err := h.ListDir(ctx, h.Me(), repo, c.Version, dir)
		if err != nil || !v.FromListing || v.Discarded != nil {
			t.Fatalf("%q: %+v %v", dir, v, err)
		}
		if got := names(v.Entries); fmtList(got) != want {
			t.Errorf("%q lists %v, want %s", dir, got, want)
		}
	}
	v, _ := h.ListDir(ctx, h.Me(), repo, c.Version, "")
	for _, e := range v.Entries {
		if e.Name == "README" && (e.Kind != filebundle.KindFile || e.Size != 4) {
			t.Errorf("README: %+v", e)
		}
	}
}

func fmtList(s []string) string {
	out := "["
	for i, x := range s {
		if i > 0 {
			out += " "
		}
		out += x
	}
	return out + "]"
}

// C21 (Am. 4 §13a.3): two peers that each write a listing record for one
// version name one bundle and one listing. One directory under one exclude
// is one version at both (C10's half with no bundle), so each peer's own
// commit writes the record.
func TestRepos_C21_TwoPeersListingOneVersionNameOneBundleAndOneListing(t *testing.T) {
	ctx := context.Background()
	a, b := newHost(t), newHost(t)
	repo := testRepo("c21")
	repo.Exclude = []string{".git/*", "*.o"}
	dir := c26Tree(t)
	ca, err := a.CreateFromDir(ctx, repo, dir, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := b.CreateFromDir(ctx, repo, dir, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	if ca.Version != cb.Version {
		t.Fatalf("one directory, two versions: %s %s", ca.Version, cb.Version)
	}
	la, err := a.KeepListing(ctx, ca.Version)
	if err != nil {
		t.Fatal(err)
	}
	lb, err := b.KeepListing(ctx, cb.Version)
	if err != nil {
		t.Fatal(err)
	}
	if la != lb {
		t.Fatalf("one version, two claims: %+v %+v", la, lb)
	}
	ra, _ := a.Read(ctx, a.Me(), ListingKey(ca.Version))
	rb, _ := b.Read(ctx, b.Me(), ListingKey(cb.Version))
	if ra == nil || rb == nil || ra.ContentHash != rb.ContentHash {
		t.Fatal("the two records are not one record's bytes")
	}
}

// C22 (Am. 4 §13a.3): a listing record whose listing adds a file the version
// does not bind: a reader presenting that file as the version's checks it,
// refuses the listing, and walks. A listing that changes a file's content is
// refused the same way. An omitted path is not a reason to reject the
// version (§2.4); the walk shows it.
func TestRepos_C22_AListingThatAddsOrChangesAFileIsRefusedAndTheVersionWalked(t *testing.T) {
	ctx := context.Background()
	for _, forge := range []struct {
		what, dir, walked string
		edit              func(filebundle.Entries, hash.Hash)
	}{
		{"adds a file", "src", "[main.c]", func(e filebundle.Entries, blob hash.Hash) { e["src/evil.c"] = filebundle.File(blob, false) }},
		{"changes a file", "", "[.gitignore README empty src]", func(e filebundle.Entries, blob hash.Hash) { e["README"] = filebundle.File(blob, false) }},
		{"makes a file executable", "", "[.gitignore README empty src]", func(e filebundle.Entries, _ hash.Hash) {
			r := e["README"]
			r.Executable = true
			e["README"] = r
		}},
	} {
		t.Run(forge.what, func(t *testing.T) {
			h := newHost(t)
			repo := testRepo("c22")
			repo.Exclude = []string{".git/*", "*.o"}
			c, err := h.CreateFromDir(ctx, repo, c26Tree(t), nil, 1)
			if err != nil {
				t.Fatal(err)
			}
			vf, err := ReadVersion(h.p.Store(), c.Version)
			if err != nil {
				t.Fatal(err)
			}
			forged := filebundle.Entries{}
			for k, v := range vf.Entries {
				forged[k] = v
			}
			blob := storeBlob(t, h, "not the version's")
			forge.edit(forged, blob)
			root, listings, err := filebundle.Listing(forged, h.p.Store())
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range listings {
				if _, err := h.p.Store().Put(l); err != nil {
					t.Fatal(err)
				}
			}
			// The forged record replaces the honest one at the key, as a
			// wrong signer's would be read.
			m, err := MintListing(h.Signer(), Listing{Version: c.Version, Bundle: c.Bundle, Listing: root})
			if err != nil {
				t.Fatal(err)
			}
			if err := h.bindMinted(ctx, m); err != nil {
				t.Fatal(err)
			}
			v, err := h.ListDir(ctx, h.Me(), repo, c.Version, forge.dir)
			if err != nil {
				t.Fatal(err)
			}
			if v.FromListing || !errors.Is(v.Discarded, ErrBundle) {
				t.Fatalf("%q: the forged listing was used: %+v", forge.dir, v)
			}
			if got := fmtList(names(v.Entries)); got != forge.walked {
				t.Fatalf("%q: walked %s, want %s", forge.dir, got, forge.walked)
			}
			if forge.what == "adds a file" && !strings.Contains(v.Discarded.Error(), "does not bind") {
				t.Errorf("the refusal does not say the version does not bind the path: %v", v.Discarded)
			}
			// Written once (§13a.1): keeping the listing again leaves the
			// bound record, even a wrong one; recomputation shows it wrong.
			again, err := h.KeepListing(ctx, c.Version)
			if err != nil || again.Listing != root {
				t.Fatalf("the bound record was rewritten: %+v %v", again, err)
			}
		})
	}
}

// A listing record that is not one (a refused decode) is discarded and the
// version walked; one with no signature is used, unattributed, still
// checked.
func TestRepos_AnUnsignedListingIsUnattributedAndStillCheckedAMalformedOneIsWalked(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	repo := testRepo("unsigned")
	c, err := h.CreateFromDir(ctx, repo, c26Tree(t), nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	le, _ := h.Read(ctx, h.Me(), ListingKey(c.Version))
	if err := h.Remove(ctx, "/"+h.Me()+"/"+SignatureKey(h.Me(), le.ContentHash)); err != nil {
		t.Fatal(err)
	}
	v, err := h.ListDir(ctx, h.Me(), repo, c.Version, "")
	if err != nil || !v.FromListing || v.Unattributed == "" {
		t.Fatalf("unsigned: %+v %v", v, err)
	}
	raw, _ := ecf.Encode(map[string]any{"version": c.Version})
	bad, _ := entity.NewEntity(TypeListing, cbor.RawMessage(raw))
	if err := h.Put(ctx, ListingKey(c.Version), bad); err != nil {
		t.Fatal(err)
	}
	v, err = h.ListDir(ctx, h.Me(), repo, c.Version, "")
	if err != nil || v.FromListing || v.Discarded == nil || len(v.Entries) == 0 {
		t.Fatalf("malformed: %+v %v", v, err)
	}
}

func storeBlob(t *testing.T, h *Host, body string) hash.Hash {
	t.Helper()
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"x": body})
	b, err := filebundle.LiftDir(dir, h.p.Store())
	if err != nil {
		t.Fatal(err)
	}
	return b.Entries["x"].Content
}

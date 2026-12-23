package repos

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/filebundle"
)

// KeepListing keeps version's listing on this peer (Am. 4 §13a.1): the
// bundle's listings (FILE-BUNDLE §2.4) computed from the version and held,
// the root bound at app/file-bundle/listing/{bundle_hex}, and this peer's
// signed listing record at app/repos/listings/{version_hex}. A record this
// peer already bound for the version is left as it is (immutable once
// written) and returned.
func (h *Host) KeepListing(ctx context.Context, version hash.Hash) (Listing, error) {
	if have, err := h.Read(ctx, h.Me(), ListingKey(version)); err != nil {
		return Listing{}, err
	} else if have != nil {
		return ListingFromEntity(*have, version)
	}
	cs := h.p.Store()
	vf, err := ReadVersion(cs, version)
	if err != nil {
		return Listing{}, err
	}
	root, listings, err := filebundle.Listing(vf.Entries, cs)
	if err != nil {
		return Listing{}, fmt.Errorf("%w: the listing of %s: %v", ErrBundle, version, err)
	}
	for _, l := range listings {
		if _, err := cs.Put(l); err != nil {
			return Listing{}, err
		}
	}
	re, ok := cs.Get(root)
	if !ok {
		return Listing{}, fmt.Errorf("%w: the root listing was not kept", ErrBundle)
	}
	if err := h.Put(ctx, filebundle.ListingKey(vf.Bundle), re); err != nil {
		return Listing{}, err
	}
	l := Listing{Version: version, Bundle: vf.Bundle, Listing: root}
	m, err := MintListing(h.Signer(), l)
	if err != nil {
		return Listing{}, err
	}
	return l, h.bindMinted(ctx, m)
}

// DirView is one directory of a version, as a reader may show it.
type DirView struct {
	// Entries are the directory's children, sorted by name. A file's Size
	// is 0 when it was walked and its blob is not held here.
	Entries []filebundle.ListingEntry
	// FromListing: read from a listing (one per directory level), every
	// file and link shown checked against the version's trie. Otherwise the
	// version was walked.
	FromListing bool
	// Unattributed is why the listing record could not be attributed; the
	// entries are checked either way (§13a.1).
	Unattributed Unattributed
	// Discarded is why a listing that was found was not used: it disagreed
	// with the trie, or could not be read. The walk answered instead.
	Discarded error
}

// ListDir is the children of dir ("" for the root) in version of
// publisher's repo. It reads publisher's listing record for the version and
// the listings it names when they are held here; each file and link it shows
// is the entry the version's trie binds at its path (one point lookup,
// FILE-BUNDLE §2.4), or the listing is discarded and the version walked
// (§13a.2: the same answer, slower). A reader never shows a path the version
// does not bind as the version's.
//
// ⚠ The listings themselves are read from this peer's store. Reading them
// from another peer by hash waits on the peer-to-peer substitute (arch
// -15-i §2.3); until then a reader of another peer's version walks it.
func (h *Host) ListDir(ctx context.Context, publisher string, repo Repo, version hash.Hash, dir string) (DirView, error) {
	dir = strings.Trim(dir, "/")
	var view DirView
	if le, err := h.Read(ctx, publisher, ListingKey(version)); err != nil {
		return DirView{}, err
	} else if le != nil {
		sig, err := h.Read(ctx, publisher, SignatureKey(publisher, le.ContentHash))
		if err != nil {
			return DirView{}, err
		}
		r := ReadListing(publisher, version, *le, sig)
		if r.Refused != nil {
			view.Discarded = r.Refused
		} else {
			view.Unattributed = r.Unattributed
			entries, err := h.checkedListing(version, r.Listing.Listing, dir)
			if err == nil {
				view.Entries, view.FromListing = entries, true
				return view, nil
			}
			view.Discarded = err
		}
	}
	vf, err := h.FetchVersion(ctx, publisher, repo, version)
	if err != nil {
		return DirView{}, err
	}
	view.Entries = walkDir(h.p.Store(), vf.Entries, dir)
	return view, nil
}

// checkedListing lists dir from the listing rooted at root, refusing it
// unless every file and link it shows is what version's trie binds there.
func (h *Host) checkedListing(version, root hash.Hash, dir string) ([]filebundle.ListingEntry, error) {
	cs := h.p.Store()
	ve, ok := cs.Get(version)
	if !ok {
		return nil, fmt.Errorf("%w: the version %s is not held here", ErrBundle, version)
	}
	vd, err := types.RevisionEntryDataFromEntity(ve)
	if err != nil {
		return nil, err
	}
	entries, err := filebundle.ListDir(cs, root, dir)
	if err != nil {
		return nil, err
	}
	for _, le := range entries {
		spelled, ok := le.Spells()
		if !ok {
			continue
		}
		at := path.Join(dir, le.Name)
		bound, found, err := tree.TrieGet(cs, vd.Root, at)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("%w: the listing shows %s, which the version does not bind", ErrBundle, at)
		}
		ent, err := spelled.Entity(bound.Algorithm)
		if err != nil {
			return nil, err
		}
		if ent.ContentHash != bound {
			return nil, fmt.Errorf("%w: the listing's %s is not the entry the version binds there", ErrBundle, at)
		}
	}
	return entries, nil
}

// walkDir is dir's children from a version's whole set of entries: what a
// listing says when there is none.
func walkDir(cs filebundle.Getter, entries filebundle.Entries, dir string) []filebundle.ListingEntry {
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	children := map[string]filebundle.ListingEntry{}
	for rel, e := range entries {
		if !strings.HasPrefix(rel, prefix) || rel == dir {
			continue
		}
		rest := strings.TrimPrefix(rel, prefix)
		name, _, deeper := strings.Cut(rest, "/")
		if deeper || e.Kind == filebundle.KindDirectory {
			children[name] = filebundle.ListingEntry{Name: name, Kind: filebundle.KindDirectory}
			continue
		}
		le := filebundle.ListingEntry{Name: name, Kind: e.Kind, Content: e.Content, Executable: e.Executable, Target: e.Target}
		if e.Kind == filebundle.KindFile {
			if be, ok := cs.Get(e.Content); ok {
				if b, err := content.DecodeWellFormed(be); err == nil {
					le.Size = b.TotalSize
				}
			}
		}
		children[name] = le
	}
	out := make([]filebundle.ListingEntry, 0, len(children))
	for _, c := range children {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

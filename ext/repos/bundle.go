package repos

import (
	"context"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/filebundle"
)

// Bound is what a bind changed under the prefix.
type Bound struct {
	// Bound: paths bound to a new or changed entry.
	Bound int
	// Removed: paths unbound because the bundle does not bind them.
	Removed int
	// Unchanged: paths already bound to the entry the bundle names.
	Unchanged int
}

// BindBundle binds entries under repo's prefix on this peer, EXACTLY (§2.2):
// each entry at its path, a redundant directory skipped (FILE-BUNDLE §2.2
// never raises one), and every other path under the prefix unbound, so the
// next commit records it as a deletion (REVISION §6.1). A bind that only
// added would carry a removed file into every later version. Nothing is
// committed: the caller commits.
//
// Refused before anything is written when the set is not a well-formed
// bundle (§2.1), and when it is a one-file bundle: a repository versions a
// directory, so its files are never bound at the prefix itself.
//
// ⚠ Not atomic: a bind that fails part way leaves the prefix part bound, and
// a later bind of the same bundle finishes it. Removals go first, so a path
// that turns from a file into a directory never has an entry bound below a
// file in between.
func (h *Host) BindBundle(ctx context.Context, repo Repo, entries filebundle.Entries) (Bound, error) {
	if err := repo.CheckWritable(); err != nil {
		return Bound{}, err
	}
	if err := filebundle.CheckWellFormed(entries); err != nil {
		return Bound{}, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	if _, ok := entries[""]; ok {
		return Bound{}, fmt.Errorf("%w: a repository versions a directory; a one-file bundle has no paths to bind", ErrBundle)
	}
	alg := entity.DefaultHashAlgorithm()
	want := map[string]entity.Entity{}
	for rel, e := range filebundle.Bindings(entries) {
		ent, err := e.Entity(alg)
		if err != nil {
			return Bound{}, fmt.Errorf("%w: %s: %v", ErrBundle, rel, err)
		}
		want[rel] = ent
	}
	dir := PrefixDir(h.Me(), repo)
	have := map[string]hash.Hash{}
	for _, le := range h.p.LocationIndex().List(dir) {
		if rel := strings.TrimPrefix(le.Path, dir); rel != "" {
			have[rel] = le.Hash
		}
	}
	var out Bound
	for rel := range have {
		if _, keep := want[rel]; keep {
			continue
		}
		if err := h.Remove(ctx, dir+rel); err != nil {
			return out, err
		}
		out.Removed++
	}
	for rel, ent := range want {
		if have[rel] == ent.ContentHash {
			out.Unchanged++
			continue
		}
		if err := h.Put(ctx, strings.TrimPrefix(dir, "/"+h.Me()+"/")+rel, ent); err != nil {
			return out, err
		}
		out.Bound++
	}
	return out, nil
}

// VersionFiles is a version read back as the bundle it holds (§2.2).
type VersionFiles struct {
	// Bundle is the version's bundle name: its trie with the deletion
	// markers removed (FILE-BUNDLE §2.2). Computed here, so a reader never
	// takes it on trust.
	Bundle hash.Hash
	// Entries is relative path → entry, markers removed.
	Entries filebundle.Entries
	// Deleted is how many paths the version records as deleted (its
	// markers). Not part of the name.
	Deleted int
	// Root and Parents are the version entry's (REVISION §2.1).
	Root    hash.Hash
	Parents []hash.Hash
}

// ReadVersion reads version as a file bundle from what cs holds: the version
// entry, its trie, every entry the trie binds. Refused when anything is not
// held (a version is whole or it is not read), and when a binding is not a
// file-bundle entry or the set is not well-formed: §2.2, a party names only
// well-formed versions.
func ReadVersion(cs store.ContentStore, version hash.Hash) (VersionFiles, error) {
	ve, ok := cs.Get(version)
	if !ok {
		return VersionFiles{}, fmt.Errorf("%w: the version %s is not held here", ErrBundle, version)
	}
	if ve.Type != types.TypeRevisionEntry {
		return VersionFiles{}, fmt.Errorf("%w: %s is a %s, not a version", ErrBundle, version, ve.Type)
	}
	vd, err := types.RevisionEntryDataFromEntity(ve)
	if err != nil {
		return VersionFiles{}, fmt.Errorf("%w: %s is not a version: %v", ErrBundle, version, err)
	}
	bindings, err := tree.CollectAllBindings(cs, vd.Root, "")
	if err != nil {
		return VersionFiles{}, fmt.Errorf("%w: the version's trie: %v", ErrBundle, err)
	}
	out := VersionFiles{Entries: filebundle.Entries{}, Root: vd.Root, Parents: vd.Parents}
	for rel, hh := range bindings {
		if types.IsDeletionMarker(hh) {
			out.Deleted++
			continue
		}
		e, ok := cs.Get(hh)
		if !ok {
			return VersionFiles{}, fmt.Errorf("%w: %s (%s) is not held here", ErrBundle, rel, hh)
		}
		entry, err := filebundle.Decode(e)
		if err != nil {
			return VersionFiles{}, fmt.Errorf("%w: %s: %v", ErrBundle, rel, err)
		}
		out.Entries[rel] = entry
	}
	if out.Bundle, _, err = filebundle.Name(out.Entries); err != nil {
		return VersionFiles{}, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	return out, nil
}

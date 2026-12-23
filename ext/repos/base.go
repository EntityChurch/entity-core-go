package repos

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/filebundle"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// ErrNoBase: a directory this host holds no base for differs from the head
// (Am. 8 §13e.1). Write the head to the directory first; the version it is
// written from becomes its base. NoBaseError names the head.
var ErrNoBase = errors.New("repos: no base is held for this directory, and it is not the head")

// NoBaseError is the C28 refusal: it names the head the directory is to be
// written from.
type NoBaseError struct {
	Dir  string
	Repo RepoID
	Head hash.Hash
}

func (e *NoBaseError) Error() string {
	return fmt.Sprintf("repos: %s holds no base for %s and its files are not the head %s: write the head to it first", e.Dir, e.Repo, e.Head)
}

func (e *NoBaseError) Unwrap() error { return ErrNoBase }

// Bases is where a host keeps each directory's base (Am. 8 §13e.1): the
// version the directory was last written from or last committed as, per
// directory and repository. Host state: never published, never bound under
// the versioned prefix. A host that restarts keeps it here or loses it, and
// one that loses it is refused (C28) until the directory is written again.
type Bases interface {
	Base(dir string, id RepoID) (hash.Hash, bool)
	SetBase(dir string, id RepoID, version hash.Hash) error
}

// MemoryBases is Bases held in memory: what a Host keeps by default, gone
// when the process ends.
type MemoryBases struct {
	mu sync.Mutex
	m  map[string]hash.Hash
}

func basesKey(dir string, id RepoID) string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return filepath.Clean(dir) + "\x00" + string(id)
}

func (b *MemoryBases) Base(dir string, id RepoID) (hash.Hash, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.m[basesKey(dir, id)]
	return v, ok
}

func (b *MemoryBases) SetBase(dir string, id RepoID, version hash.Hash) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[string]hash.Hash{}
	}
	b.m[basesKey(dir, id)] = version
	return nil
}

// SetBases replaces where this host keeps its directories' bases.
func (h *Host) SetBases(b Bases) { h.bases = b }

// Bases is where this host keeps its directories' bases.
func (h *Host) Bases() Bases { return h.bases }

// fromDir is a commit of the directory dir into repo (Am. 8 §13e.1), whose
// lift (out.Bundle) is taken, nothing yet bound:
//
//   - no base held: committed only when the lift is the head's bundle, which
//     commits nothing and makes the head the base; otherwise refused, naming
//     the head (C28);
//   - the lift is the base's bundle: nothing to commit (C25's rule);
//   - head = base: today's commit, the prefix bound to the lift;
//   - head past base: the lift is minted as a version whose parent is the
//     base, and merged into the head by REVISION's merge under the prefix's
//     strategy, in one operation (C27).
//
// The base moves to the version the directory was committed as.
func (h *Host) fromDir(ctx context.Context, repo Repo, dir string, b filebundle.Bundle, message *string, nowMs uint64) (DirCommitted, error) {
	out := DirCommitted{Bundle: b.Name, Report: b.Report}
	prefix := VersionedPrefix(h.Me(), repo)
	head, err := h.head(ctx, prefix)
	if err != nil {
		return out, err
	}
	base, held := h.bases.Base(dir, repo.ID)
	if !held || head.IsZero() {
		if !head.IsZero() {
			if vf, err := ReadVersion(h.p.Store(), head); err != nil || vf.Bundle != b.Name {
				return out, &NoBaseError{Dir: dir, Repo: repo.ID, Head: head}
			}
			out.Committed = Committed{Version: head, Unchanged: true}
			return out, h.bases.SetBase(dir, repo.ID, head)
		}
		// No head: nothing has been committed here, so nothing is reverted.
		return h.commitBound(ctx, repo, dir, b, message, nowMs)
	}
	bv, err := ReadVersion(h.p.Store(), base)
	if err != nil {
		return out, fmt.Errorf("repos: the base of %s: %w", dir, err)
	}
	if bv.Bundle == b.Name {
		out.Committed = Committed{Version: head, Unchanged: true}
		return out, nil
	}
	if head == base || mutDirHead {
		return h.commitBound(ctx, repo, dir, b, message, nowMs)
	}
	return h.mergeFromBase(ctx, repo, dir, b, base, bv.Root, message, nowMs)
}

// commitBound is today's commit: the prefix bound to the lift, then a
// commit, whose parent is the head. The base moves to it.
func (h *Host) commitBound(ctx context.Context, repo Repo, dir string, b filebundle.Bundle, message *string, nowMs uint64) (DirCommitted, error) {
	out := DirCommitted{Bundle: b.Name, Report: b.Report}
	var err error
	if out.Bound, err = h.BindBundle(ctx, repo, b.Entries); err != nil {
		return out, err
	}
	if out.Committed, err = h.Commit(ctx, repo.ID, message, nowMs); err != nil {
		return out, err
	}
	if err := h.admitEntries(repo, b.Entries); err != nil {
		return out, err
	}
	return out, h.bases.SetBase(dir, repo.ID, out.Version)
}

// mergeFromBase is a commit from a directory whose base the head has moved
// past: the version the directory is, a child of base, goes in by REVISION's
// merge (§4.4.4) with base the merge base (§4.4.10). Its commit record and
// listing are the directory's version's; the log takes it, then the head the
// merge made when that is another version.
func (h *Host) mergeFromBase(ctx context.Context, repo Repo, dir string, b filebundle.Bundle, base, baseRoot hash.Hash, message *string, nowMs uint64) (DirCommitted, error) {
	out := DirCommitted{Bundle: b.Name, Report: b.Report}
	if err := h.configure(ctx, repo); err != nil {
		return out, err
	}
	cs := h.p.Store()
	carried := map[hash.Hash]entity.Entity{}
	keep := func(e entity.Entity) error {
		_, err := cs.Put(e)
		return err
	}
	// The bindings a commit of the bound lift records, at the paths it
	// records them (REVISION's trimPrefix of what BindBundle binds).
	prefix := VersionedPrefix(h.Me(), repo)
	at := PrefixDir(h.Me(), repo)
	alg := entity.DefaultHashAlgorithm()
	var bindings []tree.Binding
	for rel, e := range filebundle.Bindings(b.Entries) {
		ent, err := e.Entity(alg)
		if err != nil {
			return out, fmt.Errorf("%w: %s: %v", ErrBundle, rel, err)
		}
		if err := keep(ent); err != nil {
			return out, err
		}
		bindings = append(bindings, tree.Binding{Path: strings.TrimPrefix(at+rel, prefix), Hash: ent.ContentHash})
	}
	live, err := tree.BuildTrie(cs, bindings)
	if err != nil {
		return out, err
	}
	root, err := revision.ChildRoot(cs, baseRoot, live, repo.Exclude)
	if err != nil {
		return out, err
	}
	// Carried: the trie, nodes and leaves, so the merge admits the version
	// as supplied by this peer's own act (REVISION handleMerge).
	if err := tree.CollectTrieClosure(cs, root, nil, carried); err != nil {
		return out, err
	}
	ve, err := types.RevisionEntryData{Root: root, Parents: []hash.Hash{base}}.ToEntity()
	if err != nil {
		return out, err
	}
	if err := keep(ve); err != nil {
		return out, err
	}
	carried[ve.ContentHash] = ve
	params, err := types.RevisionMergeParamsData{Prefix: prefix, RemoteVersion: ve.ContentHash}.ToEntity()
	if err != nil {
		return out, err
	}
	resp, err := h.execCarrying(ctx, "system/revision", "merge", params, prefix, carried)
	if err != nil {
		return out, err
	}
	mr, err := types.RevisionMergeResultDataFromEntity(resp.Result)
	if err != nil {
		return out, fmt.Errorf("repos: the merge's result: %w", err)
	}
	out.Merge = &mr
	out.Committed = Committed{Version: ve.ContentHash}
	if err := h.admitEntries(repo, b.Entries); err != nil {
		return out, err
	}
	if out.Commit, err = h.annotate(ctx, ve.ContentHash, message, nowMs); err != nil {
		return out, err
	}
	if err := h.appendLog(ctx, repo.ID, ve.ContentHash, nowMs); err != nil {
		return out, err
	}
	if _, err := h.KeepListing(ctx, ve.ContentHash); err != nil {
		return out, err
	}
	if after, err := h.head(ctx, prefix); err == nil && !after.IsZero() && after != ve.ContentHash {
		// ⚠ The merge's own version takes no listing here, as a follow's
		// merge takes none: a strategy's conflict entities are not a bundle.
		if err := h.appendLog(ctx, repo.ID, after, nowMs); err != nil {
			return out, err
		}
	}
	return out, h.bases.SetBase(dir, repo.ID, ve.ContentHash)
}

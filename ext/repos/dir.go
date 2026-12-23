package repos

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/filebundle"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// RepoIDFor is the repository id a directory's name makes: lowercased, each
// run of anything but a-z0-9 one "-" (§2's pattern). "" when nothing is
// left or the id is one §13b reserves. Rust's repo_id_for.
func RepoIDFor(name string) RepoID {
	var b strings.Builder
	for _, c := range strings.ToLower(name) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteRune(c)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	id, err := ParseRepoID(strings.TrimSuffix(b.String(), "-"))
	if err != nil {
		return ""
	}
	return id
}

// Excluded is a repository's selection (Am. 7 §13d.2): every path of the
// direct read that no pattern of the record's exclude matches, in
// EXTENSION-REVISION §2.4's glob_match, the matcher a version is built with.
// Nothing else: no .gitignore, no git index, no list of build directories.
type Excluded []string

// Keep is filebundle.Select. A directory is descended into unless one
// pattern matches every path below it ("*", or a subtree prefix that covers
// it).
func (x Excluded) Keep(rel string, dir bool) bool {
	for _, p := range x {
		if dir {
			if p == "*" || (strings.HasSuffix(p, "/*") && strings.HasPrefix(rel+"/", p[:len(p)-1])) {
				return false
			}
			continue
		}
		if revision.GlobMatch(p, rel) {
			return false
		}
	}
	return true
}

// ProposeExclude is what a host MAY propose as a new repository's exclude
// from the directory it is created from, read once (Am. 7 §13d.2). The
// record the person accepts is what binds; this is never read again.
//
// `.git/*` when dir is a git checkout, then each line of its top-level
// .gitignore that one of §2.4's four forms says exactly: `*.ext` (any depth),
// `/name/` or `name/` at the top as `name/*`, and `/name` as `name` and
// `name/*`. Every other line (a negation, a pattern at any depth that names
// a directory, a glob mid-name) is returned in Unsaid, so a host shows the
// person what the proposal does not cover rather than covering it silently.
func ProposeExclude(dir string) (patterns, unsaid []string, err error) {
	seen := map[string]bool{}
	add := func(p ...string) {
		for _, q := range p {
			if !seen[q] {
				seen[q] = true
				patterns = append(patterns, q)
			}
		}
	}
	if fi, err := os.Lstat(filepath.Join(dir, ".git")); err == nil && (fi.IsDir() || fi.Mode().IsRegular()) {
		add(".git/*")
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".gitignore"))
	if errors.Is(err, os.ErrNotExist) {
		return patterns, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if q, ok := fourForm(l); ok {
			add(q...)
			continue
		}
		unsaid = append(unsaid, line)
	}
	return patterns, unsaid, nil
}

// fourForm is the §2.4 patterns a .gitignore line means exactly, if any.
func fourForm(l string) ([]string, bool) {
	if strings.ContainsAny(l, "!\\[?") {
		return nil, false
	}
	switch stars := strings.Count(l, "*"); {
	case stars == 1 && strings.HasPrefix(l, "*") && !strings.Contains(l, "/"):
		// `*.o`: git matches the name at any depth; §2.4's trailing literal
		// matches the path's suffix: the same files. ⚠ Not the same for a
		// directory so named, whose contents git leaves out and the suffix
		// does not; proposed anyway, and the person sees the pattern.
		return []string{l}, true
	case stars > 0:
		return nil, false
	}
	// git anchors a pattern with a `/` before its end to the .gitignore's
	// directory; one without matches at any depth, which no four-form
	// pattern says.
	body := strings.TrimSuffix(l, "/")
	if !strings.HasPrefix(l, "/") && !strings.Contains(body, "/") {
		return nil, false
	}
	name := strings.TrimPrefix(body, "/")
	if name == "" {
		return nil, false
	}
	if strings.HasSuffix(l, "/") {
		return []string{name + "/*"}, true
	}
	return []string{name, name + "/*"}, true
}

// Lift produces the bundle dir's versioned files are, by a direct read of
// the disk (REPOS Am. 6 §13c.1: names as the source holds them, modes as the
// file system reports them) less what exclude names (Am. 7 §13d.2), its
// chunks, blobs and trie nodes stored here. Its report is FILE-BUNDLE
// §3.2's.
func (h *Host) Lift(dir string, exclude []string) (filebundle.Bundle, error) {
	if err := CheckExclude(exclude); err != nil {
		return filebundle.Bundle{}, err
	}
	return filebundle.LiftDirSelected(dir, h.p.Store(), Excluded(exclude))
}

// DirCommitted is what committing a directory did.
type DirCommitted struct {
	Committed
	// Bundle is the version's bundle name (FILE-BUNDLE §2.2): what a build
	// input names (§7). ⛔ It is the lift's, and it is the version's: the
	// version's trie, its markers removed, binds exactly the bundle, and
	// ReadVersion recomputes it from the version.
	Bundle hash.Hash
	Bound  Bound
	// Report is each path the lift dropped, refused or lowered. Empty:
	// lossless.
	Report []string
	// Merge is the merge's result when the head had moved past the
	// directory's base (Am. 8 §13e.1): the directory's version went in by
	// REVISION's merge, and a conflict is the strategy's. Nil otherwise.
	Merge *types.RevisionMergeResultData

	entries filebundle.Entries
}

// CreateFromDir creates repo from the directory dir: its files are the first
// version, which is the directory's base (Am. 8 §13e.1). Refused before the
// lift when the record would not be conformant or a repository with this id
// is already here, so a refused create binds nothing under the prefix.
func (h *Host) CreateFromDir(ctx context.Context, repo Repo, dir string, message *string, nowMs uint64) (DirCommitted, error) {
	if err := repo.CheckWritable(); err != nil {
		return DirCommitted{}, err
	}
	if have, err := h.Read(ctx, h.Me(), RepoKey(repo.ID)); err != nil {
		return DirCommitted{}, err
	} else if have != nil {
		return DirCommitted{}, fmt.Errorf("%w: %s", ErrExists, repo.ID)
	}
	out, err := h.liftAndBind(ctx, repo, dir)
	if err != nil {
		return out, err
	}
	if out.Committed, err = h.Create(ctx, repo, message, nowMs); err != nil {
		return out, err
	}
	if err := h.admitEntries(repo, out.entries); err != nil {
		return out, err
	}
	return out, h.bases.SetBase(dir, repo.ID, out.Version)
}

// CommitDir commits the directory dir to this peer's repository id: the new
// version holds exactly its files, so a file gone from the directory is gone
// from the version (a deletion is a deletion). It is a child of the
// directory's base (Am. 8 §13e.1), never of whatever the head is now: when a
// follow has moved the head past the base, the two go in by REVISION's
// merge, and nothing the follow brought in is reverted. A directory with no
// base held is refused unless it is the head's files (NoBaseError).
func (h *Host) CommitDir(ctx context.Context, id RepoID, dir string, message *string, nowMs uint64) (DirCommitted, error) {
	repo, err := h.Repo(ctx, id)
	if err != nil {
		return DirCommitted{}, err
	}
	b, err := h.Lift(dir, repo.Exclude)
	if err != nil {
		return DirCommitted{}, err
	}
	return h.fromDir(ctx, repo, dir, b, message, nowMs)
}

// Synced is what SyncDir did: Created, a new version (Committed), or
// nothing because the directory is its base's files (Unchanged on the
// embedded Committed).
type Synced struct {
	DirCommitted
	Created bool
}

// SyncDir keeps this peer's repository repo in step with the directory dir:
// created from it when absent, and otherwise CommitDir, so a host that
// versions a directory on every start adds no version for a restart with
// nothing changed, and a directory left stale by a follow reverts nothing.
//
// "The same" is the bundle name (§7, FILE-BUNDLE §2.2): the lift's against
// the base version's (or, with no base, the head's), recomputed from the
// version, never from what is bound under the prefix (a bind a stopped
// commit left there would read as already committed).
func (h *Host) SyncDir(ctx context.Context, repo Repo, dir string, message *string, nowMs uint64) (Synced, error) {
	if err := repo.CheckWritable(); err != nil {
		return Synced{}, err
	}
	held, err := h.Repo(ctx, repo.ID)
	if errors.Is(err, ErrNotFound) {
		created, err := h.CreateFromDir(ctx, repo, dir, message, nowMs)
		return Synced{DirCommitted: created, Created: err == nil}, err
	}
	if err != nil {
		return Synced{}, err
	}
	out, err := h.CommitDir(ctx, held.ID, dir, message, nowMs)
	return Synced{DirCommitted: out}, err
}

func (h *Host) liftAndBind(ctx context.Context, repo Repo, dir string) (DirCommitted, error) {
	b, err := h.Lift(dir, repo.Exclude)
	if err != nil {
		return DirCommitted{}, err
	}
	bound, err := h.BindBundle(ctx, repo, b.Entries)
	return DirCommitted{Bundle: b.Name, Bound: bound, Report: b.Report, entries: b.Entries}, err
}

// admitEntries is §13f.2's first road: the bytes of every entry a direct
// read of a directory supplied (the lift stored them) are admitted for that
// entry in repo.
func (h *Host) admitEntries(repo Repo, entries filebundle.Entries) error {
	prefix := VersionedPrefix(h.Me(), repo)
	alg := entity.DefaultHashAlgorithm()
	for rel, e := range filebundle.Bindings(entries) {
		ent, err := e.Entity(alg)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", ErrBundle, rel, err)
		}
		if err := h.admitted().Admit(prefix, ent.ContentHash); err != nil {
			return err
		}
	}
	return nil
}

package repos

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// A publisher's repositories, read from the publisher, live (§3.2): this
// peer or another, through system/tree get there. Keys are the publisher's
// own, relative to their peer. A refusal keeps its code (RefusedError): a
// reader who is not granted a repository reads why, never "it has none".

// Catalog is publisher's catalog: where its blobs are bound, and every row
// as a reader makes of it. ok is false when the publisher has none.
func (h *Host) Catalog(ctx context.Context, publisher string) (ns string, rows []CatalogRow, ok bool, err error) {
	e, err := h.Read(ctx, publisher, CatalogKey())
	if err != nil || e == nil {
		return "", nil, false, err
	}
	ns, rows, err = ReadCatalog(*e)
	return ns, rows, err == nil, err
}

// RepoOf is publisher's repository record id; ErrNotFound when there is none.
func (h *Host) RepoOf(ctx context.Context, publisher string, id RepoID) (Repo, error) {
	e, err := h.Read(ctx, publisher, RepoKey(id))
	if err != nil {
		return Repo{}, err
	}
	if e == nil {
		return Repo{}, ErrNotFound
	}
	return RepoFromEntity(*e)
}

// RefKey is the peer-relative key of a branch ref of repo on publisher:
// `system/revision/{H}/branches/{name}`, {H} the hash of the versioned
// prefix as the record declares it (§3.2, §13.2).
func RefKey(publisher string, repo Repo, branch BranchName) string {
	return "system/revision/" + revision.PrefixHash(VersionedPrefix(publisher, repo)) + "/branches/" + string(branch)
}

// Head is the version repo's default branch names in publisher's refs
// (§3.2, §13.3); zero when there is no such branch. ⛔ The log is never
// asked: it is an index, not the authority (§5.2).
func (h *Host) Head(ctx context.Context, publisher string, repo Repo) (hash.Hash, error) {
	e, err := h.Read(ctx, publisher, RefKey(publisher, repo, repo.DefaultBranch))
	if err != nil || e == nil {
		return hash.Hash{}, err
	}
	return e.ContentHash, nil
}

// LogEntry is one version on a log page, and what may be said about who
// made it. Commit is nil when there is no record: an unknown author and no
// message (§3.3.3).
type LogEntry struct {
	Version hash.Hash
	Commit  *CommitRead
}

// LogView is one page of a repository's log, newest first (§5.1).
type LogView struct {
	Head    LogHead
	Page    uint64
	Entries []LogEntry
}

// Log is page (the newest, Head.Current, when nil) of publisher's log for
// id, each version's commit record read as §3.3.1 says. ok is false when the
// publisher keeps no log for it.
func (h *Host) Log(ctx context.Context, publisher string, id RepoID, page *uint64) (LogView, bool, error) {
	he, err := h.Read(ctx, publisher, LogHeadKey(id))
	if err != nil || he == nil {
		return LogView{}, false, err
	}
	head, err := LogHeadFromEntity(*he)
	if err != nil {
		return LogView{}, false, err
	}
	n := head.Current
	if page != nil {
		n = *page
	}
	view := LogView{Head: head, Page: n}
	pe, err := h.Read(ctx, publisher, LogPageKey(id, n))
	if err != nil || pe == nil {
		return view, true, err
	}
	p, err := LogPageFromEntity(*pe, n)
	if err != nil {
		return view, true, err
	}
	for _, v := range p.Versions {
		entry := LogEntry{Version: v}
		ce, err := h.Read(ctx, publisher, CommitKey(v))
		if err != nil {
			return view, true, err
		}
		if ce != nil {
			sig, err := h.Read(ctx, publisher, SignatureKey(publisher, ce.ContentHash))
			if err != nil {
				return view, true, err
			}
			r := ReadCommit(publisher, v, *ce, sig)
			entry.Commit = &r
		}
		view.Entries = append(view.Entries, entry)
	}
	return view, true, nil
}

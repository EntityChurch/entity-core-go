package repos

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// Why an act on a repository did not happen. Nothing is partial except
// where the act's own doc says so.
var (
	// ErrExists: a repository with this id is already here.
	ErrExists = errors.New("repos: a repository with this id is already here")
	// ErrNotFound: no repository with this id is here.
	ErrNotFound = errors.New("repos: no repository with this id is here")
	// ErrRefused: an operation the act composes answered with a refusal.
	ErrRefused = errors.New("repos: refused")
	// ErrBundle: what was to be bound or read is not a well-formed file
	// bundle (FILE-BUNDLE §2.1, §2.2), or is not held.
	ErrBundle = errors.New("repos: not a file bundle")
)

// DefaultContentNamespace is where a new catalog says the blobs its
// repositories name are bound. ⚠ Ours, and rust's: §3.4 asks a catalog to say
// and names no default. A catalog that exists keeps its own.
const DefaultContentNamespace = "repos"

// Host is a repository's holder: the peer whose tree the records and the
// prefix are bound in. Every act is the peer's own (core -C Am. 1): the host
// code that holds the peer starts it, at nobody's request, so it dispatches
// as PeerOwnAct and every write goes through `system/tree` `put`, where the
// tree's hooks and subscriptions see it (never around them).
type Host struct {
	p     *peer.Peer
	bases Bases

	admitOnce sync.Once
	admit     Admitted
}

// On is the host for p. Its directories' bases are held in memory until
// SetBases says where else.
func On(p *peer.Peer) *Host { return &Host{p: p, bases: &MemoryBases{}} }

// Me is this peer's id.
func (h *Host) Me() string { return string(h.p.PeerID()) }

// Signer is this peer, as the signer of its own records.
func (h *Host) Signer() Signer {
	return PeerSigner{ID: h.p.PeerID(), Key: h.p.Keypair(), Ident: h.p.Identity()}
}

// Committed is what a create or a commit made.
type Committed struct {
	// Version is the new version (the system/revision/entry), or the head
	// when nothing changed (REVISION §6.2 dedup).
	Version hash.Hash
	// Commit is the commit record's hash, when one was written by this act.
	Commit hash.Hash
	// Unchanged: the prefix binds what the head already holds, so the
	// commit made no version. No commit record is written for it: the
	// head's is immutable once written (§3.3).
	Unchanged bool
}

// Create creates repo here (§3.1, §13.3): it commits what is bound under the
// prefix as the first version, creates default_branch from it and checks it
// out, so later commits advance it; then writes the commit record (when
// there is a message), the repository record, its catalog row, the first
// log page and the version's listing (Am. 4 §13a.1).
//
// Refused before anything is written when the record would not be
// conformant (§2.1's prefix, the id), or a repository with this id is
// already here. ⛔ That check is load-bearing: without it the branch create
// still refuses a second create (409), but only after committing a version.
// ⚠ A refusal after the first commit leaves that version in the prefix's
// history with no record naming it: a valid version with no author
// (§3.3.3); a retry commits again.
func (h *Host) Create(ctx context.Context, repo Repo, message *string, nowMs uint64) (Committed, error) {
	if err := repo.CheckWritable(); err != nil {
		return Committed{}, err
	}
	me := h.Me()
	if have, err := h.Read(ctx, me, RepoKey(repo.ID)); err != nil {
		return Committed{}, err
	} else if have != nil {
		return Committed{}, fmt.Errorf("%w: %s", ErrExists, repo.ID)
	}
	prefix := VersionedPrefix(me, repo)
	if err := h.configure(ctx, repo); err != nil {
		return Committed{}, err
	}
	cr, err := h.revisionCommit(ctx, prefix)
	if err != nil {
		return Committed{}, err
	}
	branch, err := types.RevisionBranchParamsData{
		Prefix: prefix, Action: "create", Name: string(repo.DefaultBranch), From: cr.Version,
	}.ToEntity()
	if err != nil {
		return Committed{}, err
	}
	if _, err := h.revision(ctx, "branch", branch, prefix); err != nil {
		return Committed{}, err
	}
	checkout, err := types.RevisionCheckoutParamsData{Prefix: prefix, Branch: string(repo.DefaultBranch)}.ToEntity()
	if err != nil {
		return Committed{}, err
	}
	if _, err := h.revision(ctx, "checkout", checkout, prefix); err != nil {
		return Committed{}, err
	}

	out := Committed{Version: cr.Version}
	if out.Commit, err = h.annotate(ctx, cr.Version, message, nowMs); err != nil {
		return out, err
	}
	record, err := repo.Entity()
	if err != nil {
		return out, err
	}
	if err := h.Put(ctx, RepoKey(repo.ID), record); err != nil {
		return out, err
	}
	if err := h.catalogSet(ctx, repo, record.ContentHash); err != nil {
		return out, err
	}
	if err := h.appendLog(ctx, repo.ID, cr.Version, nowMs); err != nil {
		return out, err
	}
	_, err = h.KeepListing(ctx, cr.Version)
	return out, err
}

// Commit commits what is bound under repo's prefix now, as a new version on
// the checked-out branch, with a commit record when there is a message; puts
// it at the front of the log and keeps its listing (Am. 4 §13a.1). When the
// prefix binds what the head holds it makes no version (REVISION §6.2) and
// writes no record: Unchanged.
func (h *Host) Commit(ctx context.Context, id RepoID, message *string, nowMs uint64) (Committed, error) {
	repo, err := h.Repo(ctx, id)
	if err != nil {
		return Committed{}, err
	}
	me := h.Me()
	prefix := VersionedPrefix(me, repo)
	if err := h.configure(ctx, repo); err != nil {
		return Committed{}, err
	}
	before, _ := h.head(ctx, prefix)
	cr, err := h.revisionCommit(ctx, prefix)
	if err != nil {
		return Committed{}, err
	}
	if !before.IsZero() && cr.Version == before {
		return Committed{Version: cr.Version, Unchanged: true}, nil
	}
	out := Committed{Version: cr.Version}
	if out.Commit, err = h.annotate(ctx, cr.Version, message, nowMs); err != nil {
		return out, err
	}
	if err := h.appendLog(ctx, id, cr.Version, nowMs); err != nil {
		return out, err
	}
	_, err = h.KeepListing(ctx, cr.Version)
	return out, err
}

// Repo reads this peer's repository id; ErrNotFound when it is not here.
func (h *Host) Repo(ctx context.Context, id RepoID) (Repo, error) {
	e, err := h.Read(ctx, h.Me(), RepoKey(id))
	if err != nil {
		return Repo{}, err
	}
	if e == nil {
		return Repo{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return RepoFromEntity(*e)
}

// annotate writes a commit record for version when there is something to
// say. §3.3.3: a version with none is valid, with an unknown author and no
// message, so no record is minted to fill the gap. A record already bound at
// the key is left as it is: a writer binds it once (Am. 7 §13d.1, C25).
func (h *Host) annotate(ctx context.Context, version hash.Hash, message *string, nowMs uint64) (hash.Hash, error) {
	if message == nil {
		return hash.Hash{}, nil
	}
	me := h.Me()
	if have, err := h.Read(ctx, me, CommitKey(version)); err != nil {
		return hash.Hash{}, err
	} else if have != nil {
		return hash.Hash{}, nil
	}
	at := nowMs
	m, err := MintCommit(h.Signer(), Commit{Version: version, Author: me, Message: message, AuthoredAt: &at})
	if err != nil {
		return hash.Hash{}, err
	}
	return m.Hash, h.bindMinted(ctx, m)
}

// bindMinted binds a minted record and then keeps its signature at the
// invariant pointer, through system/signature:keep's own road (core §3.5):
// the record first, since keep refuses a signature over bytes not held.
func (h *Host) bindMinted(ctx context.Context, m Minted) error {
	if err := h.Put(ctx, m.Key, m.Record); err != nil {
		return err
	}
	cs, li := h.p.Store(), h.p.LocationIndex()
	if _, err := handler.Keep(cs, li, li.Set, m.Signature, h.p.Identity()); err != nil {
		return fmt.Errorf("repos: keep the signature over %s: %w", m.Key, err)
	}
	return nil
}

// catalogSet sets repo's row in this peer's catalog. A catalog with a row
// that does not read is not rewritten: rewriting it would drop that row, and
// with it a repository someone can still reach.
func (h *Host) catalogSet(ctx context.Context, repo Repo, record hash.Hash) error {
	cat := Catalog{ContentNamespace: DefaultContentNamespace}
	have, err := h.Read(ctx, h.Me(), CatalogKey())
	if err != nil {
		return err
	}
	if have != nil {
		ns, rows, err := ReadCatalog(*have)
		if err != nil {
			return err
		}
		cat.ContentNamespace = ns
		for _, r := range rows {
			if r.Entry == nil {
				return fmt.Errorf("%w: the catalog has a row that does not read; not rewritten", ErrMalformed)
			}
			cat.Entries = append(cat.Entries, *r.Entry)
		}
	}
	name := repo.Name
	cat = cat.WithEntry(CatalogEntry{ID: repo.ID, Repo: record, Name: &name, Description: repo.Description})
	e, err := cat.Entity()
	if err != nil {
		return err
	}
	return h.Put(ctx, CatalogKey(), e)
}

func (h *Host) appendLog(ctx context.Context, id RepoID, version hash.Hash, nowMs uint64) error {
	me := h.Me()
	var head *LogHead
	var page *LogPage
	if e, err := h.Read(ctx, me, LogHeadKey(id)); err != nil {
		return err
	} else if e != nil {
		lh, err := LogHeadFromEntity(*e)
		if err != nil {
			return err
		}
		head = &lh
		if pe, err := h.Read(ctx, me, LogPageKey(id, lh.Current)); err != nil {
			return err
		} else if pe != nil {
			lp, err := LogPageFromEntity(*pe, lh.Current)
			if err != nil {
				return err
			}
			page = &lp
		}
	}
	writes, err := AppendLog(id, head, page, version, nowMs)
	if err != nil {
		return err
	}
	for _, w := range writes {
		if err := h.Put(ctx, w.Key, w.Entity); err != nil {
			return err
		}
	}
	return nil
}

// head is the version prefix's head names on this peer, zero when none.
// configure makes the prefix's system/revision config carry exactly the
// record's exclude (Am. 7 §13d.2): set when they differ, the config's other
// members kept; none written when the record excludes nothing and there is
// no config. So a commit of what is bound under the prefix, by whatever put
// it there, holds what a commit of the directory would.
func (h *Host) configure(ctx context.Context, repo Repo) error {
	prefix := VersionedPrefix(h.Me(), repo)
	var cfg types.RevisionConfigData
	e, err := h.Read(ctx, h.Me(), revision.ConfigPath(revision.PrefixHash(prefix)))
	if err != nil {
		return err
	}
	if e != nil {
		if cfg, err = types.RevisionConfigDataFromEntity(*e); err != nil {
			return fmt.Errorf("%w: the prefix's revision config: %v", ErrRefused, err)
		}
	} else if len(repo.Exclude) == 0 {
		return nil
	}
	if slices.Equal(cfg.Exclude, repo.Exclude) || (len(cfg.Exclude) == 0 && len(repo.Exclude) == 0) {
		return nil
	}
	cfg.Prefix = prefix
	cfg.Exclude = nil
	if len(repo.Exclude) > 0 {
		cfg.Exclude = append([]string(nil), repo.Exclude...)
	}
	params, err := types.RevisionConfigParamsData{Name: "app/repos/" + string(repo.ID), Action: "set", Config: &cfg}.ToEntity()
	if err != nil {
		return err
	}
	_, err = h.revision(ctx, "config", params, prefix)
	return err
}

func (h *Host) head(ctx context.Context, prefix string) (hash.Hash, error) {
	e, err := h.Read(ctx, h.Me(), "system/revision/"+revision.PrefixHash(prefix)+"/head")
	if err != nil || e == nil {
		return hash.Hash{}, err
	}
	return e.ContentHash, nil
}

func (h *Host) revisionCommit(ctx context.Context, prefix string) (types.RevisionCommitResultData, error) {
	params, err := types.RevisionCommitParamsData{Prefix: prefix}.ToEntity()
	if err != nil {
		return types.RevisionCommitResultData{}, err
	}
	resp, err := h.revision(ctx, "commit", params, prefix)
	if err != nil {
		return types.RevisionCommitResultData{}, err
	}
	return types.RevisionCommitResultDataFromEntity(resp.Result)
}

// revision is one system/revision operation on this peer.
func (h *Host) revision(ctx context.Context, op string, params entity.Entity, prefix string) (*handler.Response, error) {
	return h.Exec(ctx, h.Me(), "system/revision", op, params, prefix)
}

// Exec dispatches one operation as this peer's own act, at peer (this one
// or another, over the link) on resource, and refuses a non-2xx answer with
// its code. ⚠ A refusal arrives as a status, not a Go error, so the status
// is checked here and nowhere else.
func (h *Host) Exec(ctx context.Context, peerID, target, op string, params entity.Entity, resource string) (*handler.Response, error) {
	return h.exec(ctx, peerID, target, op, params, resource, nil)
}

// execCarrying is Exec at this peer, carrying entities in the operation
// (what a merge of a version this peer built is supplied).
func (h *Host) execCarrying(ctx context.Context, target, op string, params entity.Entity, resource string, carried map[hash.Hash]entity.Entity) (*handler.Response, error) {
	return h.exec(ctx, h.Me(), target, op, params, resource, carried)
}

func (h *Host) exec(ctx context.Context, peerID, target, op string, params entity.Entity, resource string, carried map[hash.Hash]entity.Entity) (*handler.Response, error) {
	resp, err := h.p.Dispatcher().DispatchLocalExecute(ctx, protocol.LocalExecuteRequest{
		URI:        "entity://" + peerID + "/" + target,
		Operation:  op,
		Params:     params,
		Resource:   &types.ResourceTarget{Targets: []string{resource}},
		RequestID:  fmt.Sprintf("repos-%s-%d", op, time.Now().UnixNano()),
		Included:   carried,
		PeerOwnAct: true,
	})
	if err != nil {
		return nil, fmt.Errorf("repos: %s:%s at %s: %w", target, op, peerID, err)
	}
	if resp.Status >= 300 {
		return resp, &RefusedError{Target: target, Op: op, Status: resp.Status, Code: errorCode(resp.Result.Data)}
	}
	return resp, nil
}

// RefusedError is an operation's refusal, its status and code kept: a reader
// who is not granted a repository reads why, never "it has none".
type RefusedError struct {
	Target, Op string
	Status     uint
	Code       string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("repos: %s:%s refused %d %s", e.Target, e.Op, e.Status, e.Code)
}

func (e *RefusedError) Unwrap() error { return ErrRefused }

// Put binds e at this peer's peer-relative key, through system/tree put.
func (h *Host) Put(ctx context.Context, key string, e entity.Entity) error {
	raw, err := ecf.Encode(e)
	if err != nil {
		return err
	}
	params, err := types.PutRequestData{Entity: cbor.RawMessage(raw)}.ToEntity()
	if err != nil {
		return err
	}
	_, err = h.Exec(ctx, h.Me(), "system/tree", "put", params, "/"+h.Me()+"/"+key)
	return err
}

// Remove unbinds this peer's absolute path, through system/tree put with no
// entity (core §3.9: absent is a removal).
func (h *Host) Remove(ctx context.Context, abs string) error {
	params, err := types.PutRequestData{}.ToEntity()
	if err != nil {
		return err
	}
	_, err = h.Exec(ctx, h.Me(), "system/tree", "put", params, abs)
	return err
}

// Read is the entity bound at peerID's peer-relative key, read through
// system/tree get there (this peer or over the link); nil when nothing is
// bound. Any other refusal is an error that keeps its code.
func (h *Host) Read(ctx context.Context, peerID, key string) (*entity.Entity, error) {
	params, err := types.GetRequestData{}.ToEntity()
	if err != nil {
		return nil, err
	}
	resp, err := h.Exec(ctx, peerID, "system/tree", "get", params, "/"+peerID+"/"+key)
	var refused *RefusedError
	if errors.As(err, &refused) && refused.Status == 404 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e := resp.Result
	return &e, nil
}

func errorCode(raw cbor.RawMessage) string {
	var ed types.ErrorData
	if len(raw) == 0 || ecf.Decode(raw, &ed) != nil {
		return ""
	}
	return ed.Code
}

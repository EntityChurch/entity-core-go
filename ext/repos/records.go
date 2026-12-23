// Package repos is APP-CONVENTION-REPOS (DRAFT 5 + Amendments 3–7): a
// repository is a revision-versioned prefix, and the records beside it say
// what the revision extension leaves to a convention — who made a version,
// what they said about it, and what the prefix is called.
//
// It adds no operation and no wire form. Every act here composes ones the
// substrate specifies (§5a): `system/revision` commit, branch, checkout,
// fetch and fetch-entities; puts at the record keys; a detached signature at
// the invariant pointer; and, for a file's bytes, CONTENT §4's handler-centric
// get-request at the file's own path (serve.go).
//
//   - records.go — the repository, commit, catalog, log and listing records
//     and their keys (§2, §3, §5.1, §13a.1).
//   - attribution.go — a commit or listing record minted with its detached
//     signature, and read back as attributed, unattributed or refused
//     (§3.3.1, C5, C6).
//   - offer.go — whether an offered head is newer or only different (§3.2.1).
//   - log.go — a version put at the front of the paged log (§5.1).
//   - act.go — creating a repository and committing to one, on the peer that
//     holds it (§13.3).
//   - bundle.go — a file bundle bound under the prefix exactly, and a version
//     read back as one with its bundle name (§2.2, §7).
//   - dir.go — committing a directory on the peer whose disk holds it (§2.2,
//     Am. 6 §13c.1: a direct read), less the record's exclude (Am. 7 §13d.2).
//   - serve.go — `app/repos` `get-request`: a file's bytes, through the file.
//   - read.go, live.go — a publisher's catalog, head, log and a version's
//     files, read from the publisher over the link (§3.2, §4.1).
//
// The second implementation of these rules is core-rust's
// bindings/sdk-conventions/repos (entity-sdk-repos). Where the draft leaves a
// builder a choice, this package takes rust's reading and says so at the
// site, so two hosts version one directory alike and read each other's
// repositories. A divergence found by running both is a finding, never a vote.
package repos

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// The record types (§3.1, §3.3, §3.4, §5.1, §13a.1). ⚠ `app/repos/…` also
// spells the tree namespace this convention owns: two namespaces, one
// spelling (§2).
const (
	TypeRepo     = "app/repos/repo"
	TypeCommit   = "app/repos/commit"
	TypeCatalog  = "app/repos/catalog"
	TypeLogHead  = "app/repos/log-head"
	TypeLogPage  = "app/repos/log-page"
	TypeListing  = "app/repos/listing"
	reposKey     = "app/repos"
	recordsDir   = reposKey + "/"
	catalogKey   = reposKey + "/catalog"
	commitsDir   = reposKey + "/commits/"
	listingsDir  = reposKey + "/listings/"
	signatureDir = "system/signature/"
)

// Every key below is PEER-RELATIVE: the publisher (or, for a commit or a
// listing, the peer that wrote it) is the first segment of the absolute
// path, and is never a field (§2).

// CatalogKey is `app/repos/catalog`, the one mutable pointer (§2).
func CatalogKey() string { return catalogKey }

// RepoKey is `app/repos/{repo_id}/repo`. A repository's identity is this
// path under its publisher (§2).
func RepoKey(id RepoID) string { return recordsDir + string(id) + "/repo" }

// CommitKey is `app/repos/commits/{version_hex}`, keyed by the version alone
// (§3.3): any reader holding a version and an author constructs it, in the
// upstream and in every fork that mounts the version.
func CommitKey(version hash.Hash) string { return commitsDir + hexOf(version) }

// ListingKey is `app/repos/listings/{version_hex}` (§13a.1), keyed as a
// commit record is.
func ListingKey(version hash.Hash) string { return listingsDir + hexOf(version) }

// LogHeadKey is `app/repos/{repo_id}/log` (§5.1).
func LogHeadKey(id RepoID) string { return recordsDir + string(id) + "/log" }

// LogPageKey is `app/repos/{repo_id}/log/{page}`: the key is the page
// number (§5.1: pages are addressed by key, never chained by hash).
func LogPageKey(id RepoID, page uint64) string { return fmt.Sprintf("%s/%d", LogHeadKey(id), page) }

// SignatureKey is a detached signature's peer-relative key under its signer,
// `system/signature/{hex}`: the invariant pointer (SYSTEM-DATA-EXCHANGE
// §2.2), derived from the kernel's own builder.
func SignatureKey(signer string, target hash.Hash) string {
	return strings.TrimPrefix(types.InvariantSignaturePath(signer, target), "/"+signer+"/")
}

// hexOf is a hash's lowercase hex WITH its format byte, the form an
// invariant pointer and these keys take (66 characters for SHA-256).
func hexOf(h hash.Hash) string { return hex.EncodeToString(h.Bytes()) }

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

// The refusals a record can earn. Each names whose defect it is; the
// message carries the particulars.
var (
	// ErrNotARecord: not the type asked for.
	ErrNotARecord = errors.New("repos: not that record type")
	// ErrMalformed: an unreadable body, or a required field missing or
	// ill-typed. A present optional field of the wrong type is this, never
	// absent.
	ErrMalformed = errors.New("repos: malformed record")
	// ErrBadRepoID: §2's `[a-z0-9]+(-[a-z0-9]+)*`.
	ErrBadRepoID = errors.New("repos: not a repository id (a-z, 0-9 and single hyphens)")
	// ErrBadBranchName: §3.1's `[a-z0-9]+([._-][a-z0-9]+)*`.
	ErrBadBranchName = errors.New("repos: not a branch name (a-z, 0-9, and . _ - between them)")
	// ErrReservedRepoID: Am. 5 (§13b): `commits`, `listings` and `catalog`
	// are the names §2 binds beside the repositories. A writer refuses one;
	// a reader that meets one reads it as no repository.
	ErrReservedRepoID = errors.New("repos: a name this convention uses beside repositories")
	// ErrEmptyPrefix: §3.1.1, Q1: the prefix is declared, never "".
	ErrEmptyPrefix = errors.New("repos: a repository versions a prefix, and none was given")
	// ErrPrefixHoldsTheRecords: ⛔ §2.1 (C2): a record bound inside the
	// prefix the repository versions breaks convergence, so a prefix that
	// holds `app/repos/`, or lies inside it, is refused.
	ErrPrefixHoldsTheRecords = errors.New("repos: the prefix would hold the repository's own records, which breaks convergence")
	// ErrBadPrefix: a prefix segment a tree path does not admit (core §1.4).
	// Ours: rust checks only §2.1.
	ErrBadPrefix = errors.New("repos: the prefix is not a tree path")
	// ErrAuthorIsNotTheSigner: §3.3.1 (C6) on the writer: the author is not
	// this peer.
	ErrAuthorIsNotTheSigner = errors.New("repos: the record's author is not the peer that would sign it")
	// ErrSignedBySomeoneElse: §3.3.1 (C6) on the reader: the detached
	// signature names another identity than the record's author. A different
	// claim, so the record is refused rather than shown unattributed.
	ErrSignedBySomeoneElse = errors.New("repos: the record is signed by someone other than its author")
	// ErrAuthorIsNotTheNamespace: §2: a record found under one peer that
	// names another as its author.
	ErrAuthorIsNotTheNamespace = errors.New("repos: a record names an author other than the peer it is under")
	// ErrVersionIsNotTheKey: §3.3, §13a.1: the record at
	// `…/{version_hex}` describes another version.
	ErrVersionIsNotTheKey = errors.New("repos: the record describes another version than its key")
	// ErrPageIsNotTheKey: §5.1: `page` MUST equal its key.
	ErrPageIsNotTheKey = errors.New("repos: a log page is not the page its key names")
	// ErrUpstreamNotPinned: §3.1: `upstream` is a pinned-ref.
	ErrUpstreamNotPinned = errors.New("repos: upstream must be a pinned reference")
	// ErrBadExclude: Am. 7 §13d.2: each `exclude` pattern is one of
	// EXTENSION-REVISION §2.4's four forms (§4.4.17 V6).
	ErrBadExclude = errors.New("repos: an exclude pattern is not one of EXTENSION-REVISION §2.4's four forms")
)

// ---------------------------------------------------------------------------
// The two names
// ---------------------------------------------------------------------------

var (
	repoIDPattern     = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	branchNamePattern = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*$`)
)

// RepoID is a `repo-id` (§2), unique within its publisher.
type RepoID string

// ParseRepoID admits an id §2's pattern admits and Am. 5 does not reserve.
// One rule for reading and writing: a reserved id is no repository either way.
func ParseRepoID(s string) (RepoID, error) {
	if !repoIDPattern.MatchString(s) {
		return "", fmt.Errorf("%w: %q", ErrBadRepoID, s)
	}
	switch s {
	case "commits", "listings", "catalog":
		return "", fmt.Errorf("%w: %q", ErrReservedRepoID, s)
	}
	return RepoID(s), nil
}

// BranchName is a `branch-name` (§3.1).
type BranchName string

// ParseBranchName admits §3.1's pattern.
func ParseBranchName(s string) (BranchName, error) {
	if !branchNamePattern.MatchString(s) {
		return "", fmt.Errorf("%w: %q", ErrBadBranchName, s)
	}
	return BranchName(s), nil
}

// ---------------------------------------------------------------------------
// §3.1 — the repository record
// ---------------------------------------------------------------------------

// PinnedRef is APP-CONVENTION-REFERENCE §2.1's `pinned-ref`, the shape
// §3.1's `upstream` takes. `at` and `via` are carried as they arrived.
type PinnedRef struct {
	Peer string
	Hash hash.Hash
	At   cbor.RawMessage
	Via  cbor.RawMessage
}

type pinnedRefWire struct {
	Tag  string          `cbor:"tag"`
	Peer string          `cbor:"peer"`
	Hash hash.Hash       `cbor:"hash"`
	At   cbor.RawMessage `cbor:"at,omitempty"`
	Via  cbor.RawMessage `cbor:"via,omitempty"`
}

// Repo is `app/repos/repo` (§3.1).
type Repo struct {
	ID          RepoID
	Name        string
	Description *string
	// Prefix is the versioned tree prefix, e.g. "wt/" (§3.1.1). A consumer
	// reads it and never assumes one.
	Prefix        string
	DefaultBranch BranchName
	// Readme is a path inside Prefix, relative to it.
	Readme *string
	// License is an SPDX identifier, or a path inside Prefix.
	License *string
	// Upstream is set when this repository is a fork (§4.3). Nothing
	// depends on it.
	Upstream *PinnedRef
	// Exclude is which paths of the prefix no version holds (Am. 7 §13d.2):
	// patterns relative to Prefix in EXTENSION-REVISION §2.4's glob_match.
	// Every committer builds every version under exactly these, and none of
	// its own; nil (and empty, which encodes the same) excludes nothing.
	Exclude []string
}

type repoWire struct {
	ID            string         `cbor:"id"`
	Name          string         `cbor:"name"`
	Description   *string        `cbor:"description,omitempty"`
	Prefix        string         `cbor:"prefix"`
	DefaultBranch string         `cbor:"default_branch"`
	Readme        *string        `cbor:"readme,omitempty"`
	License       *string        `cbor:"license,omitempty"`
	Upstream      *pinnedRefWire `cbor:"upstream,omitempty"`
	Exclude       []string       `cbor:"exclude,omitempty"`
}

// CheckWritable is what a record this peer may write must be: an id it may
// mint and a prefix declared beside the records.
func (r Repo) CheckWritable() error {
	if _, err := ParseRepoID(string(r.ID)); err != nil {
		return err
	}
	if _, err := ParseBranchName(string(r.DefaultBranch)); err != nil {
		return err
	}
	if err := CheckPrefix(r.Prefix); err != nil {
		return err
	}
	if len(r.Exclude) > 0 && !strings.HasSuffix(r.Prefix, "/") {
		// The prefix's system/revision config carries the patterns
		// (§13d.2), and a config's prefix ends with "/" (REVISION H-5
		// rule 4); the commit's prefix is the config's only then.
		return fmt.Errorf("%w: a prefix that declares exclude ends with \"/\", got %q", ErrBadExclude, r.Prefix)
	}
	return CheckExclude(r.Exclude)
}

// CheckExclude is Am. 7 §13d.2: every pattern is one of §2.4's four forms.
func CheckExclude(patterns []string) error {
	for _, p := range patterns {
		if !revision.ValidExcludePattern(p) {
			return fmt.Errorf("%w: %q", ErrBadExclude, p)
		}
	}
	return nil
}

// Entity encodes the record.
func (r Repo) Entity() (entity.Entity, error) {
	w := repoWire{
		ID: string(r.ID), Name: r.Name, Description: r.Description, Prefix: r.Prefix,
		DefaultBranch: string(r.DefaultBranch), Readme: r.Readme, License: r.License,
	}
	if err := CheckExclude(r.Exclude); err != nil {
		return entity.Entity{}, err
	}
	if len(r.Exclude) > 0 {
		w.Exclude = r.Exclude
	}
	if r.Upstream != nil {
		if r.Upstream.Peer == "" || r.Upstream.Hash.IsZero() {
			return entity.Entity{}, ErrUpstreamNotPinned
		}
		w.Upstream = &pinnedRefWire{Tag: "pin", Peer: r.Upstream.Peer, Hash: r.Upstream.Hash, At: r.Upstream.At, Via: r.Upstream.Via}
	}
	return encode(TypeRepo, w)
}

// RepoFromEntity decodes a repository record.
func RepoFromEntity(e entity.Entity) (Repo, error) {
	m, err := body(e, TypeRepo)
	if err != nil {
		return Repo{}, err
	}
	var r Repo
	var id, branch string
	if id, err = m.text("id"); err != nil {
		return Repo{}, err
	}
	if r.ID, err = ParseRepoID(id); err != nil {
		return Repo{}, err
	}
	if r.Name, err = m.text("name"); err != nil {
		return Repo{}, err
	}
	if r.Prefix, err = m.text("prefix"); err != nil {
		return Repo{}, err
	}
	if branch, err = m.text("default_branch"); err != nil {
		return Repo{}, err
	}
	if r.DefaultBranch, err = ParseBranchName(branch); err != nil {
		return Repo{}, err
	}
	for _, f := range []struct {
		key string
		dst **string
	}{{"description", &r.Description}, {"readme", &r.Readme}, {"license", &r.License}} {
		if *f.dst, err = m.optText(f.key); err != nil {
			return Repo{}, err
		}
	}
	if raw, ok := m["upstream"]; ok {
		var w pinnedRefWire
		if ecf.Decode(raw, &w) != nil {
			return Repo{}, fmt.Errorf("%w: upstream", ErrMalformed)
		}
		if w.Tag != "pin" || w.Peer == "" || w.Hash.IsZero() {
			return Repo{}, ErrUpstreamNotPinned
		}
		r.Upstream = &PinnedRef{Peer: w.Peer, Hash: w.Hash, At: w.At, Via: w.Via}
	}
	if raw, ok := m["exclude"]; ok {
		var ex []string
		if !isMajor(raw, 4) || ecf.Decode(raw, &ex) != nil {
			return Repo{}, fmt.Errorf("%w: exclude", ErrMalformed)
		}
		if err := CheckExclude(ex); err != nil {
			return Repo{}, err
		}
		if len(ex) > 0 {
			r.Exclude = ex
		}
	}
	if len(r.Exclude) > 0 && !strings.HasSuffix(r.Prefix, "/") {
		// Am. 8 §13e.3: a reader refuses it as a writer does; no peer can
		// write the config it asks for (REVISION §4.4.17 V1).
		return Repo{}, fmt.Errorf("%w: a prefix that declares exclude ends with \"/\", got %q", ErrBadExclude, r.Prefix)
	}
	return r, nil
}

// CheckPrefix is §3.1.1 and §2.1: a prefix is declared (Q1: never "") and
// lies beside this convention's records, neither holding them nor inside
// them.
func CheckPrefix(prefix string) error {
	p := strings.TrimPrefix(prefix, "/")
	if p == "" {
		return ErrEmptyPrefix
	}
	for _, seg := range strings.Split(strings.TrimSuffix(p, "/"), "/") {
		if !store.IsSafePathSegment(seg) {
			return fmt.Errorf("%w: %q", ErrBadPrefix, prefix)
		}
	}
	dir := p
	if !strings.HasSuffix(dir, "/") {
		dir += "/"
	}
	if strings.HasPrefix(recordsDir, dir) || strings.HasPrefix(dir, recordsDir) {
		return fmt.Errorf("%w: %q", ErrPrefixHoldsTheRecords, prefix)
	}
	return nil
}

// VersionedPrefix is the prefix repo versions on peer, as REVISION names
// it: `/{peer}/{prefix}`, the declared prefix kept as written (§3.1.1), so
// its hash names the same refs at every reader. Rust's `versioned_prefix`.
func VersionedPrefix(peer string, repo Repo) string {
	return "/" + peer + "/" + strings.TrimPrefix(repo.Prefix, "/")
}

// PrefixDir is `/{peer}/{prefix}/` with exactly one slash at each end: where
// the repository's files are bound. Rust's `prefix_dir`.
func PrefixDir(peer string, repo Repo) string {
	return "/" + peer + "/" + strings.Trim(repo.Prefix, "/") + "/"
}

// ---------------------------------------------------------------------------
// §3.3 — the commit record
// ---------------------------------------------------------------------------

// Commit is `app/repos/commit` (§3.3): a leaf annotation on a version, never
// a link in a chain (§3.3.3). It names one version and nothing else, so it
// cannot become a second history.
type Commit struct {
	// Version is the system/revision/entry annotated. Hold-and-fetch: used
	// verbatim (§2.2).
	Version hash.Hash
	// Author MUST equal the signer (§3.3.1). Attribution is the signature,
	// never this field.
	Author  string
	Message *string
	// AuthoredAt is the author's clock, ms. It orders nothing (§3.3.2).
	AuthoredAt *uint64
}

type commitWire struct {
	Version    hash.Hash `cbor:"version"`
	Author     string    `cbor:"author"`
	Message    *string   `cbor:"message,omitempty"`
	AuthoredAt *uint64   `cbor:"authored_at,omitempty"`
}

// Entity encodes the record.
func (c Commit) Entity() (entity.Entity, error) {
	return encode(TypeCommit, commitWire{c.Version, c.Author, c.Message, c.AuthoredAt})
}

// CommitFromEntity decodes a commit record found under namespace at
// CommitKey(keyVersion). It refuses one that names another author (§2: the
// namespace is the author) or another version (§3.3: the key is derived from
// what it describes).
func CommitFromEntity(e entity.Entity, namespace string, keyVersion hash.Hash) (Commit, error) {
	m, err := body(e, TypeCommit)
	if err != nil {
		return Commit{}, err
	}
	var c Commit
	if c.Version, err = m.hash("version"); err != nil {
		return Commit{}, err
	}
	if c.Author, err = m.text("author"); err != nil {
		return Commit{}, err
	}
	if c.Message, err = m.optText("message"); err != nil {
		return Commit{}, err
	}
	if c.AuthoredAt, err = m.optUint("authored_at"); err != nil {
		return Commit{}, err
	}
	if c.Author != namespace {
		return Commit{}, fmt.Errorf("%w: a record under %s names %s", ErrAuthorIsNotTheNamespace, namespace, c.Author)
	}
	if c.Version != keyVersion {
		return Commit{}, fmt.Errorf("%w: the record at %s describes %s", ErrVersionIsNotTheKey, hexOf(keyVersion), hexOf(c.Version))
	}
	return c, nil
}

// ---------------------------------------------------------------------------
// §3.4 — the catalog
// ---------------------------------------------------------------------------

// Catalog is `app/repos/catalog` (§3.4). Author-bounded, so a flat list is
// correct.
type Catalog struct {
	// ContentNamespace is where the blobs these repositories name are bound.
	ContentNamespace string
	Entries          []CatalogEntry
}

// CatalogEntry is one row. Repo is authoritative; Name and Description are
// display copies.
type CatalogEntry struct {
	ID          RepoID
	Repo        hash.Hash
	Name        *string
	Description *string
}

type catalogEntryWire struct {
	ID          string    `cbor:"id"`
	Repo        hash.Hash `cbor:"repo"`
	Name        *string   `cbor:"name,omitempty"`
	Description *string   `cbor:"description,omitempty"`
}

type catalogWire struct {
	ContentNamespace string             `cbor:"content_namespace"`
	Entries          []catalogEntryWire `cbor:"entries"`
}

// WithEntry sets entry in the catalog, replacing a row with its id: what a
// writer does on create and on every change to a repository record.
func (c Catalog) WithEntry(entry CatalogEntry) Catalog {
	out := Catalog{ContentNamespace: c.ContentNamespace}
	for _, e := range c.Entries {
		if e.ID != entry.ID {
			out.Entries = append(out.Entries, e)
		}
	}
	out.Entries = append(out.Entries, entry)
	return out
}

// Entity encodes the catalog. §3.4's MUST NOT, on the writer: one id, one row.
func (c Catalog) Entity() (entity.Entity, error) {
	w := catalogWire{ContentNamespace: c.ContentNamespace, Entries: []catalogEntryWire{}}
	seen := map[RepoID]bool{}
	for _, e := range c.Entries {
		if seen[e.ID] {
			return entity.Entity{}, fmt.Errorf("%w: a catalog lists %s twice", ErrMalformed, e.ID)
		}
		seen[e.ID] = true
		w.Entries = append(w.Entries, catalogEntryWire{string(e.ID), e.Repo, e.Name, e.Description})
	}
	return encode(TypeCatalog, w)
}

// CatalogRow is what a reader makes of one catalog row: exactly one of the
// three fields is set.
type CatalogRow struct {
	Entry *CatalogEntry
	// Duplicated is an id listed twice: a publisher error for that id only
	// (§3.4), shown as broken, never as either entry, and every other row is
	// read.
	Duplicated RepoID
	// Unreadable is a row that does not decode; it costs that row only.
	Unreadable error
	Index      int
}

// ReadCatalog is the catalog as a reader shows it: every good row, each
// duplicated id once as broken, each undecodable row as itself, and none for
// a reserved id (Am. 5: no repository). Only a catalog whose own body does
// not decode is refused.
func ReadCatalog(e entity.Entity) (string, []CatalogRow, error) {
	m, err := body(e, TypeCatalog)
	if err != nil {
		return "", nil, err
	}
	ns, err := m.text("content_namespace")
	if err != nil {
		return "", nil, err
	}
	var raw []cbor.RawMessage
	if r, ok := m["entries"]; !ok || ecf.Decode(r, &raw) != nil {
		return "", nil, fmt.Errorf("%w: entries", ErrMalformed)
	}
	type decoded struct {
		e   CatalogEntry
		err error
	}
	rows := make([]decoded, len(raw))
	count := map[RepoID]int{}
	for i, r := range raw {
		rows[i].e, rows[i].err = catalogEntry(r)
		if rows[i].err == nil {
			count[rows[i].e.ID]++
		}
	}
	var out []CatalogRow
	said := map[RepoID]bool{}
	for i, r := range rows {
		switch {
		case errors.Is(r.err, ErrReservedRepoID):
			// Am. 5: a row naming a reserved id is no repository, not a broken one.
		case r.err != nil:
			out = append(out, CatalogRow{Unreadable: r.err, Index: i})
		case count[r.e.ID] > 1:
			if !said[r.e.ID] {
				said[r.e.ID] = true
				out = append(out, CatalogRow{Duplicated: r.e.ID, Index: i})
			}
		default:
			e := r.e
			out = append(out, CatalogRow{Entry: &e, Index: i})
		}
	}
	return ns, out, nil
}

func catalogEntry(raw cbor.RawMessage) (CatalogEntry, error) {
	m, err := fieldsOf(raw)
	if err != nil {
		return CatalogEntry{}, fmt.Errorf("%w: catalog entry is not a map", ErrMalformed)
	}
	var e CatalogEntry
	id, err := m.text("id")
	if err != nil {
		return CatalogEntry{}, err
	}
	if e.ID, err = ParseRepoID(id); err != nil {
		return CatalogEntry{}, err
	}
	if e.Repo, err = m.hash("repo"); err != nil {
		return CatalogEntry{}, err
	}
	if e.Name, err = m.optText("name"); err != nil {
		return CatalogEntry{}, err
	}
	if e.Description, err = m.optText("description"); err != nil {
		return CatalogEntry{}, err
	}
	return e, nil
}

// ---------------------------------------------------------------------------
// §5.1 — the log
// ---------------------------------------------------------------------------

// LogHead is `app/repos/log-head` (§5.1). Not the authority (§5.2): a reader
// that cannot fetch it walks `parents`, and never rejects a version for
// being unlisted.
type LogHead struct {
	Repo RepoID
	// Current is the highest page number in use.
	Current uint64
	// Oldest is the lowest page still published; 0 is written as absent.
	Oldest    uint64
	UpdatedAt uint64
}

type logHeadWire struct {
	Repo      string  `cbor:"repo"`
	Current   uint64  `cbor:"current"`
	Oldest    *uint64 `cbor:"oldest,omitempty"`
	UpdatedAt uint64  `cbor:"updated_at"`
}

// Entity encodes the head. An `oldest` of 0 is left out, as rust writes it.
func (h LogHead) Entity() (entity.Entity, error) {
	w := logHeadWire{Repo: string(h.Repo), Current: h.Current, UpdatedAt: h.UpdatedAt}
	if h.Oldest != 0 {
		o := h.Oldest
		w.Oldest = &o
	}
	return encode(TypeLogHead, w)
}

// LogHeadFromEntity decodes a log head.
func LogHeadFromEntity(e entity.Entity) (LogHead, error) {
	m, err := body(e, TypeLogHead)
	if err != nil {
		return LogHead{}, err
	}
	var h LogHead
	id, err := m.text("repo")
	if err != nil {
		return LogHead{}, err
	}
	if h.Repo, err = ParseRepoID(id); err != nil {
		return LogHead{}, err
	}
	if h.Current, err = m.uint("current"); err != nil {
		return LogHead{}, err
	}
	oldest, err := m.optUint("oldest")
	if err != nil {
		return LogHead{}, err
	}
	if oldest != nil {
		h.Oldest = *oldest
	}
	if h.UpdatedAt, err = m.uint("updated_at"); err != nil {
		return LogHead{}, err
	}
	return h, nil
}

// LogPage is `app/repos/log-page` (§5.1): versions newest-first as ordered
// by the publisher; never sorted here, and no page size is assumed.
type LogPage struct {
	Page      uint64
	Versions  []hash.Hash
	UpdatedAt uint64
}

type logPageWire struct {
	Page      uint64      `cbor:"page"`
	Versions  []hash.Hash `cbor:"versions"`
	UpdatedAt uint64      `cbor:"updated_at"`
}

// Entity encodes the page.
func (p LogPage) Entity() (entity.Entity, error) {
	v := p.Versions
	if v == nil {
		v = []hash.Hash{}
	}
	return encode(TypeLogPage, logPageWire{p.Page, v, p.UpdatedAt})
}

// LogPageFromEntity decodes the page bound at LogPageKey(_, key); one whose
// `page` is not its key is refused.
func LogPageFromEntity(e entity.Entity, key uint64) (LogPage, error) {
	m, err := body(e, TypeLogPage)
	if err != nil {
		return LogPage{}, err
	}
	var p LogPage
	if p.Page, err = m.uint("page"); err != nil {
		return LogPage{}, err
	}
	if p.Page != key {
		return LogPage{}, fmt.Errorf("%w: log page %d says it is page %d", ErrPageIsNotTheKey, key, p.Page)
	}
	if r, ok := m["versions"]; !ok || ecf.Decode(r, &p.Versions) != nil {
		return LogPage{}, fmt.Errorf("%w: versions", ErrMalformed)
	}
	if p.UpdatedAt, err = m.uint("updated_at"); err != nil {
		return LogPage{}, err
	}
	return p, nil
}

// ---------------------------------------------------------------------------
// §13a.1 — the listing record
// ---------------------------------------------------------------------------

// Listing is `app/repos/listing` (§13a.1): a version's bundle name and the
// root of that bundle's listing. No author field: the path names who
// computed it and its signature attributes it.
type Listing struct {
	Version hash.Hash
	// Bundle is the version's bundle name (FILE-BUNDLE §2.2), what a build
	// input carries (§7).
	Bundle hash.Hash
	// Listing is the bundle's root listing (FILE-BUNDLE §2.4).
	Listing hash.Hash
}

type listingWire struct {
	Version hash.Hash `cbor:"version"`
	Bundle  hash.Hash `cbor:"bundle"`
	Listing hash.Hash `cbor:"listing"`
}

// Entity encodes the record.
func (l Listing) Entity() (entity.Entity, error) {
	return encode(TypeListing, listingWire(l))
}

// ListingFromEntity decodes the listing record at ListingKey(keyVersion).
func ListingFromEntity(e entity.Entity, keyVersion hash.Hash) (Listing, error) {
	m, err := body(e, TypeListing)
	if err != nil {
		return Listing{}, err
	}
	var l Listing
	if l.Version, err = m.hash("version"); err != nil {
		return Listing{}, err
	}
	if l.Bundle, err = m.hash("bundle"); err != nil {
		return Listing{}, err
	}
	if l.Listing, err = m.hash("listing"); err != nil {
		return Listing{}, err
	}
	if l.Version != keyVersion {
		return Listing{}, fmt.Errorf("%w: the record at %s describes %s", ErrVersionIsNotTheKey, hexOf(keyVersion), hexOf(l.Version))
	}
	return l, nil
}

// ---------------------------------------------------------------------------
// The body, read and written
// ---------------------------------------------------------------------------

func encode(ty string, v any) (entity.Entity, error) {
	raw, err := ecf.Encode(v)
	if err != nil {
		return entity.Entity{}, fmt.Errorf("repos: encode %s: %w", ty, err)
	}
	return entity.NewEntity(ty, cbor.RawMessage(raw))
}

// fields is a record body as its members, read one at a time so a present
// field of the wrong type is refused rather than read as absent.
type fields map[string]cbor.RawMessage

func body(e entity.Entity, want string) (fields, error) {
	if e.Type != want {
		return nil, fmt.Errorf("%w: expected %s, found %s", ErrNotARecord, want, e.Type)
	}
	m, err := fieldsOf(e.Data)
	if err != nil {
		return nil, fmt.Errorf("%w: the body is not a map", ErrMalformed)
	}
	return m, nil
}

func fieldsOf(raw cbor.RawMessage) (fields, error) {
	var m map[string]cbor.RawMessage
	if err := ecf.Decode(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not a map")
	}
	return m, nil
}

func (m fields) text(k string) (string, error) {
	v, err := m.optText(k)
	if err != nil {
		return "", err
	}
	if v == nil {
		return "", fmt.Errorf("%w: %s", ErrMalformed, k)
	}
	return *v, nil
}

func (m fields) optText(k string) (*string, error) {
	raw, ok := m[k]
	if !ok {
		return nil, nil
	}
	var s string
	if !isMajor(raw, 3) || ecf.Decode(raw, &s) != nil {
		return nil, fmt.Errorf("%w: %s", ErrMalformed, k)
	}
	return &s, nil
}

func (m fields) uint(k string) (uint64, error) {
	v, err := m.optUint(k)
	if err != nil {
		return 0, err
	}
	if v == nil {
		return 0, fmt.Errorf("%w: %s", ErrMalformed, k)
	}
	return *v, nil
}

func (m fields) optUint(k string) (*uint64, error) {
	raw, ok := m[k]
	if !ok {
		return nil, nil
	}
	var u uint64
	if !isMajor(raw, 0) || ecf.Decode(raw, &u) != nil {
		return nil, fmt.Errorf("%w: %s", ErrMalformed, k)
	}
	return &u, nil
}

func (m fields) hash(k string) (hash.Hash, error) {
	raw, ok := m[k]
	var h hash.Hash
	if !ok || !isMajor(raw, 2) || ecf.Decode(raw, &h) != nil {
		return hash.Hash{}, fmt.Errorf("%w: %s is not a content hash", ErrMalformed, k)
	}
	return h, nil
}

// isMajor reports whether raw's first byte is CBOR major type major: a null
// or another type is never read as a value of this one.
func isMajor(raw cbor.RawMessage, major byte) bool {
	return len(raw) > 0 && raw[0]>>5 == major
}

package repos

import (
	"context"
	"fmt"
	"sort"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/filebundle"
)

// fetchBatch is how many hashes one fetch-entities asks for. Rust's BATCH.
const fetchBatch = 256

// FetchVersion is version of author's repo, as the bundle it holds, read
// from the author over the link (§4.1), with its bundle name recomputed:
// `revision/fetch` at the author begun at that version (its `frontier`),
// then `fetch-entities` for the trie nodes and the entries below its root, a
// level at a time. Nothing is bound or moved here. On this peer's own
// repository it reads the local store: the same answer, no link.
//
// Every entity the author answers is checked against its key before it is
// read (the included-map binding, core §3.3), and a hash the author answers
// missing refuses the read: a version is whole or it is not read.
func (h *Host) FetchVersion(ctx context.Context, author string, repo Repo, version hash.Hash) (VersionFiles, error) {
	if author == h.Me() {
		return ReadVersion(h.p.Store(), version)
	}
	held := store.NewMemoryContentStore()
	return h.fetchRecords(ctx, author, repo, version, held)
}

// fetchRecords is FetchVersion's transfer, into held: what revision fetch
// and fetch-entities bring (§13f.3's control: every file entry, no blob).
func (h *Host) fetchRecords(ctx context.Context, author string, repo Repo, version hash.Hash, held *store.MemoryContentStore) (VersionFiles, error) {
	prefix := VersionedPrefix(author, repo)
	depth := uint64(1)
	params, err := types.RevisionFetchParamsData{Prefix: prefix, Depth: &depth, Frontier: []hash.Hash{version}}.ToEntity()
	if err != nil {
		return VersionFiles{}, err
	}
	resp, err := h.Exec(ctx, author, "system/revision", "fetch", params, prefix)
	if err != nil {
		return VersionFiles{}, err
	}
	if _, err := unwrap(resp.Result, resp.Included, held); err != nil {
		return VersionFiles{}, err
	}
	ve, ok := held.Get(version)
	if !ok {
		return VersionFiles{}, fmt.Errorf("%w: %s did not serve %s", ErrBundle, author, version)
	}
	vd, err := types.RevisionEntryDataFromEntity(ve)
	if err != nil {
		return VersionFiles{}, fmt.Errorf("%w: %s is not a version", ErrBundle, version)
	}

	// The trie, a level at a time, then the entries its leaves name.
	leaves := map[hash.Hash]bool{}
	level := []hash.Hash{vd.Root}
	for len(level) > 0 {
		if err := h.take(ctx, author, prefix, vd.Root, level, held); err != nil {
			return VersionFiles{}, err
		}
		var next []hash.Hash
		for _, n := range level {
			ne, _ := held.Get(n)
			node, err := types.SnapshotNodeDataFromEntity(ne)
			if err != nil {
				return VersionFiles{}, fmt.Errorf("%w: %s is not a trie node", ErrBundle, n)
			}
			for _, e := range node.Data {
				switch {
				case e.Link != nil:
					next = append(next, *e.Link)
				case e.Bucket != nil:
					for _, t := range e.Bucket {
						if !types.IsDeletionMarker(t.ValueHash) {
							leaves[t.ValueHash] = true
						}
					}
				}
			}
		}
		level = next
	}
	var want []hash.Hash
	for l := range leaves {
		want = append(want, l)
	}
	if err := h.take(ctx, author, prefix, vd.Root, want, held); err != nil {
		return VersionFiles{}, err
	}
	return ReadVersion(held, version)
}

// take is fetch-entities for every hash in wanted not already held, in
// batches, asking again for what the answer deferred.
func (h *Host) take(ctx context.Context, author, prefix string, snapshot hash.Hash, wanted []hash.Hash, held *store.MemoryContentStore) error {
	seen := map[hash.Hash]bool{}
	var ask []hash.Hash
	for _, w := range wanted {
		if _, ok := held.Get(w); !ok && !seen[w] {
			seen[w] = true
			ask = append(ask, w)
		}
	}
	sort.Slice(ask, func(i, j int) bool { return ask[i].String() < ask[j].String() })
	for len(ask) > 0 {
		n := min(len(ask), fetchBatch)
		batch := ask[:n:n]
		ask = ask[n:]
		params, err := types.RevisionFetchEntitiesParamsData{Prefix: prefix, Snapshot: snapshot, Hashes: batch}.ToEntity()
		if err != nil {
			return err
		}
		resp, err := h.Exec(ctx, author, "system/revision", "fetch-entities", params, prefix)
		if err != nil {
			return err
		}
		root, err := unwrap(resp.Result, resp.Included, held)
		if err != nil {
			return err
		}
		res, err := types.RevisionFetchEntitiesResultDataFromEntity(root)
		if err != nil {
			return fmt.Errorf("repos: fetch-entities: %w", err)
		}
		if len(res.Missing) > 0 {
			return fmt.Errorf("%w: the author does not serve %s of this version", ErrBundle, res.Missing[0])
		}
		progress := false
		for _, b := range batch {
			if _, ok := held.Get(b); ok {
				progress = true
				break
			}
		}
		var again []hash.Hash
		for _, d := range res.Deferred {
			if _, ok := held.Get(d); !ok {
				again = append(again, d)
			}
		}
		if !progress && len(again) > 0 {
			return fmt.Errorf("repos: the author deferred every hash asked; no progress")
		}
		ask = append(ask, again...)
	}
	return nil
}

// unwrap is a revision transfer answer's result: REVISION's fetch and
// fetch-entities answer a system/envelope whose own `included` carries the
// entities (the protocol envelope stays clean), and whatever the response
// envelope carried is kept too. Both maps are bound to their keys first.
func unwrap(result entity.Entity, included map[hash.Hash]entity.Entity, held *store.MemoryContentStore) (entity.Entity, error) {
	if err := keepIncluded(held, included); err != nil {
		return entity.Entity{}, err
	}
	if result.Type != types.TypeEnvelope {
		return result, nil
	}
	var env entity.Envelope
	if err := ecf.Decode(result.Data, &env); err != nil {
		return entity.Entity{}, fmt.Errorf("repos: the answer's envelope: %w", err)
	}
	return env.Root, keepIncluded(held, env.Included)
}

// keepIncluded holds every entity an answer carried, each bound to its key
// at this boundary first (core §3.3; the included-map key binding).
func keepIncluded(held *store.MemoryContentStore, included map[hash.Hash]entity.Entity) error {
	if err := entity.VerifyIncludedKeyBinding(included); err != nil {
		return fmt.Errorf("%w: %v", ErrBundle, err)
	}
	for _, e := range included {
		if _, err := held.Put(e); err != nil {
			return err
		}
	}
	return nil
}

// FileBytes is the bytes of the file at rel in author's repo, whose entry
// names blob, as bound there now: app/repos get-request at the file's own
// path (§13f.1), so the grant on the path is the authority, and the blob and
// every chunk checked as they arrive. Nothing is kept.
func (h *Host) FileBytes(ctx context.Context, author string, repo Repo, rel string, blob hash.Hash) ([]byte, error) {
	if author == h.Me() {
		return content.Reassemble(h.p.Store(), blob)
	}
	held := store.NewMemoryContentStore()
	if err := h.takeBlob(ctx, author, repo, rel, blob, hash.Hash{}, held); err != nil {
		return nil, err
	}
	return content.Reassemble(held, blob)
}

// FileBytesAt is FileBytes at version: get-version-request (§13f.1), the
// bytes of the file entry at rel in that version of author's repo.
func (h *Host) FileBytesAt(ctx context.Context, author string, repo Repo, version hash.Hash, rel string, blob hash.Hash) ([]byte, error) {
	held := store.NewMemoryContentStore()
	if err := h.takeBlob(ctx, author, repo, rel, blob, version, held); err != nil {
		return nil, err
	}
	return content.Reassemble(held, blob)
}

// takeBlob asks author's app/repos for blob and its chunks at rel (now when
// version is zero, else in version) and holds what it answers in held, each
// entity bound to its key. Refused when anything is missing.
func (h *Host) takeBlob(ctx context.Context, author string, repo Repo, rel string, blob, version hash.Hash, held store.ContentStore) error {
	path := PrefixDir(author, repo) + rel
	ask := func(hashes []hash.Hash) ([]hash.Hash, error) {
		op, params, err := GetRequest, entity.Entity{}, error(nil)
		if version.IsZero() {
			params, err = GetRequestData{BlobHash: blob, Hashes: hashes}.ToEntity()
		} else {
			op = GetVersionRequest
			params, err = GetVersionRequestData{Version: version, BlobHash: blob, Hashes: hashes}.ToEntity()
		}
		if err != nil {
			return nil, err
		}
		resp, err := h.Exec(ctx, author, HandlerPattern, op, params, path)
		if err != nil {
			return nil, err
		}
		res, err := types.ContentGetResponseDataFromEntity(resp.Result)
		if err != nil {
			return nil, fmt.Errorf("repos: %s: %w", op, err)
		}
		if len(res.Missing) > 0 {
			return nil, fmt.Errorf("%w: %s does not serve %s at %s", ErrBundle, author, res.Missing[0], rel)
		}
		if err := entity.VerifyIncludedKeyBinding(resp.Included); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBundle, err)
		}
		for _, e := range resp.Included {
			if _, err := held.Put(e); err != nil {
				return nil, err
			}
		}
		return res.Deferred, nil
	}
	if _, err := ask([]hash.Hash{blob}); err != nil {
		return err
	}
	be, ok := held.Get(blob)
	if !ok {
		return fmt.Errorf("%w: %s did not serve the blob of %s", ErrBundle, author, rel)
	}
	b, err := content.DecodeWellFormed(be)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrBundle, rel, err)
	}
	pending := append([]hash.Hash{}, b.Chunks...)
	for len(pending) > 0 {
		n := min(len(pending), fetchBatch)
		deferred, err := ask(pending[:n:n])
		if err != nil {
			return err
		}
		if len(deferred) == n {
			return fmt.Errorf("repos: %s deferred every chunk asked; no progress", author)
		}
		pending = append(deferred, pending[n:]...)
	}
	// Whole, or not taken: every chunk is held and the bytes reassemble.
	_, err = content.Reassemble(held, blob)
	return err
}

// TakeBytes is §13f.2's second road: the bytes of every file entry of
// version (held here: this host's own history, e.g. a follow's merge) that
// this host has not admitted for repo, fetched for that entry from the
// party whose version named it, through that party's app/repos at that
// version, verified by hash, kept, and admitted. It returns how many it
// took. ⛔ Bytes this host already holds for something else are fetched
// anyway: holding them admits them for no one (core §6.8).
func (h *Host) TakeBytes(ctx context.Context, from string, repo Repo, version hash.Hash) (int, error) {
	vf, err := ReadVersion(h.p.Store(), version)
	if err != nil {
		return 0, err
	}
	return h.takeAll(ctx, from, repo, version, vf.Entries)
}

func (h *Host) takeAll(ctx context.Context, from string, repo Repo, version hash.Hash, entries filebundle.Entries) (int, error) {
	prefix := VersionedPrefix(h.Me(), repo)
	alg := entity.DefaultHashAlgorithm()
	took := 0
	for rel, e := range entries {
		if e.Kind != filebundle.KindFile {
			continue
		}
		ent, err := e.Entity(alg)
		if err != nil {
			return took, fmt.Errorf("%w: %s: %v", ErrBundle, rel, err)
		}
		if h.admitted().Has(prefix, ent.ContentHash) {
			continue
		}
		held := store.NewMemoryContentStore()
		if err := h.takeBlob(ctx, from, repo, rel, e.Content, version, held); err != nil {
			return took, err
		}
		be, _ := held.Get(e.Content)
		b, err := content.DecodeWellFormed(be)
		if err != nil {
			return took, fmt.Errorf("%w: %s: %v", ErrBundle, rel, err)
		}
		for _, hh := range append([]hash.Hash{e.Content}, b.Chunks...) {
			got, ok := held.Get(hh)
			if !ok {
				return took, fmt.Errorf("%w: %s: %s was not served", ErrBundle, rel, hh)
			}
			if _, err := h.p.Store().Put(got); err != nil {
				return took, err
			}
		}
		if _, err := h.p.Store().Put(ent); err != nil {
			return took, err
		}
		if err := h.admitted().Admit(prefix, ent.ContentHash); err != nil {
			return took, err
		}
		took++
	}
	return took, nil
}

// CloneVersion is a live clone of version of author's repo (§4.1 as §13f.3
// amends it): fetch and fetch-entities bring the version, its trie and its
// file entries (FetchVersion), and then every file's bytes through the
// author's app/repos get-version-request. All of it is kept here, and each
// entry admitted for repo at this host.
func (h *Host) CloneVersion(ctx context.Context, author string, repo Repo, version hash.Hash) (VersionFiles, error) {
	vf, err := h.FetchVersion(ctx, author, repo, version)
	if err != nil {
		return vf, err
	}
	_, err = h.takeAll(ctx, author, repo, version, vf.Entries)
	return vf, err
}

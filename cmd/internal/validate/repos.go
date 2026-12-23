package validate

// repos: REPOS Am. 9 §13f's rows over the wire, C29–C31. A repository's
// bytes are read through the handler app/repos (get-request for the head,
// get-version-request for any version of the prefix's history), served only
// for a record whose bytes the host admitted for that repository (§13f.2).
//
// The target is prepared by its host, not by this validator: a write through
// the tree admits nothing, so a row whose positive control rests on one would
// test a host that serves whatever it holds. -repos-fixture names two
// repositories the target's host committed itself (rust: peer start
// --repo-dir, at every start): REPO, with at least three versions each
// changing f.txt; PRIVATE, holding secret.txt; and SHARED, any repository
// C30 may write into (it binds x.txt there, so REPO's history stays the
// host's own).
// scripts/rust-repos-rows.sh builds that target.

import (
	"context"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/filebundle"
	"go.entitychurch.org/entity-core-go/ext/repos"
)

const catRepos = "repos"

var reposFixture [3]string

// SetReposFixture is validate-peer's -repos-fixture REPO,PRIVATE,SHARED.
func SetReposFixture(repo, private, shared string) { reposFixture = [3]string{repo, private, shared} }

const reposNoFixture = "no -repos-fixture REPO,PRIVATE,SHARED: these rows need three repositories the target's host committed itself (a write through the tree admits nothing, §13f.2), so they are not run against a target nobody prepared; scripts/rust-repos-rows.sh builds one"

const (
	rowC29 = "repos_c29_a_past_versions_bytes_are_read_by_version"
	rowC30 = "repos_c30_a_record_reads_nothing_the_host_holds_elsewhere"
	rowC31 = "repos_c31_a_live_clone_reproduces_every_version"

	refC29 = "PROPOSAL-APP-CONVENTION-REPOS Am. 9 §13f.1 (C29, the falsifier for A9-1): the host committed f.txt in v1 and changed it in v2; get-version-request at f.txt in v1 serves the blob v1's entry names, and get-request at f.txt naming v1's blob answers it missing. Control: get-request naming the head's blob serves it"
	refC30 = "PROPOSAL-APP-CONVENTION-REPOS Am. 9 §13f.2, Am. 10 §13g (C30, the falsifier for A9-2; single-peer form): a reader binds at x.txt in SHARED a file entry byte for byte the one PRIVATE binds at secret.txt, and commits through the tree; get-request at x.txt answers the blob missing, while get-request at PRIVATE's secret.txt still serves it. Red when the handler serves any held blob a bound record names, or keys its proof by the blob or the entry alone"
	refC31 = "PROPOSAL-APP-CONVENTION-REPOS Am. 9 §13f.1, §4.1 (C31): a live clone of a repository with three versions, through fetch-entities and app/repos, reproduces every file of every version, each blob the one its entry names. Control: fetch-entities alone holds every file entry and no blob"
)

func runRepos(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catRepos)
	r.Declare(rowC29, refC29)
	r.Declare(rowC31, refC31)
	r.Declare(rowC30, refC30)
	if reposFixture[0] == "" || reposFixture[1] == "" || reposFixture[2] == "" {
		for _, n := range []string{rowC29, rowC31, rowC30} {
			r.Run(n, func() CheckOutcome { return FailCheck(reposNoFixture) })
		}
		return r.Results()
	}
	rp, err := reposAt(ctx, client, reposFixture[0])
	pv, perr := reposAt(ctx, client, reposFixture[1])
	sh, serr := reposAt(ctx, client, reposFixture[2])

	r.Run(rowC29, func() CheckOutcome {
		if err != nil {
			return FailCheck("rig: " + err.Error())
		}
		vs, err := rp.history()
		if err != nil {
			return FailCheck("rig: " + err.Error())
		}
		if len(vs) < 2 {
			return FailCheck(fmt.Sprintf("rig: %s has %d version(s), want two the host committed", rp.id, len(vs)))
		}
		v1, head := vs[0], vs[len(vs)-1]
		f1, err := rp.fileAt(v1, "f.txt")
		if err != nil {
			return FailCheck("rig: f.txt in v1: " + err.Error())
		}
		fh, err := rp.fileAt(head, "f.txt")
		if err != nil {
			return FailCheck("rig: f.txt at the head: " + err.Error())
		}
		if f1 == fh {
			return FailCheck("rig: f.txt is one blob in v1 and at the head, so this row cannot tell a version's bytes from the head's")
		}
		// Control first: the head's own bytes are served, so the rows below
		// cannot pass at a host that serves nothing.
		if msg := rp.wantServed(repos.GetRequest, hash.Hash{}, "f.txt", fh); msg != "" {
			return FailCheck("control: get-request naming the head's blob: " + msg)
		}
		if msg := rp.wantServed(repos.GetVersionRequest, v1, "f.txt", f1); msg != "" {
			return FailCheck("get-version-request at f.txt in v1: " + msg + " (A9-1: a version's bytes are read by version)")
		}
		if msg := rp.wantMissing(repos.GetRequest, hash.Hash{}, "f.txt", f1); msg != "" {
			return FailCheck("get-request at f.txt naming v1's blob: " + msg + " (get-request serves what is bound now)")
		}
		return PassCheck(fmt.Sprintf("v1's f.txt is served by version and missing at the head; the head's is served (%d versions)", len(vs)))
	})

	r.Run(rowC31, func() CheckOutcome {
		if err != nil {
			return FailCheck("rig: " + err.Error())
		}
		vs, err := rp.history()
		if err != nil {
			return FailCheck("rig: " + err.Error())
		}
		if len(vs) < 3 {
			return FailCheck(fmt.Sprintf("rig: %s has %d version(s), want three", rp.id, len(vs)))
		}
		files, blobs := 0, map[hash.Hash]bool{}
		for i, v := range vs {
			entries, err := rp.files(v)
			if err != nil {
				return FailCheck(fmt.Sprintf("version %d: the clone's tree through fetch-entities: %v", i+1, err))
			}
			for rel, blob := range entries {
				// Control: REVISION carries the entry and not its bytes.
				if rp.fetchHolds(v, blob) {
					return FailCheck(fmt.Sprintf("control: fetch-entities under version %d returned the blob of %s: the clone's bytes would not be read through app/repos", i+1, rel))
				}
				if msg := rp.wantServed(repos.GetVersionRequest, v, rel, blob); msg != "" {
					return FailCheck(fmt.Sprintf("version %d, %s: %s", i+1, rel, msg))
				}
				files++
				blobs[blob] = true
			}
		}
		return PassCheck(fmt.Sprintf("%d versions, %d files, %d distinct blobs: every file entry through fetch-entities, every blob through app/repos, none through fetch-entities", len(vs), files, len(blobs)))
	})
	r.Run(rowC30, func() CheckOutcome {
		if err != nil {
			return FailCheck("rig: " + err.Error())
		}
		if perr != nil {
			return FailCheck("rig: " + perr.Error())
		}
		if serr != nil {
			return FailCheck("rig: " + serr.Error())
		}
		secretEntry, ok, gerr := pv.liveEntity("secret.txt")
		if gerr != nil || !ok {
			return FailCheck(fmt.Sprintf("rig: %s binds no secret.txt (%v)", pv.id, gerr))
		}
		fe, derr := filebundle.Decode(secretEntry)
		if derr != nil || fe.Kind != filebundle.KindFile {
			return FailCheck(fmt.Sprintf("rig: %s's secret.txt is no file entry (%v)", pv.id, derr))
		}
		secret := fe.Content
		if msg := pv.wantServed(repos.GetRequest, hash.Hash{}, "secret.txt", secret); msg != "" {
			return FailCheck("control (before): get-request at " + pv.id + "'s secret.txt: " + msg)
		}
		if _, err := client.TreePut(ctx, sh.prefix+"x.txt", secretEntry); err != nil {
			return FailCheck("rig: put x.txt: " + err.Error())
		}
		resp, err := client.RevisionExecute(ctx, "commit", types.RevisionCommitParamsData{Prefix: sh.prefix})
		if err != nil || resp.Status != 200 {
			return FailCheck(fmt.Sprintf("rig: commit %s: %v %v", sh.prefix, resp.Status, err))
		}
		if msg := sh.wantMissing(repos.GetRequest, hash.Hash{}, "x.txt", secret); msg != "" {
			return FailCheck("get-request at x.txt, whose entry names bytes the host admitted only for " + pv.id + ": " + msg + " (A9-2: a record admits nothing)")
		}
		if msg := pv.wantServed(repos.GetRequest, hash.Hash{}, "secret.txt", secret); msg != "" {
			return FailCheck("control (after): get-request at " + pv.id + "'s secret.txt: " + msg)
		}
		return PassCheck(fmt.Sprintf("an entry naming %s's admitted bytes, bound in %s through the tree, reads them missing; %s still serves them", pv.id, sh.id, pv.id))
	})

	return r.Results()
}

// reposRepo is one repository on the target, read from its record.
type reposRepo struct {
	ctx    context.Context
	c      *PeerClient
	id     string
	prefix string // peer-relative versioned prefix, from the record
	w      *pfWire
}

func reposAt(ctx context.Context, client *PeerClient, id string) (*reposRepo, error) {
	rid, err := repos.ParseRepoID(id)
	if err != nil {
		return nil, err
	}
	ent, _, err := client.TreeGet(ctx, repos.RepoKey(rid))
	if err != nil {
		return nil, fmt.Errorf("the record of %s at %s: %w", id, repos.RepoKey(rid), err)
	}
	rec, err := repos.RepoFromEntity(ent)
	if err != nil {
		return nil, fmt.Errorf("the record of %s: %w", id, err)
	}
	p := strings.TrimPrefix(rec.Prefix, "/")
	if i := strings.Index(p, "/"); strings.HasPrefix(rec.Prefix, "/") && i >= 0 {
		p = p[i+1:]
	}
	return &reposRepo{ctx: ctx, c: client, id: id, prefix: p, w: &pfWire{ctx: ctx, c: client, prefix: p}}, nil
}

// history is the prefix's versions, oldest first, following first parents
// from the head.
func (rr *reposRepo) history() ([]hash.Hash, error) {
	head, err := revHead(rr.ctx, rr.c, rr.prefix)
	if err != nil || head.IsZero() {
		return nil, fmt.Errorf("the head of %s: %v", rr.prefix, err)
	}
	var out []hash.Hash
	for v := head; !v.IsZero() && len(out) < 64; {
		out = append([]hash.Hash{v}, out...)
		e, err := rr.w.entry(v)
		if err != nil {
			return nil, err
		}
		if len(e.Parents) == 0 {
			break
		}
		v = e.Parents[0]
	}
	return out, nil
}

// fileAt is the blob the file entry at rel in version v names.
func (rr *reposRepo) fileAt(v hash.Hash, rel string) (hash.Hash, error) {
	e, err := rr.w.entry(v)
	if err != nil {
		return hash.Hash{}, err
	}
	h, found, err := rr.w.at(e.Root, rel)
	if err != nil || !found {
		return hash.Hash{}, fmt.Errorf("no binding at %s (%v)", rel, err)
	}
	ent, err := rr.w.get(e.Root, h)
	if err != nil {
		return hash.Hash{}, err
	}
	fe, err := filebundle.Decode(ent)
	if err != nil || fe.Kind != filebundle.KindFile {
		return hash.Hash{}, fmt.Errorf("%s is no file entry (%v)", rel, err)
	}
	return fe.Content, nil
}

// files is every file entry of version v, by path, each the blob it names:
// the tree a clone takes through fetch-entities.
func (rr *reposRepo) files(v hash.Hash) (map[string]hash.Hash, error) {
	e, err := rr.w.entry(v)
	if err != nil {
		return nil, err
	}
	s := &pfFetchStore{w: rr.w, snap: e.Root, got: map[hash.Hash]entity.Entity{}}
	all, err := tree.CollectAllBindings(s, e.Root, "")
	if s.err != nil {
		return nil, s.err
	}
	if err != nil {
		return nil, err
	}
	out := map[string]hash.Hash{}
	for rel, h := range all {
		ent, ok := s.Get(h)
		if !ok {
			return nil, fmt.Errorf("the entry at %s: %v", rel, s.err)
		}
		if fe, err := filebundle.Decode(ent); err == nil && fe.Kind == filebundle.KindFile {
			out[rel] = fe.Content
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("version %s holds no file entry", v)
	}
	return out, nil
}

// fetchHolds reports whether fetch-entities under version v returns blob.
func (rr *reposRepo) fetchHolds(v, blob hash.Hash) bool {
	e, err := rr.w.entry(v)
	if err != nil {
		return false
	}
	s := &pfFetchStore{w: rr.w, snap: e.Root, got: map[hash.Hash]entity.Entity{}}
	_, ok := s.Get(blob)
	return ok
}

// liveEntity is the entity bound now at rel under the prefix.
func (rr *reposRepo) liveEntity(rel string) (entity.Entity, bool, error) {
	ent, st, err := treeGetStatus(rr.ctx, rr.c, rr.prefix+rel)
	if err != nil {
		return entity.Entity{}, false, err
	}
	return ent, st == 200, nil
}

// ask sends op at rel naming blob (and, for get-version-request, version v),
// asking for hashes: what is found and missing, and every entity it carried,
// each bound to its key.
func (rr *reposRepo) ask(op string, v hash.Hash, rel string, blob hash.Hash, hashes ...hash.Hash) (types.ContentGetResponseData, map[hash.Hash]entity.Entity, string) {
	if len(hashes) == 0 {
		hashes = []hash.Hash{blob}
	}
	var params entity.Entity
	var err error
	if op == repos.GetVersionRequest {
		params, err = repos.GetVersionRequestData{Version: v, BlobHash: blob, Hashes: hashes}.ToEntity()
	} else {
		params, err = repos.GetRequestData{BlobHash: blob, Hashes: hashes}.ToEntity()
	}
	if err != nil {
		return types.ContentGetResponseData{}, nil, err.Error()
	}
	me := string(rr.c.RemotePeerID())
	env, _, err := rr.c.SendExecute(rr.ctx, fmt.Sprintf("entity://%s/%s", me, repos.HandlerPattern), op,
		params, &types.ResourceTarget{Targets: []string{"/" + me + "/" + rr.prefix + rel}})
	if err != nil {
		return types.ContentGetResponseData{}, nil, op + ": " + err.Error()
	}
	st, code, resp, err := extractStatusAndCode(env)
	if err != nil {
		return types.ContentGetResponseData{}, nil, op + ": " + err.Error()
	}
	if st != 200 {
		return types.ContentGetResponseData{}, nil, fmt.Sprintf("%s answered %d %s, want 200 with found and missing", op, st, code)
	}
	var res entity.Entity
	if err := ecf.Decode(resp.Result, &res); err != nil {
		return types.ContentGetResponseData{}, nil, "decode the result: " + err.Error()
	}
	inner, inc, err := unwrapResultEnvelope(res)
	if err != nil {
		return types.ContentGetResponseData{}, nil, err.Error()
	}
	all := map[hash.Hash]entity.Entity{}
	for k, e := range env.Included {
		all[k] = e
	}
	for k, e := range inc {
		all[k] = e
	}
	if err := entity.VerifyIncludedKeyBinding(all); err != nil {
		return types.ContentGetResponseData{}, nil, "the answer's included: " + err.Error()
	}
	cr, err := types.ContentGetResponseDataFromEntity(inner)
	if err != nil {
		return types.ContentGetResponseData{}, nil, "decode the content response: " + err.Error()
	}
	return cr, all, ""
}

// wantServed is "" when op serves blob at rel: the blob found and carried,
// then its chunks, asked by name as a reader takes them, and the bytes
// reassemble.
func (rr *reposRepo) wantServed(op string, v hash.Hash, rel string, blob hash.Hash) string {
	cr, inc, msg := rr.ask(op, v, rel, blob)
	if msg != "" {
		return msg
	}
	if !hashIn(cr.Found, blob) || hashIn(cr.Missing, blob) {
		return fmt.Sprintf("found %v missing %v, want %s found", cr.Found, cr.Missing, blob)
	}
	be, ok := inc[blob]
	if !ok {
		return fmt.Sprintf("%s is found but the answer did not carry it", blob)
	}
	ms := store.NewMemoryContentStore()
	if _, err := ms.Put(be); err != nil {
		return err.Error()
	}
	b, err := content.DecodeWellFormed(be)
	if err != nil {
		return "the blob served: " + err.Error()
	}
	if len(b.Chunks) > 0 {
		cr, inc, msg := rr.ask(op, v, rel, blob, b.Chunks...)
		if msg != "" {
			return "the chunks: " + msg
		}
		if len(cr.Missing) > 0 || len(cr.Deferred) > 0 {
			return fmt.Sprintf("the chunks: missing %v deferred %v, want every chunk of a blob it serves", cr.Missing, cr.Deferred)
		}
		for _, e := range inc {
			if _, err := ms.Put(e); err != nil {
				return err.Error()
			}
		}
	}
	if _, err := content.Reassemble(ms, blob); err != nil {
		return "the bytes served do not reassemble: " + err.Error()
	}
	return ""
}

// wantMissing is "" when op answers blob missing at rel and carries nothing.
func (rr *reposRepo) wantMissing(op string, v hash.Hash, rel string, blob hash.Hash) string {
	cr, inc, msg := rr.ask(op, v, rel, blob)
	if msg != "" {
		return msg
	}
	if hashIn(cr.Found, blob) || !hashIn(cr.Missing, blob) {
		return fmt.Sprintf("found %v missing %v, want %s missing", cr.Found, cr.Missing, blob)
	}
	if _, ok := inc[blob]; ok {
		return fmt.Sprintf("%s is reported missing and the answer carried it", blob)
	}
	return ""
}

func hashIn(hs []hash.Hash, h hash.Hash) bool {
	for _, x := range hs {
		if x == h {
			return true
		}
	}
	return false
}

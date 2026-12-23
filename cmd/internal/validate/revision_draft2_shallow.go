package validate

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// REVISION DRAFT 2's wire rows for R-3 (one merge base, no answer across a
// shallow boundary, pull deepens) and the pull-failure rows of the kept-version
// proposal (H-14, H-15, §3p.2), one peer each.
//
// Every row here needs the target to hold a history it did not write, cut at
// a chosen version. The only conformant road to that is the one the spec
// names: a depth-bounded fetch or a pull from a remote that serves some
// versions and not others. So the validator plays the remote (the scripted
// REVISION remote of revision_partial_reader.go, reached back over the session
// it opened), serving a DAG it authored: version entries, trie nodes, leaves.
// Each run's DAG carries a fresh nonce in its leaves, so no version is held
// at the target from an earlier run, which would silently close a boundary.
//
// A remote played by the validator is also what makes the pull-failure rows
// drivable at all: no conformant peer refuses or withholds on demand, and the
// sender's `since` is read where it arrives rather than inferred from what a
// real remote returned.

// scriptedDAG is a REVISION history the validator serves as a remote.
type scriptedDAG struct {
	nonce    string
	cs       *store.MemoryContentStore
	objs     map[hash.Hash]entity.Entity // trie nodes and leaves, served by fetch-entities
	entries  map[hash.Hash]entity.Entity // version entries
	parents  map[hash.Hash][]hash.Hash
	head     hash.Hash
	withheld map[hash.Hash]bool // versions this remote never serves
}

func newScriptedDAG() *scriptedDAG {
	return &scriptedDAG{
		nonce:    fmt.Sprintf("%d-%d", time.Now().UnixNano(), rand.Int63()),
		cs:       store.NewMemoryContentStore(),
		objs:     map[hash.Hash]entity.Entity{},
		entries:  map[hash.Hash]entity.Entity{},
		parents:  map[hash.Hash][]hash.Hash{},
		withheld: map[hash.Hash]bool{},
	}
}

// leaf is a document whose bytes carry the DAG's nonce.
func (d *scriptedDAG) leaf(content string) entity.Entity {
	return mustCreateEntity("test/revision-draft2-doc", map[string]string{"content": content, "nonce": d.nonce})
}

// version authors a version binding files, with the given parents.
func (d *scriptedDAG) version(files map[string]entity.Entity, parents ...hash.Hash) (hash.Hash, error) {
	var bs []tree.Binding
	for p, e := range files {
		if _, err := d.cs.Put(e); err != nil {
			return hash.Hash{}, err
		}
		d.objs[e.ContentHash] = e
		bs = append(bs, tree.Binding{Path: p, Hash: e.ContentHash})
	}
	root, err := tree.BuildTrie(d.cs, bs)
	if err != nil {
		return hash.Hash{}, err
	}
	nodes := map[hash.Hash]entity.Entity{}
	if err := tree.CollectTrieNodes(d.cs, root, nodes); err != nil {
		return hash.Hash{}, err
	}
	for h, n := range nodes {
		d.objs[h] = n
	}
	ps := tree.SortedParents(append([]hash.Hash{}, parents...))
	if ps == nil {
		ps = []hash.Hash{}
	}
	ve, err := types.RevisionEntryData{Root: root, Parents: ps}.ToEntity()
	if err != nil {
		return hash.Hash{}, err
	}
	d.entries[ve.ContentHash] = ve
	d.parents[ve.ContentHash] = ps
	return ve.ContentHash, nil
}

// answer is the remote's `fetch` as a responder (§4.4.6, KEPT §3f.4): the walk
// starts at each frontier version, or at head, and follows parents breadth
// first; it does not include or pass `since`, stops at `depth`, and never
// serves a withheld version. A frontier version it does not serve is 404
// version_not_found.
func (d *scriptedDAG) answer(p types.RevisionFetchParamsData) (uint, string, types.RevisionFetchResultData, map[hash.Hash]entity.Entity) {
	starts := p.Frontier
	if len(starts) == 0 {
		starts = []hash.Hash{d.head}
	}
	for _, s := range p.Frontier {
		if _, ok := d.entries[s]; !ok || d.withheld[s] {
			return 404, "version_not_found", types.RevisionFetchResultData{}, nil
		}
	}
	depth := map[hash.Hash]uint64{}
	var queue, out []hash.Hash
	for _, s := range starts {
		if s.IsZero() || sinceHolds(p.Since, s) || d.withheld[s] {
			continue
		}
		if _, seen := depth[s]; !seen {
			depth[s] = 1
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		out = append(out, cur)
		if p.Depth != nil && depth[cur] >= *p.Depth {
			continue
		}
		for _, par := range d.parents[cur] {
			if sinceHolds(p.Since, par) || d.withheld[par] {
				continue
			}
			if _, seen := depth[par]; !seen {
				depth[par] = depth[cur] + 1
				queue = append(queue, par)
			}
		}
	}
	inc := map[hash.Hash]entity.Entity{}
	for _, v := range out {
		inc[v] = d.entries[v]
	}
	no := false
	return 200, "", types.RevisionFetchResultData{Head: d.head, Versions: out, HasMore: &no}, inc
}

// remote is the scripted remote serving this DAG; onFetch, when given,
// answers in its place.
func (d *scriptedDAG) remote(onFetch func(types.RevisionFetchParamsData) (uint, string, types.RevisionFetchResultData, map[hash.Hash]entity.Entity)) *scriptedRevisionRemote {
	if onFetch == nil {
		onFetch = d.answer
	}
	serves := map[hash.Hash]entity.Entity{}
	for h, e := range d.objs {
		serves[h] = e
	}
	return &scriptedRevisionRemote{onFetch: onFetch, serves: serves}
}

// refresh re-reads the DAG's objects into a remote already installed, for a
// DAG that grew after it was installed.
func (d *scriptedDAG) refresh(sr *scriptedRevisionRemote) {
	for h, e := range d.objs {
		sr.serves[h] = e
	}
}

// revErrorData decodes a revision answer's error entity; zero when it is none.
func revErrorData(resp types.ExecuteResponseData) types.ErrorData {
	var ent entity.Entity
	var ed types.ErrorData
	if ecf.Decode(resp.Result, &ent) != nil {
		return ed
	}
	if inner, _, err := unwrapResultEnvelope(ent); err == nil {
		ent = inner
	}
	if ent.Type == types.TypeError {
		_ = ecf.Decode(ent.Data, &ed)
	}
	return ed
}

// revCall runs one revision operation with a 30 s budget: a pull that waits
// on the scripted remote must not hang the category.
func revCall(ctx context.Context, client *PeerClient, op string, params interface{}) (types.ExecuteResponseData, error) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return client.RevisionExecute(cctx, op, params)
}

// revCommit commits prefix and returns the version.
func revCommit(ctx context.Context, client *PeerClient, prefix string) (hash.Hash, error) {
	resp, err := revCall(ctx, client, "commit", types.RevisionCommitParamsData{Prefix: prefix})
	if err != nil {
		return hash.Hash{}, err
	}
	var cr types.RevisionCommitResultData
	if _, err := decodeRevisionResult(resp, &cr); err != nil || resp.Status != 200 || cr.Version.IsZero() {
		return hash.Hash{}, fmt.Errorf("commit %s answered %d %s", prefix, resp.Status, revisionErrorCode(resp))
	}
	return cr.Version, nil
}

// revMergeResult decodes a 200 merge or pull answer.
func revMergeResult(resp types.ExecuteResponseData) (types.RevisionMergeResultData, error) {
	var mr types.RevisionMergeResultData
	if resp.Status != 200 {
		return mr, fmt.Errorf("answered %d %s", resp.Status, revisionErrorCode(resp))
	}
	if _, err := decodeRevisionResult(resp, &mr); err != nil {
		return mr, err
	}
	return mr, nil
}

// revHead reads the prefix's head through status; zero when it has none.
func revHead(ctx context.Context, client *PeerClient, prefix string) (hash.Hash, error) {
	resp, err := revCall(ctx, client, "status", types.RevisionStatusParamsData{Prefix: prefix})
	if err != nil {
		return hash.Hash{}, err
	}
	var sr types.RevisionStatusData
	if _, err := decodeRevisionResult(resp, &sr); err != nil || resp.Status != 200 {
		return hash.Hash{}, fmt.Errorf("status answered %d %s", resp.Status, revisionErrorCode(resp))
	}
	return sr.Head, nil
}

// revRemotePointer reads system/revision/{H}/remotes/{remote} for prefix at
// the target: the hash and whether it is bound.
func revRemotePointer(ctx context.Context, client *PeerClient, prefix, remote string) (hash.Hash, bool, error) {
	abs := "/" + string(client.RemotePeerID()) + "/" + prefix
	return treeBoundAt(ctx, client, "system/revision/"+revision.PrefixHash(abs)+"/remotes/"+remote)
}

// remoteSession installs sr as the remote answering on client's session for
// the duration of fn; the remote's peer id is the validator's identity.
func remoteSession(client *PeerClient, sr *scriptedRevisionRemote, fn func(remote string) CheckOutcome) CheckOutcome {
	client.revisionRemote = sr
	defer func() { client.revisionRemote = nil }()
	return fn(client.identityPeerIDString())
}

// notReached is the verdict of a row whose pull never asked the validator's
// remote: the target's outbound fetch did not come back on this session, so
// nothing about the rule was measured.
func notReached(row string, resp types.ExecuteResponseData) CheckOutcome {
	return WarnCheck(fmt.Sprintf("%s NOT MEASURED: the target's pull or fetch answered %d %s without asking the validator's scripted remote anything: its outbound fetch never came back on the session the validator opened (its log names why)", row, resp.Status, revisionErrorCode(resp)))
}

// shallowFollower is FOLLOWING R-3's follower on one remote, as a wire
// fixture: the target pulls c1 into a fresh prefix (a first sync, so a
// fast-forward), commits its own version L on top, and the remote then
// commits r1, r2, r3. With depth1, the target follows with fetch at depth 1,
// so it holds r3 and not r2: r3 is a shallow boundary on its history.
type shallowFixture struct {
	d          *scriptedDAG
	sr         *scriptedRevisionRemote
	prefix     string
	c1, local  hash.Hash
	r1, r2, r3 hash.Hash
}

func buildShallowFollower(ctx context.Context, client *PeerClient, d *scriptedDAG, tag, remote string, depth1 bool) (*shallowFixture, error) {
	f := &shallowFixture{d: d, sr: client.revisionRemote, prefix: revisionTestPrefix(tag)}
	x := d.leaf("x")
	var err error
	if f.c1, err = d.version(map[string]entity.Entity{"x": x}); err != nil {
		return nil, err
	}
	d.head = f.c1
	d.refresh(f.sr)
	resp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: f.prefix, Remote: remote})
	if err != nil {
		return nil, fmt.Errorf("first pull: %w", err)
	}
	if len(f.sr.Asked()) == 0 {
		return nil, errNotReached{resp}
	}
	if _, err := revMergeResult(resp); err != nil {
		return nil, fmt.Errorf("first pull (a first sync, a fast-forward from the empty trie) %v", err)
	}
	if _, err := client.TreePut(ctx, f.prefix+"mine", d.leaf("mine")); err != nil {
		return nil, fmt.Errorf("put mine: %w", err)
	}
	if f.local, err = revCommit(ctx, client, f.prefix); err != nil {
		return nil, err
	}
	y, z, w := d.leaf("y"), d.leaf("z"), d.leaf("w")
	if f.r1, err = d.version(map[string]entity.Entity{"x": x, "y": y}, f.c1); err != nil {
		return nil, err
	}
	if f.r2, err = d.version(map[string]entity.Entity{"x": x, "y": y, "z": z}, f.r1); err != nil {
		return nil, err
	}
	if f.r3, err = d.version(map[string]entity.Entity{"x": x, "y": y, "z": z, "w": w}, f.r2); err != nil {
		return nil, err
	}
	d.head = f.r3
	d.refresh(f.sr)
	if depth1 {
		one := uint64(1)
		resp, err := revCall(ctx, client, "fetch", types.RevisionFetchParamsData{Prefix: f.prefix, Remote: remote, Depth: &one})
		if err != nil {
			return nil, fmt.Errorf("depth-1 fetch: %w", err)
		}
		if resp.Status != 200 {
			return nil, fmt.Errorf("depth-1 fetch (client mode, FOLLOWING R-1) answered %d %s", resp.Status, revisionErrorCode(resp))
		}
	}
	return f, nil
}

type errNotReached struct{ resp types.ExecuteResponseData }

func (e errNotReached) Error() string { return "not reached" }

// revFixtureOutcome turns a fixture error into the row's verdict: a pull that
// never reached the scripted remote is not measured; anything else is a FAIL
// naming the step.
func revFixtureOutcome(row string, err error) CheckOutcome {
	if nr, ok := err.(errNotReached); ok {
		return notReached(row, nr.resp)
	}
	return FailCheck(row + " fixture: " + err.Error())
}

const (
	rowRevShallowRefuses    = "rev_shallow_merge_refuses_and_pull_deepens"
	rowRevShallowCommon     = "rev_shallow_common_boundary_has_no_base"
	rowRevShallowRelation1  = "rev_shallow_merge_has_no_relationship_across_a_boundary"
	rowRevShallowRelation2  = "rev_shallow_merge_answers_a_found_ahead"
	rowRevShallowRelation3  = "rev_shallow_boundary_both_walks_reach_hides_neither_head"
	rowRevShallowDeepen2    = "rev_shallow_deepen_served_merges_unserved_is_incomplete"
	rowRevPullDeepen404     = "rev_pull_deepen_answered_404_is_incomplete_walk"
	rowRevPullRefused       = "rev_pull_refused_carries_the_remotes_answer"
	rowRevPullWithheld      = "rev_pull_withheld_node_is_incomplete_walk"
	rowRevPullUnreachable   = "rev_pull_unreachable_is_the_transport_code"
	rowRevPullSincePointer  = "rev_pull_since_is_the_remote_pointer"
	draft2Following         = "PROPOSAL-FOLLOWING-IS-FETCH-GOING-IN-IS-MERGE-AND-TWO-PEERS-MERGING-ONE-PAIR-OF-HEADS-MAKE-ONE-VERSION DRAFT 2"
	draft2Kept              = "PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX"
	revShallowRefusesDecl   = "EXTENSION-REVISION §3.3, §4.4.4, §4.4.8, as amended by " + draft2Following + " (R-3; Am. 3 section 13.2), its row REV-SHALLOW-REFUSES: a follower that fetched to depth 1 merges a diverged head — a bare merge answers 409 shallow_history naming the boundary; pull deepens with a frontier page of the boundary's unheld parents and no since, leaves the remote pointer at the head the first page named, holds the tree of every version the deepen admitted (a diff of r1 → r3 and of r2 → r3 at the follower answers 200 naming what each adds), and gives the version a follower holding the whole history gives"
	revShallowCommonDecl    = "EXTENSION-REVISION 4.0 §3.3, §4.4.10, §11.2a (restated: the find-ancestor arm only; from " + draft2Following + " R-3, Am. 2 section 12.1), its row REV-SHALLOW-COMMON-1: heads a → {B, P}, b → {B, Q}, B → Y1 → (not held) → z, P → z, Q → z, z sorting before B — find-ancestor answers 409 shallow_history naming Y1, the smallest deciding boundary. Controls: Y1's parent held → find-ancestor answers B and the merge completes; a boundary below B only, B the sole held maximal member → find-ancestor answers B, nothing named, and the merge completes (Am. 6 section 16.2)"
	revShallowRelation1Decl = "EXTENSION-REVISION §3.4, §4.4.3, §4.4.4, as amended by " + draft2Following + " (Am. 4 section 14.1, Am. 6 section 16.1), its row REV-SHALLOW-RELATION-1: a follower whose head is two versions below the remote's newest fetches at depth 1, then merges the remote pointer → 409 shallow_history naming the boundary, and status at the same state answers 200: status walks nothing. Control: the same fetch at full depth → merge answers fast_forward"
	revShallowRelation2Decl = "EXTENSION-REVISION §3.4, §4.4.4, as amended by " + draft2Following + " (Am. 4 section 14.1, Am. 6 section 16.1), its row REV-SHALLOW-RELATION-2: a follower whose head descends from the remote pointer, with its own history below the pointer not held, merges the pointer → already_ahead: the walk from its head finds the pointer, and a found answer is never refused"
	revShallowRelation3Decl = "EXTENSION-REVISION 4.1 §3.4, §3.5, §11.2a, restated by PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-A-SYNC-MERGE-DECIDES-NOTHING-AND-A-CONFLICT-TRAVELS-IN-THE-VERSION Am. 14 (DRAFT) §23.2, §23.5, its row REV-SHALLOW-RELATION-3: two diverged heads a, b over a common X whose parent is not held, X the only held maximal common ancestor. f both wrote, one field changed two ways: the merge completes, f open, its record bound; h one head wrote: that write; k neither wrote: the members' binding; nothing below X read. Control: a boundary only one walk reaches → 409 shallow_history naming it"
	revShallowDeepen2Decl   = "EXTENSION-REVISION 4.0 §4.4.8, §11.2a (restated, from " + draft2Following + " Am. 3 section 13.2), its row REV-SHALLOW-DEEPEN-2: a remote that serves the deepen page → the merge base is found and the pull merges; a remote that answers the deepen page without the boundary's parents → 502 incomplete_walk, missing_hash the smallest unheld parent, declared_by the boundary, after one deepen"
	revPullDeepen404Decl    = "EXTENSION-REVISION §4.4.8, as amended by " + draft2Kept + " H-14 (section 3p.2), its row REV-PULL-DEEPEN-404: a remote whose served version declares a parent it then answers 404 version_not_found for, at the deepen → 502 incomplete_walk, missing_hash that parent, declared_by the version that declared it, never remote_refused"
	revPullRefusedDecl      = "EXTENSION-REVISION §4.4.8, as amended by " + draft2Kept + " H-14 (section 3k.1), its row REV-PULL-REFUSED: the remote refuses this peer's fetch 403 capability_denied → pull answers 502 remote_refused with remote_status 403 and remote_code capability_denied, and writes no binding. Control: the same remote serving everything, and the pull merges"
	revPullWithheldDecl     = "EXTENSION-REVISION §4.4.8, as amended by " + draft2Kept + " H-14 (section 3k.1), its row REV-PULL-WITHHELD: the remote answers fetch-entities with a node its own version declares missing → 502 incomplete_walk with missing_hash and declared_by, and no binding is written. Control: the same remote serving everything, and the pull merges"
	revPullUnreachableDecl  = "EXTENSION-REVISION §4.4.8, as amended by " + draft2Kept + " H-14 (sections 3k.1 and 3o.1), its row REV-PULL-UNREACHABLE: the remote is not reachable → the answer is ENTITY-CORE-PROTOCOL §6.12's or §4.7's code, as itself (a dial that reached no responder: 503 service_unavailable), never remote_refused, and no binding is written"
	revPullSincePointerDecl = "EXTENSION-REVISION 4.0 §4.4.6, §4.4.8, §11.2a, its row REV-PULL-SINCE-POINTER (restated: since is the cover of the head last taken): A and B both edit and each pulls the other once; A edits again; B pulls A with no since: B's since is the content versions under the head it last took from A, and A's fetch returns only the versions after it. Control: B passes its own head, and the walk returns the whole history to the bound. Driven both ways round, the target as B (the since it sends) and as A (what its fetch returns)"
)

// addDraft2ShallowRows runs the rows; runRevision declares them, so the
// conformance register attributes each to its category.
func addDraft2ShallowRows(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowRevShallowRefuses, func() CheckOutcome { return revShallowRefuses(ctx, client) })
	r.Run(rowRevShallowCommon, func() CheckOutcome { return revShallowCommon(ctx, client) })
	r.Run(rowRevShallowRelation1, func() CheckOutcome { return revShallowRelation1(ctx, client) })
	r.Run(rowRevShallowRelation2, func() CheckOutcome { return revShallowRelation2(ctx, client) })
	r.Run(rowRevShallowRelation3, func() CheckOutcome { return revShallowRelation3(ctx, client) })
	r.Run(rowRevShallowBaseAtBoundary, func() CheckOutcome { return revShallowBaseAtBoundary(ctx, client) })
	r.Run(rowRevShallowDeepen2, func() CheckOutcome { return revShallowDeepen2(ctx, client) })
	r.Run(rowRevPullDeepen404, func() CheckOutcome { return revPullDeepen404(ctx, client) })
	r.Run(rowRevPullRefused, func() CheckOutcome { return revPullRefused(ctx, client) })
	r.Run(rowRevPullWithheld, func() CheckOutcome { return revPullWithheld(ctx, client) })
	r.Run(rowRevPullUnreachable, func() CheckOutcome { return revPullUnreachable(ctx, client) })
	r.Run(rowRevPullSincePointer, func() CheckOutcome { return revPullSincePointer(ctx, client) })
}

// deepenPages is the fetches that carried a frontier: a deepen, or a later
// page.
func deepenPages(fps []types.RevisionFetchParamsData) []types.RevisionFetchParamsData {
	var out []types.RevisionFetchParamsData
	for _, p := range fps {
		if len(p.Frontier) > 0 {
			out = append(out, p)
		}
	}
	return out
}

// REV-SHALLOW-REFUSES. Arms, in order: (1) the bare merge of r3 at the
// depth-1 follower answers 409 shallow_history naming r3, the version whose
// parent is not held; (2) a pull at the same follower deepens — a fetch whose
// frontier is r3's unheld parent r2 and which carries no since — merges, and
// leaves the pointer at r3; (3) a second follower, unbounded, pulls the same
// heads and the two merges are one version.
func revShallowRefuses(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newScriptedDAG()
	return remoteSession(client, d.remote(nil), func(remote string) CheckOutcome {
		f, err := buildShallowFollower(ctx, client, d, "shref", remote, true)
		if err != nil {
			return revFixtureOutcome("REV-SHALLOW-REFUSES", err)
		}
		mresp, err := revCall(ctx, client, "merge", types.RevisionMergeParamsData{Prefix: f.prefix, RemoteVersion: f.r3})
		if err != nil {
			return FailCheck("bare merge: " + err.Error())
		}
		if ed := revErrorData(mresp); mresp.Status != 409 || ed.Code != "shallow_history" || ed.Version != f.r3 {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-REFUSES FAIL: a bare merge of r3 at a follower holding r3 and not its parent r2 answered %d %q version=%s; want 409 shallow_history naming r3 (%s): a merge whose walk reaches a shallow boundary before the merge base is known does not merge on a guess (R-3 §3.3)", mresp.Status, ed.Code, ed.Version, f.r3))
		}
		before := len(f.sr.FetchParams())
		presp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: f.prefix, Remote: remote})
		if err != nil {
			return FailCheck("pull: " + err.Error())
		}
		got, err := revMergeResult(presp)
		if err != nil || got.Version.IsZero() {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-REFUSES FAIL: pull at the depth-1 follower %v (version %s); want 200 and a merge after a deepen (Am. 3 section 13.2)", err, got.Version))
		}
		pages := deepenPages(f.sr.FetchParams()[before:])
		if len(pages) == 0 {
			return FailCheck("REV-SHALLOW-REFUSES FAIL: the pull merged without asking the remote for the boundary's parents: no fetch with a frontier arrived, so it merged across the boundary")
		}
		if pg := pages[0]; len(pg.Frontier) != 1 || pg.Frontier[0] != f.r2 || len(pg.Since) > 0 {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-REFUSES FAIL: the deepen page asked frontier=%v since=%s; want a frontier of r3's unheld parent r2 (%s) alone, and no since (Am. 3 section 13.2)", pg.Frontier, pg.Since, f.r2))
		}
		if ptr, ok, err := revRemotePointer(ctx, client, f.prefix, remote); err != nil || !ok || ptr != f.r3 {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-REFUSES FAIL: after the deepen the remote pointer is %s (bound %v, %v); want r3 (%s), the head the first page named", ptr, ok, err, f.r3))
		}
		// A version admitted without its tree merges correctly here, since the
		// merge reads only what it needs, and fails the first read of it after
		// (py -18-a P-18a-3, a defect py's own rows missed). The deepen
		// admitted r2 and r1: each tree is read by a diff to r3.
		for _, c := range []struct {
			name  string
			base  hash.Hash
			added []string
		}{{"r1", f.r1, []string{"w", "z"}}, {"r2", f.r2, []string{"w"}}} {
			dresp, err := revCall(ctx, client, "diff", types.RevisionDiffParamsData{Prefix: f.prefix, Base: c.base, Target: f.r3})
			if err != nil {
				return FailCheck("diff after the deepen: " + err.Error())
			}
			if dresp.Status != 200 {
				ed := revErrorData(dresp)
				return FailCheck(fmt.Sprintf("REV-SHALLOW-REFUSES FAIL: after the deepen, a diff of %s → r3 at the follower answered %d %q missing %s; the pull admitted %s, so its tree is held here", c.name, dresp.Status, ed.Code, ed.MissingHash, c.name))
			}
			var ent entity.Entity
			if err := ecf.Decode(dresp.Result, &ent); err != nil {
				return FailCheck("decode diff: " + err.Error())
			}
			dd, err := types.DiffDataFromEntity(ent)
			if err != nil {
				return FailCheck("decode diff: " + err.Error())
			}
			for _, k := range c.added {
				if _, ok := dd.Added[k]; !ok {
					return FailCheck(fmt.Sprintf("REV-SHALLOW-REFUSES FAIL: the diff of %s → r3 after the deepen names added %v; want %v", c.name, dd.Added, c.added))
				}
			}
		}

		// Control: a follower that holds the whole history merges the same
		// pair of heads. The DAG is the same, so the local commit is the same
		// version, and R-3 says the two merges are one.
		g, err := buildShallowFollower(ctx, client, d, "shrefctl", remote, false)
		if err != nil {
			return revFixtureOutcome("REV-SHALLOW-REFUSES control", err)
		}
		if g.local != f.local || g.r3 != f.r3 {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-REFUSES control fixture: the second follower's heads (%s, %s) are not the first's (%s, %s), so the two merges cannot be compared", g.local, g.r3, f.local, f.r3))
		}
		cresp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: g.prefix, Remote: remote})
		if err != nil {
			return FailCheck("control pull: " + err.Error())
		}
		want, err := revMergeResult(cresp)
		if err != nil || want.Version.IsZero() {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-REFUSES control: the unbounded follower's pull %v (version %s)", err, want.Version))
		}
		if want.Version != got.Version {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-REFUSES FAIL: the deepened pull made %s (%s) and the unbounded follower's pull of the same heads made %s (%s); one pair of heads merges to one version", got.Version, got.Status, want.Version, want.Status))
		}
		return PassCheck(fmt.Sprintf("bare merge 409 shallow_history naming r3; pull deepened (frontier [r2], no since), kept the pointer at r3, held r1's and r2's trees, and made %s, the version the unbounded follower made", got.Version))
	})
}

// commonShape is REV-SHALLOW-COMMON-1's DAG: a → {B, P}, b → {B, Q},
// B → Y1 → X → z, P → z, Q → z, with z sorting before B. X is withheld
// unless holdX.
type commonShape struct {
	a, b, B, P, Q, Y1, X, z hash.Hash
}

func buildCommonShape(d *scriptedDAG, tag string) (commonShape, error) {
	var s commonShape
	for try := 0; try < 64; try++ {
		var err error
		leaf := func(n string) map[string]entity.Entity {
			return map[string]entity.Entity{"f": d.leaf(fmt.Sprintf("%s-%s-%d", tag, n, try))}
		}
		if s.z, err = d.version(leaf("z")); err != nil {
			return s, err
		}
		if s.X, err = d.version(leaf("X"), s.z); err != nil {
			return s, err
		}
		if s.Y1, err = d.version(leaf("Y1"), s.X); err != nil {
			return s, err
		}
		if s.B, err = d.version(leaf("B"), s.Y1); err != nil {
			return s, err
		}
		if hashBytesLess(s.z, s.B) {
			break
		}
		if try == 63 {
			return s, fmt.Errorf("no z sorting before B in 64 draws")
		}
	}
	var err error
	if s.P, err = d.version(map[string]entity.Entity{"f": d.leaf(tag + "-P")}, s.z); err != nil {
		return s, err
	}
	if s.Q, err = d.version(map[string]entity.Entity{"f": d.leaf(tag + "-Q")}, s.z); err != nil {
		return s, err
	}
	// a and b each write f over a base state that holds f open (B against P,
	// B against Q), so each binds the marker at .conflicts/f (EXTENSION-
	// REVISION 4.0 §2.2's equation, checked on receipt, §3.7). Without it a
	// 4.0 peer answers the first sync 409 derived_mismatch.
	marker := types.CanonicalDeletionMarker()
	if s.a, err = d.version(map[string]entity.Entity{"f": d.leaf(tag + "-a"), ".conflicts/f": marker}, s.B, s.P); err != nil {
		return s, err
	}
	if s.b, err = d.version(map[string]entity.Entity{"f": d.leaf(tag + "-b"), ".conflicts/f": marker}, s.B, s.Q); err != nil {
		return s, err
	}
	return s, nil
}

func hashBytesLess(a, b hash.Hash) bool {
	ab, bb := a.Bytes(), b.Bytes()
	for i := 0; i < len(ab) && i < len(bb); i++ {
		if ab[i] != bb[i] {
			return ab[i] < bb[i]
		}
	}
	return len(ab) < len(bb)
}

// heldPair puts a at the head of a fresh prefix (a first pull, a
// fast-forward) and b at its remote pointer (a client-mode fetch).
func heldPair(ctx context.Context, client *PeerClient, d *scriptedDAG, sr *scriptedRevisionRemote, tag, remote string, a, b hash.Hash) (string, error) {
	pfx := revisionTestPrefix(tag)
	d.head = a
	d.refresh(sr)
	resp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: remote})
	if err != nil {
		return "", fmt.Errorf("pull a: %w", err)
	}
	if len(sr.Asked()) == 0 {
		return "", errNotReached{resp}
	}
	if _, err := revMergeResult(resp); err != nil {
		return "", fmt.Errorf("pull a into an empty prefix (a first sync) %v", err)
	}
	d.head = b
	resp, err = revCall(ctx, client, "fetch", types.RevisionFetchParamsData{Prefix: pfx, Remote: remote})
	if err != nil {
		return "", fmt.Errorf("fetch b: %w", err)
	}
	if resp.Status != 200 {
		return "", fmt.Errorf("client-mode fetch of b answered %d %s", resp.Status, revisionErrorCode(resp))
	}
	return pfx, nil
}

// findAncestor asks find-ancestor for (a, b) at prefix.
func findAncestor(ctx context.Context, client *PeerClient, prefix string, a, b hash.Hash) (types.ExecuteResponseData, hash.Hash, error) {
	resp, err := revCall(ctx, client, "find-ancestor", types.RevisionAncestorParamsData{Prefix: prefix, VersionA: a, VersionB: b})
	if err != nil {
		return resp, hash.Hash{}, err
	}
	var ar types.RevisionAncestorResultData
	if resp.Status == 200 {
		if _, err := decodeRevisionResult(resp, &ar); err != nil {
			return resp, hash.Hash{}, err
		}
	}
	return resp, ar.Ancestor, nil
}

// REV-SHALLOW-COMMON-1. The deciding boundary is Y1: it is in C, and z, a
// member of the held maximal set {B, z}, is not Y1 nor a held descendant of
// it. The smallest-hash member of the held set is z (built so); a kernel
// that skips §12.1's second clause answers z.
func revShallowCommon(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newScriptedDAG()
	sr := d.remote(nil)
	return remoteSession(client, sr, func(remote string) CheckOutcome {
		s, err := buildCommonShape(d, "cm")
		if err != nil {
			return FailCheck("REV-SHALLOW-COMMON-1 fixture: " + err.Error())
		}
		d.withheld[s.X] = true
		pfx, err := heldPair(ctx, client, d, sr, "shcommon", remote, s.a, s.b)
		if err != nil {
			return revFixtureOutcome("REV-SHALLOW-COMMON-1", err)
		}
		fresp, anc, err := findAncestor(ctx, client, pfx, s.a, s.b)
		if err != nil {
			return FailCheck("find-ancestor: " + err.Error())
		}
		if ed := revErrorData(fresp); fresp.Status != 409 || ed.Code != "shallow_history" || ed.Version != s.Y1 {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-COMMON-1 FAIL: find-ancestor(a, b) with Y1's parent not held answered %d %q version=%s ancestor=%s; want 409 shallow_history naming Y1 (%s). The held maximal set is {B (%s), z (%s)} and z sorts first: z may be an ancestor of B through what is not held (Am. 2 section 12.1)", fresp.Status, ed.Code, ed.Version, anc, s.Y1, s.B, s.z))
		}
		// 4.0 retires the merge arm: no merge reads a merge base (§3.3).

		// Control 1: a fresh DAG of the same shape, X served.
		d1 := newScriptedDAG()
		sr1 := d1.remote(nil)
		client.revisionRemote = sr1
		s1, err := buildCommonShape(d1, "cm1")
		if err != nil {
			return FailCheck("control 1 fixture: " + err.Error())
		}
		pfx1, err := heldPair(ctx, client, d1, sr1, "shcommon1", remote, s1.a, s1.b)
		if err != nil {
			return revFixtureOutcome("REV-SHALLOW-COMMON-1 control 1", err)
		}
		cresp, canc, err := findAncestor(ctx, client, pfx1, s1.a, s1.b)
		if err != nil || cresp.Status != 200 || canc != s1.B {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-COMMON-1 control 1 FAIL: with Y1's parent held, find-ancestor answered %d %s ancestor=%s (%v); want 200 and B (%s), the one maximal common ancestor", cresp.Status, revisionErrorCode(cresp), canc, err, s1.B))
		}
		cm, err := revCall(ctx, client, "merge", types.RevisionMergeParamsData{Prefix: pfx1, RemoteVersion: s1.b})
		if err != nil {
			return FailCheck("control 1 merge: " + err.Error())
		}
		if _, err := revMergeResult(cm); err != nil {
			return FailCheck("REV-SHALLOW-COMMON-1 control 1 FAIL: with the history held, the merge " + err.Error())
		}

		// Control 2: a boundary below B only. a2 → B, b2 → B, B → Y1 → (X
		// not held): C = {B, Y1}, M = {B}, and B descends from the boundary
		// Y1, so nothing behind Y1 can relate two members.
		d2 := newScriptedDAG()
		sr2 := d2.remote(nil)
		client.revisionRemote = sr2
		s2, err := buildCommonShape(d2, "cm2")
		if err != nil {
			return FailCheck("control 2 fixture: " + err.Error())
		}
		a2, err := d2.version(map[string]entity.Entity{"f": d2.leaf("a2")}, s2.B)
		if err != nil {
			return FailCheck("control 2 fixture: " + err.Error())
		}
		b2, err := d2.version(map[string]entity.Entity{"f": d2.leaf("b2")}, s2.B)
		if err != nil {
			return FailCheck("control 2 fixture: " + err.Error())
		}
		d2.withheld[s2.X] = true
		pfx2, err := heldPair(ctx, client, d2, sr2, "shcommon2", remote, a2, b2)
		if err != nil {
			return revFixtureOutcome("REV-SHALLOW-COMMON-1 control 2", err)
		}
		c2, canc2, err := findAncestor(ctx, client, pfx2, a2, b2)
		if err != nil || c2.Status != 200 || canc2 != s2.B {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-COMMON-1 control 2 FAIL: with a boundary (Y1) below B only and B the sole held maximal member, find-ancestor answered %d %s ancestor=%s version=%s (%v); want 200 and B (%s): a boundary below every member of M decides nothing and is never named", c2.Status, revisionErrorCode(c2), canc2, revErrorData(c2).Version, err, s2.B))
		}
		// The same control at merge (Am. 6 section 16.2): both walks reach
		// Y1, so the relationship is diverged and the merge completes.
		m2, err := revCall(ctx, client, "merge", types.RevisionMergeParamsData{Prefix: pfx2, RemoteVersion: b2})
		if err != nil {
			return FailCheck("control 2 merge: " + err.Error())
		}
		if mr, err := revMergeResult(m2); err != nil || mr.Version.IsZero() {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-COMMON-1 control 2 FAIL: merge of b2 at head a2, with a boundary (Y1) below B only, %v version=%s (version=%s); want 200 and a merge with base B (%s): a boundary both walks reach hides neither head (Am. 6 section 16.2)", err, mr.Version, revErrorData(m2).Version, s2.B))
		}
		return PassCheck("find-ancestor answers 409 shallow_history naming Y1 (z sorts before B); with Y1's parent held it answers B and the merge completes; with a boundary below B only it answers B and the merge completes")
	})
}

// REV-SHALLOW-RELATION-1. The follower's head is c1 and the remote's newest
// r2 is two versions above it (c1 ← r1 ← r2). Fetched at depth 1 it holds r2
// and not r1: neither walk reaches the other head, and the walk from r2 stopped
// at a boundary, so the relationship has no answer and merge refuses. status
// returns no relationship, walks nothing, and answers 200 at the same state
// (Am. 6 section 16.1). Control: at full depth the merge is a fast-forward.
func revShallowRelation1(ctx context.Context, client *PeerClient) CheckOutcome {
	// run builds the follower: head c1, remote c1 ← r1 ← r2, followed by a
	// fetch at depth 1 or at full depth. It answers the prefix and r2.
	run := func(tag string, depth1 bool) (string, hash.Hash, error) {
		d := newScriptedDAG()
		sr := d.remote(nil)
		client.revisionRemote = sr
		defer func() { client.revisionRemote = nil }()
		remote := client.identityPeerIDString()
		pfx := revisionTestPrefix(tag)
		x := d.leaf("x")
		c1, err := d.version(map[string]entity.Entity{"x": x})
		if err != nil {
			return "", hash.Hash{}, err
		}
		d.head = c1
		d.refresh(sr)
		pr, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: remote})
		if err != nil {
			return "", hash.Hash{}, err
		}
		if len(sr.Asked()) == 0 {
			return "", hash.Hash{}, errNotReached{pr}
		}
		if _, err := revMergeResult(pr); err != nil {
			return "", hash.Hash{}, fmt.Errorf("first pull %v", err)
		}
		y := d.leaf("y")
		r1, err := d.version(map[string]entity.Entity{"x": x, "y": y}, c1)
		if err != nil {
			return "", hash.Hash{}, err
		}
		r2, err := d.version(map[string]entity.Entity{"x": x, "y": y, "z": d.leaf("z")}, r1)
		if err != nil {
			return "", hash.Hash{}, err
		}
		d.head = r2
		d.refresh(sr)
		fp := types.RevisionFetchParamsData{Prefix: pfx, Remote: remote}
		if depth1 {
			one := uint64(1)
			fp.Depth = &one
		}
		fr, err := revCall(ctx, client, "fetch", fp)
		if err != nil || fr.Status != 200 {
			return "", r2, fmt.Errorf("client-mode fetch answered %d %s (%v)", fr.Status, revisionErrorCode(fr), err)
		}
		return pfx, r2, nil
	}
	pfx, r2, err := run("shrel1", true)
	if err != nil {
		return revFixtureOutcome("REV-SHALLOW-RELATION-1", err)
	}
	sresp, err := revCall(ctx, client, "status", types.RevisionStatusParamsData{Prefix: pfx})
	if err != nil {
		return FailCheck("status: " + err.Error())
	}
	if sresp.Status != 200 {
		ed := revErrorData(sresp)
		return FailCheck(fmt.Sprintf("REV-SHALLOW-RELATION-1 FAIL: status at a follower that fetched r2 at depth 1 answered %d %q version=%s; want 200: status returns no relationship and walks nothing, so a cut remote history does not withhold the head or the counts (Am. 6 section 16.1)", sresp.Status, ed.Code, ed.Version))
	}
	resp, err := revCall(ctx, client, "merge", types.RevisionMergeParamsData{Prefix: pfx, RemoteVersion: r2})
	if err != nil {
		return FailCheck("merge: " + err.Error())
	}
	if ed := revErrorData(resp); resp.Status != 409 || ed.Code != "shallow_history" || ed.Version != r2 {
		return FailCheck(fmt.Sprintf("REV-SHALLOW-RELATION-1 FAIL: merge of r2 at a follower that fetched it at depth 1, two versions above its head, answered %d %q version=%s; want 409 shallow_history naming r2 (%s): neither walk found the other head and only one reached a boundary, so there is no relationship to act on, and diverged would three-way merge (Am. 4 section 14.1)", resp.Status, ed.Code, ed.Version, r2))
	}
	cpfx, cr2, err := run("shrel1ctl", false)
	if err != nil {
		return revFixtureOutcome("REV-SHALLOW-RELATION-1 control", err)
	}
	cresp, err := revCall(ctx, client, "merge", types.RevisionMergeParamsData{Prefix: cpfx, RemoteVersion: cr2})
	if err != nil {
		return FailCheck("control merge: " + err.Error())
	}
	if mr, err := revMergeResult(cresp); err != nil || mr.Status != "fast_forward" || mr.Version != cr2 {
		return FailCheck(fmt.Sprintf("REV-SHALLOW-RELATION-1 control FAIL: merge of r2 at the same follower fetched at full depth: %v status=%q version=%s; want 200 fast_forward to r2 (%s): the follower is behind", err, mr.Status, mr.Version, cr2))
	}
	return PassCheck("at the depth-1 follower status answers 200 and merge answers 409 shallow_history naming the boundary; at full depth merge answers fast_forward")
}

// REV-SHALLOW-RELATION-2. The target pulls p, whose parent z the remote never
// serves, into a fresh prefix (pointer p), then commits h on top. The walk
// from p stops at a boundary without finding h, and the walk from h finds p:
// ahead, a found answer, which no boundary can undo.
func revShallowRelation2(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newScriptedDAG()
	sr := d.remote(nil)
	return remoteSession(client, sr, func(remote string) CheckOutcome {
		z, err := d.version(map[string]entity.Entity{"x": d.leaf("z")})
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		p, err := d.version(map[string]entity.Entity{"x": d.leaf("p")}, z)
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		d.withheld[z] = true
		d.head = p
		d.refresh(sr)
		pfx := revisionTestPrefix("shrel2")
		pr, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: remote})
		if err != nil {
			return FailCheck("pull: " + err.Error())
		}
		if len(sr.Asked()) == 0 {
			return notReached("REV-SHALLOW-RELATION-2", pr)
		}
		if _, err := revMergeResult(pr); err != nil {
			return FailCheck("REV-SHALLOW-RELATION-2 fixture: a first pull of p, whose parent the remote does not serve, " + err.Error())
		}
		if _, err := client.TreePut(ctx, pfx+"mine", d.leaf("mine")); err != nil {
			return FailCheck("put: " + err.Error())
		}
		h, err := revCommit(ctx, client, pfx)
		if err != nil {
			return FailCheck("commit: " + err.Error())
		}
		resp, err := revCall(ctx, client, "status", types.RevisionStatusParamsData{Prefix: pfx})
		if err != nil {
			return FailCheck("status: " + err.Error())
		}
		if resp.Status != 200 {
			ed := revErrorData(resp)
			return FailCheck(fmt.Sprintf("REV-SHALLOW-RELATION-2 FAIL: status at a follower whose head h (%s) descends from its remote pointer p (%s), p's parent not held, answered %d %q version=%s; want 200: the walk from h finds p, so the relationship is ahead, and a found answer is never refused (Am. 4 section 14.1)", h, p, resp.Status, ed.Code, ed.Version))
		}
		var st types.RevisionStatusData
		if _, err := decodeRevisionResult(resp, &st); err != nil || st.Head != h {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-RELATION-2 FAIL: status answered 200 with head %s (%v); want h (%s)", st.Head, err, h))
		}
		mresp, err := revCall(ctx, client, "merge", types.RevisionMergeParamsData{Prefix: pfx, RemoteVersion: p})
		if err != nil {
			return FailCheck("merge: " + err.Error())
		}
		if mr, err := revMergeResult(mresp); err != nil || mr.Status != "already_ahead" {
			ed := revErrorData(mresp)
			return FailCheck(fmt.Sprintf("REV-SHALLOW-RELATION-2 FAIL: merge of the remote pointer p (%s) at a follower whose head h (%s) descends from it, p's parent not held: %v status=%q version=%s; want 200 already_ahead: the walk from h finds p, and a found answer is never refused (Am. 4 section 14.1, Am. 6 section 16.1)", p, h, err, mr.Status, ed.Version))
		}
		return PassCheck("at a follower one version ahead of a pointer whose parent is not held, merge answers already_ahead and status 200 (ahead is found; the boundary below the pointer does not refuse it)")
	})
}

// REV-SHALLOW-RELATION-3. a → X and b → X, with X's parent w never served:
// both walks reach X, the one boundary, so it hides neither head and the
// heads are diverged; X is the sole held maximal common ancestor, so the
// merge's base is X (Am. 6 section 16.2). A kernel that withholds the
// relationship at any boundary answers 409 naming X. Control: b2 → {X2, Y}
// with Y's parent never served. Only b2's walk reaches Y, and b2 could lie
// behind it as far as a2's walk knows: 409 naming Y.
func revShallowRelation3(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newScriptedDAG()
	sr := d.remote(nil)
	return remoteSession(client, sr, func(remote string) CheckOutcome {
		ver := func(d *scriptedDAG, n string, parents ...hash.Hash) (hash.Hash, error) {
			return d.version(map[string]entity.Entity{"f": d.leaf("rel3-" + n)}, parents...)
		}
		// f both heads write (one field, content, two ways: open over any
		// base); h only a writes; k neither.
		files := func(f, h, k string) map[string]entity.Entity {
			return map[string]entity.Entity{"f": d.leaf("rel3-f-" + f), "h": d.leaf("rel3-h-" + h), "k": d.leaf("rel3-k-" + k)}
		}
		w, err := d.version(files("w", "w", "w"))
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		x, err := d.version(files("X", "X", "X"), w)
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		a, err := d.version(files("a", "a", "X"), x)
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		b, err := d.version(files("b", "X", "X"), x)
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		d.withheld[w] = true
		pfx, err := heldPair(ctx, client, d, sr, "shrel3", remote, a, b)
		if err != nil {
			return revFixtureOutcome("REV-SHALLOW-RELATION-3", err)
		}
		fresp, anc, err := findAncestor(ctx, client, pfx, a, b)
		if err != nil || fresp.Status != 200 || anc != x {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-RELATION-3 FAIL: find-ancestor(a, b) over a common X (%s) whose parent is not held answered %d %s ancestor=%s version=%s (%v); want 200 and X: a boundary below every member of M decides nothing (Am. 2 section 12.1)", x, fresp.Status, revisionErrorCode(fresp), anc, revErrorData(fresp).Version, err))
		}
		mresp, err := revCall(ctx, client, "merge", types.RevisionMergeParamsData{Prefix: pfx, RemoteVersion: b})
		if err != nil {
			return FailCheck("merge: " + err.Error())
		}
		mr, err := revMergeResult(mresp)
		if err != nil || mr.Version.IsZero() {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-RELATION-3 FAIL: merge of b at head a, both over a common X (%s) whose parent is not held: %v version=%s (409 version=%s); want 200: the merge completes, f open over a base at one writing boundary, h the one head's write, k the members' binding (%s §23.2)", x, err, mr.Version, revErrorData(mresp).Version, pfAm14))
		}
		if mr.Status != "merged_with_conflicts" || len(mr.Conflicts) != 1 || mr.Conflicts[0] != "f" {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-RELATION-3 FAIL: the merge answered %q naming %v; want merged_with_conflicts naming f alone (both heads changed its one field two ways)", mr.Status, mr.Conflicts))
		}
		for _, c := range []struct{ path, want, why string }{
			{"h", "rel3-h-a", "the one head's write"},
			{"k", "rel3-k-X", "the members' binding"},
		} {
			got, err := boundHash(ctx, client, pfx+c.path)
			if want := d.leaf(c.want).ContentHash; err != nil || got != want {
				return FailCheck(fmt.Sprintf("REV-SHALLOW-RELATION-3 FAIL: after the merge %s binds %s (%v); want %s, %s", c.path, got, err, want, c.why))
			}
		}
		if _, bound, err := treeBoundAt(ctx, client, pfx+".conflicts/f"); err != nil || !bound {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-RELATION-3 FAIL: no record at .conflicts/f after the merge (%v); want the record naming the two writes", err))
		}

		// Control: a boundary only one walk reaches.
		d2 := newScriptedDAG()
		sr2 := d2.remote(nil)
		client.revisionRemote = sr2
		w2, err := ver(d2, "w2")
		if err != nil {
			return FailCheck("control fixture: " + err.Error())
		}
		x2, err := ver(d2, "X2", w2)
		if err != nil {
			return FailCheck("control fixture: " + err.Error())
		}
		v, err := ver(d2, "v")
		if err != nil {
			return FailCheck("control fixture: " + err.Error())
		}
		y, err := ver(d2, "Y", v)
		if err != nil {
			return FailCheck("control fixture: " + err.Error())
		}
		a2, err := ver(d2, "a2", x2)
		if err != nil {
			return FailCheck("control fixture: " + err.Error())
		}
		b2, err := ver(d2, "b2", x2, y)
		if err != nil {
			return FailCheck("control fixture: " + err.Error())
		}
		d2.withheld[w2] = true
		d2.withheld[v] = true
		pfx2, err := heldPair(ctx, client, d2, sr2, "shrel3ctl", remote, a2, b2)
		if err != nil {
			return revFixtureOutcome("REV-SHALLOW-RELATION-3 control", err)
		}
		cresp, err := revCall(ctx, client, "merge", types.RevisionMergeParamsData{Prefix: pfx2, RemoteVersion: b2})
		if err != nil {
			return FailCheck("control merge: " + err.Error())
		}
		if ed := revErrorData(cresp); cresp.Status != 409 || ed.Code != "shallow_history" || ed.Version != y {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-RELATION-3 control FAIL: merge of b2 at head a2, where only b2's walk reaches the boundary Y (%s), answered %d %q version=%s; want 409 shallow_history naming Y: a boundary one walk reaches may hide the other head (Am. 6 section 16.2)", y, cresp.Status, ed.Code, ed.Version))
		}
		return PassCheck("two heads over a common X whose parent is not held: find-ancestor answers X; the merge completes with f open and recorded, h the one head's write, k the members' binding; a boundary only one walk reaches: merge answers 409 shallow_history naming it")
	})
}

// REV-SHALLOW-DEEPEN-2: the deepen served (base found, merge completes) and
// the deepen answered without the boundary's parents (502 incomplete_walk
// naming the smallest unheld parent, declared by the boundary, after one
// deepen). r3 has one parent, r2.
func revShallowDeepen2(ctx context.Context, client *PeerClient) CheckOutcome {
	// Served.
	d := newScriptedDAG()
	served := remoteSession(client, d.remote(nil), func(remote string) CheckOutcome {
		f, err := buildShallowFollower(ctx, client, d, "shdeep", remote, true)
		if err != nil {
			return revFixtureOutcome("REV-SHALLOW-DEEPEN-2", err)
		}
		resp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: f.prefix, Remote: remote})
		if err != nil {
			return FailCheck("pull: " + err.Error())
		}
		mr, err := revMergeResult(resp)
		if err != nil || mr.Version.IsZero() {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-DEEPEN-2 FAIL: a remote that serves the deepen page, and the pull %v (version %s); want 200 and a merge", err, mr.Version))
		}
		if len(deepenPages(f.sr.FetchParams())) == 0 {
			return FailCheck("REV-SHALLOW-DEEPEN-2 FAIL: the pull merged without a deepen page")
		}
		return PassCheck("")
	})
	if served.Severity() != Pass {
		return served
	}
	// Not served: the deepen page names head and carries no versions.
	e := newScriptedDAG()
	asked := 0
	var r3 hash.Hash
	onFetch := func(p types.RevisionFetchParamsData) (uint, string, types.RevisionFetchResultData, map[hash.Hash]entity.Entity) {
		if len(p.Frontier) == 0 {
			return e.answer(p)
		}
		asked++
		no := false
		return 200, "", types.RevisionFetchResultData{Head: r3, HasMore: &no}, map[hash.Hash]entity.Entity{}
	}
	return remoteSession(client, e.remote(onFetch), func(remote string) CheckOutcome {
		f, err := buildShallowFollower(ctx, client, e, "shdeepn", remote, true)
		if err != nil {
			return revFixtureOutcome("REV-SHALLOW-DEEPEN-2", err)
		}
		r3 = f.r3
		resp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: f.prefix, Remote: remote})
		if err != nil {
			return FailCheck("pull: " + err.Error())
		}
		ed := revErrorData(resp)
		if resp.Status != 502 || ed.Code != "incomplete_walk" || ed.MissingHash != f.r2 || ed.DeclaredBy != f.r3 {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-DEEPEN-2 FAIL: a remote that answers the deepen page without r3's parent, and the pull answered %d %q missing_hash=%s declared_by=%s; want 502 incomplete_walk, missing_hash r2 (%s), declared_by r3 (%s) (Am. 3 section 13.2)", resp.Status, ed.Code, ed.MissingHash, ed.DeclaredBy, f.r2, f.r3))
		}
		if asked != 1 {
			return FailCheck(fmt.Sprintf("REV-SHALLOW-DEEPEN-2 FAIL: the pull asked the remote %d times for the same boundary's parents; one deepen per boundary", asked))
		}
		return PassCheck("a served deepen page merges; a deepen page without the boundary's parents answers 502 incomplete_walk (missing r2, declared by r3) after one deepen")
	})
}

// REV-PULL-DEEPEN-404: the remote answers the deepen's frontier — r2, which
// its own r3 declared — with 404 version_not_found.
func revPullDeepen404(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newScriptedDAG()
	onFetch := func(p types.RevisionFetchParamsData) (uint, string, types.RevisionFetchResultData, map[hash.Hash]entity.Entity) {
		if len(p.Frontier) == 0 {
			return d.answer(p)
		}
		return 404, "version_not_found", types.RevisionFetchResultData{}, nil
	}
	return remoteSession(client, d.remote(onFetch), func(remote string) CheckOutcome {
		f, err := buildShallowFollower(ctx, client, d, "pd404", remote, true)
		if err != nil {
			return revFixtureOutcome("REV-PULL-DEEPEN-404", err)
		}
		resp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: f.prefix, Remote: remote})
		if err != nil {
			return FailCheck("pull: " + err.Error())
		}
		if len(deepenPages(f.sr.FetchParams())) == 0 {
			return FailCheck(fmt.Sprintf("REV-PULL-DEEPEN-404 FAIL: the pull answered %d %s without a deepen page, so the 404 was never asked for", resp.Status, revisionErrorCode(resp)))
		}
		ed := revErrorData(resp)
		if resp.Status != 502 || ed.Code != "incomplete_walk" || ed.MissingHash != f.r2 || ed.DeclaredBy != f.r3 {
			return FailCheck(fmt.Sprintf("REV-PULL-DEEPEN-404 FAIL: the remote answered the deepen's frontier r2 (declared by its own r3) 404 version_not_found, and the pull answered %d %q missing_hash=%s declared_by=%s remote_code=%q; want 502 incomplete_walk, missing_hash r2 (%s), declared_by r3 (%s), never remote_refused (section 3p.2)", resp.Status, ed.Code, ed.MissingHash, ed.DeclaredBy, ed.RemoteCode, f.r2, f.r3))
		}
		return PassCheck("a 404 version_not_found to the deepen's declared frontier answers 502 incomplete_walk naming r2, declared by r3")
	})
}

// pullBindsNothing reports what a refused pull bound, or "": the prefix has
// no head and the remote pointer is unbound.
func pullBindsNothing(ctx context.Context, client *PeerClient, prefix, remote string) string {
	if h, err := revHead(ctx, client, prefix); err != nil {
		return "status: " + err.Error()
	} else if !h.IsZero() {
		return fmt.Sprintf("head is %s", h)
	}
	if ptr, ok, err := revRemotePointer(ctx, client, prefix, remote); err != nil {
		return "read the remote pointer: " + err.Error()
	} else if ok {
		return fmt.Sprintf("the remote pointer is bound to %s", ptr)
	}
	return ""
}

// pullOneVersion is a DAG with one version, and a pull of it into a fresh
// prefix: the control of the refusal rows.
func pullOneVersion(ctx context.Context, client *PeerClient, d *scriptedDAG, sr *scriptedRevisionRemote, tag, remote string) (string, types.ExecuteResponseData, error) {
	if d.head.IsZero() {
		v, err := d.version(map[string]entity.Entity{"x": d.leaf("one"), "y": d.leaf("two")})
		if err != nil {
			return "", types.ExecuteResponseData{}, err
		}
		d.head = v
	}
	d.refresh(sr)
	pfx := revisionTestPrefix(tag)
	resp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: remote})
	return pfx, resp, err
}

// REV-PULL-REFUSED.
func revPullRefused(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newScriptedDAG()
	refuse := true
	onFetch := func(p types.RevisionFetchParamsData) (uint, string, types.RevisionFetchResultData, map[hash.Hash]entity.Entity) {
		if refuse {
			return 403, "capability_denied", types.RevisionFetchResultData{}, nil
		}
		return d.answer(p)
	}
	sr := d.remote(onFetch)
	return remoteSession(client, sr, func(remote string) CheckOutcome {
		pfx, resp, err := pullOneVersion(ctx, client, d, sr, "prefused", remote)
		if err != nil {
			return FailCheck("pull: " + err.Error())
		}
		if len(sr.Asked()) == 0 {
			return notReached("REV-PULL-REFUSED", resp)
		}
		ed := revErrorData(resp)
		if resp.Status != 502 || ed.Code != "remote_refused" || ed.RemoteStatus == nil || *ed.RemoteStatus != 403 || ed.RemoteCode != "capability_denied" {
			rs := "absent"
			if ed.RemoteStatus != nil {
				rs = fmt.Sprint(*ed.RemoteStatus)
			}
			return FailCheck(fmt.Sprintf("REV-PULL-REFUSED FAIL: the remote refused this peer's fetch 403 capability_denied and the pull answered %d %q remote_status=%s remote_code=%q; want 502 remote_refused, remote_status 403, remote_code capability_denied (section 3k.1)", resp.Status, ed.Code, rs, ed.RemoteCode))
		}
		if what := pullBindsNothing(ctx, client, pfx, remote); what != "" {
			return FailCheck("REV-PULL-REFUSED FAIL: a refused pull wrote a binding: " + what)
		}
		refuse = false
		cpfx, cresp, err := pullOneVersion(ctx, client, d, sr, "prefusedctl", remote)
		if err != nil {
			return FailCheck("control pull: " + err.Error())
		}
		if _, err := revMergeResult(cresp); err != nil {
			return FailCheck("REV-PULL-REFUSED control: the same remote serving everything, and the pull " + err.Error())
		}
		if h, err := revHead(ctx, client, cpfx); err != nil || h != d.head {
			return FailCheck(fmt.Sprintf("REV-PULL-REFUSED control: after the pull head is %s (%v), want the remote's %s", h, err, d.head))
		}
		return PassCheck("a fetch refused 403 capability_denied answers 502 remote_refused (remote_status 403, remote_code capability_denied) and binds nothing; served, the pull merges")
	})
}

// REV-PULL-WITHHELD: the remote serves the version and not its trie's leaf.
func revPullWithheld(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newScriptedDAG()
	sr := d.remote(nil)
	return remoteSession(client, sr, func(remote string) CheckOutcome {
		leaf := d.leaf("withheld")
		v, err := d.version(map[string]entity.Entity{"x": leaf})
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		d.head = v
		ve := d.entries[v]
		ved, _ := types.RevisionEntryDataFromEntity(ve)
		pfx := revisionTestPrefix("pwithheld")
		// Serve everything but the leaf.
		d.refresh(sr)
		delete(sr.serves, leaf.ContentHash)
		resp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: remote})
		if err != nil {
			return FailCheck("pull: " + err.Error())
		}
		if len(sr.Asked()) == 0 {
			return notReached("REV-PULL-WITHHELD", resp)
		}
		ed := revErrorData(resp)
		if resp.Status != 502 || ed.Code != "incomplete_walk" || ed.MissingHash != leaf.ContentHash || ed.DeclaredBy != ved.Root {
			return FailCheck(fmt.Sprintf("REV-PULL-WITHHELD FAIL: the remote answered the leaf its version's trie declares missing, and the pull answered %d %q missing_hash=%s declared_by=%s; want 502 incomplete_walk, missing_hash the leaf (%s), declared_by the trie node that names it (%s) (section 3k.1, EXTENSION-TREE §3.8)", resp.Status, ed.Code, ed.MissingHash, ed.DeclaredBy, leaf.ContentHash, ved.Root))
		}
		if what := pullBindsNothing(ctx, client, pfx, remote); what != "" {
			return FailCheck("REV-PULL-WITHHELD FAIL: a pull whose trie was withheld wrote a binding: " + what)
		}
		d.refresh(sr)
		cpfx, cresp, err := pullOneVersion(ctx, client, d, sr, "pwithheldctl", remote)
		if err != nil {
			return FailCheck("control pull: " + err.Error())
		}
		if _, err := revMergeResult(cresp); err != nil {
			return FailCheck("REV-PULL-WITHHELD control: the same remote serving everything, and the pull " + err.Error())
		}
		if h, err := revHead(ctx, client, cpfx); err != nil || h != v {
			return FailCheck(fmt.Sprintf("REV-PULL-WITHHELD control: after the pull head is %s (%v), want %s", h, err, v))
		}
		return PassCheck("a leaf the remote answers missing gives 502 incomplete_walk (missing_hash the leaf, declared_by its trie node) and binds nothing; served, the pull merges")
	})
}

// REV-PULL-UNREACHABLE: the target is told where the remote is — a transport
// profile for a fresh peer id at a local port nothing listens on — and the
// dial reaches no responder.
func revPullUnreachable(ctx context.Context, client *PeerClient) CheckOutcome {
	pid, addr, cleanup, err := unreachablePeer(ctx, client)
	if err != nil {
		return FailCheck("REV-PULL-UNREACHABLE fixture: " + err.Error())
	}
	defer cleanup()
	pfx := revisionTestPrefix("punreach")
	resp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: pid})
	if err != nil {
		return FailCheck("pull: " + err.Error())
	}
	ed := revErrorData(resp)
	if resp.Status != 503 || ed.Code != "service_unavailable" {
		return FailCheck(fmt.Sprintf("REV-PULL-UNREACHABLE FAIL: a pull from a remote whose transport (%s) has no listener answered %d %q remote_status=%v; want 503 service_unavailable: the dial reached no responder, so no §4.7 or §6.12 code applies (section 3o.1), and never remote_refused, which says the remote answered", addr, resp.Status, ed.Code, ed.RemoteStatus))
	}
	if what := pullBindsNothing(ctx, client, pfx, pid); what != "" {
		return FailCheck("REV-PULL-UNREACHABLE FAIL: an unreachable pull wrote a binding: " + what)
	}
	return PassCheck(fmt.Sprintf("a pull from a remote with no listener answers 503 %s, as itself, and binds nothing", ed.Code))
}

// REV-PULL-SINCE-POINTER, as EXTENSION-REVISION 3.21 §11.2a lands it: A and
// B both edit and each pulls the other once; A edits again; B pulls A with no
// `since`: B's `since` is the content versions under the head it last took
// from A, and A's `fetch` returns only the versions after it. Control: B
// passes its own head, and the walk returns the whole history to the bound.
//
// The validator plays one writer and the target the other, both ways round,
// on a common root r: B pulls A first, so B's pointer for A is A1, and A then
// takes B's merge. "B's own head" in the control is B's head after a further
// local edit, the only one A cannot place (go's reading; py's row reads it so).
//
// Sender (the target is B): the `since` its pull sends, read where it arrives.
// Responder (the target is A): what its `fetch` returns for B's two sinces.
func revPullSincePointer(ctx context.Context, client *PeerClient) CheckOutcome {
	if out := revPullSincePointerSender(ctx, client); out.Severity() != Pass {
		return out
	}
	return revPullSincePointerResponder(ctx, client)
}

// revVersionEntity is version h of prefix's history at the target, read from
// a whole-history fetch's included map.
func revVersionEntity(ctx context.Context, client *PeerClient, prefix string, h hash.Hash) (entity.Entity, bool) {
	resp, env, err := client.RevisionExecuteFull(ctx, "fetch", types.RevisionFetchParamsData{Prefix: prefix})
	if err != nil || resp.Status != 200 {
		return entity.Entity{}, false
	}
	included := env.Included
	var resultEnt entity.Entity
	if err := ecf.Decode(resp.Result, &resultEnt); err == nil {
		if _, inc, err := unwrapResultEnvelope(resultEnt); err == nil && inc != nil {
			included = inc
		}
	}
	e, ok := included[h]
	return e, ok && e.ContentHash == h
}

// adopt takes the target's versions into the DAG: this remote now holds them
// and serves their entries (the remote's side of a pull of the target).
func (d *scriptedDAG) adopt(ctx context.Context, client *PeerClient, prefix string, vs ...hash.Hash) error {
	for _, v := range vs {
		e, ok := revVersionEntity(ctx, client, prefix, v)
		if !ok {
			return fmt.Errorf("the target's fetch of %s did not include version %s", prefix, v)
		}
		ved, err := types.RevisionEntryDataFromEntity(e)
		if err != nil {
			return fmt.Errorf("version %s: %w", v, err)
		}
		d.entries[v] = e
		d.parents[v] = ved.Parents
	}
	return nil
}

func revPullSincePointerSender(ctx context.Context, client *PeerClient) CheckOutcome {
	d := newScriptedDAG()
	sr := d.remote(nil)
	return remoteSession(client, sr, func(remote string) CheckOutcome {
		const row = "REV-PULL-SINCE-POINTER"
		pfx := revisionTestPrefix("psince")
		f, a1Leaf, a2Leaf := d.leaf("f"), d.leaf("A1"), d.leaf("A2")
		b1Leaf, b2Leaf := d.leaf("B1"), d.leaf("B2")
		r, err := d.version(map[string]entity.Entity{"f": f})
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		d.head = r
		d.refresh(sr)
		resp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: remote})
		if err != nil {
			return FailCheck("pull the root: " + err.Error())
		}
		if len(sr.Asked()) == 0 {
			return notReached(row, resp)
		}
		if _, err := revMergeResult(resp); err != nil {
			return FailCheck(row + " fixture: B's pull of the root " + err.Error())
		}
		// Both edit on r.
		if _, err := client.TreePut(ctx, pfx+"b", b1Leaf); err != nil {
			return FailCheck("put: " + err.Error())
		}
		b1, err := revCommit(ctx, client, pfx)
		if err != nil {
			return FailCheck(err.Error())
		}
		a1, err := d.version(map[string]entity.Entity{"f": f, "a": a1Leaf}, r)
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		d.head = a1
		d.refresh(sr)
		// B pulls A.
		resp, err = revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: remote})
		if err != nil {
			return FailCheck("B pulls A: " + err.Error())
		}
		if _, err := revMergeResult(resp); err != nil {
			return FailCheck(row + " fixture: B's pull of A1 " + err.Error())
		}
		mb, err := revHead(ctx, client, pfx)
		if err != nil {
			return FailCheck(err.Error())
		}
		if ptr, ok, err := revRemotePointer(ctx, client, pfx, remote); err != nil || !ok || ptr != a1 {
			return FailCheck(fmt.Sprintf("%s fixture: after B pulled A the remote pointer is %s (bound %v, %v), want A1 %s", row, ptr, ok, err, a1))
		}
		// A pulls B: it takes B's merge (a fast-forward), then edits again.
		if err := d.adopt(ctx, client, pfx, b1, mb); err != nil {
			return FailCheck(row + " fixture: A takes B's merge: " + err.Error())
		}
		a2, err := d.version(map[string]entity.Entity{"f": f, "a": a2Leaf, "b": b1Leaf}, mb)
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		d.head = a2
		d.refresh(sr)
		// B pulls A with no since.
		n := len(sr.FetchParams())
		if resp, err = revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: remote}); err != nil {
			return FailCheck("B pulls A again: " + err.Error())
		}
		fps := sr.FetchParams()
		if len(fps) <= n {
			return FailCheck(row + " FAIL: B's second pull of A sent no fetch")
		}
		if !sinceIs(fps[n].Since, a1) {
			return FailCheck(fmt.Sprintf("%s FAIL: A and B each pulled the other once and A edited again; B's pull with no since sent fetch since=%v; want [A1 %s], the content versions under the head it last took from A (its remote pointer), not B's merge %s nor B's own B1 %s (EXTENSION-REVISION 3.21 section 4.4.8)", row, fps[n].Since, a1, mb, b1))
		}
		if _, err := revMergeResult(resp); err != nil {
			return FailCheck(row + " fixture: B's second pull of A " + err.Error())
		}
		// Control: B passes its own head, after a further local edit.
		if _, err := client.TreePut(ctx, pfx+"b", b2Leaf); err != nil {
			return FailCheck("put: " + err.Error())
		}
		own, err := revCommit(ctx, client, pfx)
		if err != nil {
			return FailCheck(err.Error())
		}
		n = len(sr.FetchParams())
		if _, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: remote, Since: types.SinceList{own}}); err != nil {
			return FailCheck("control pull: " + err.Error())
		}
		fps = sr.FetchParams()
		if len(fps) <= n || !sinceIs(fps[n].Since, own) {
			got := "no fetch"
			if len(fps) > n {
				got = fmt.Sprint(fps[n].Since)
			}
			return FailCheck(fmt.Sprintf("%s control FAIL: B's pull carrying its own head %s as since sent %s; a caller that passes a since gets that since", row, own, got))
		}
		return PassCheck("")
	})
}

func revPullSincePointerResponder(ctx context.Context, client *PeerClient) CheckOutcome {
	const row = "REV-PULL-SINCE-POINTER responder"
	d := newScriptedDAG()
	sr := d.remote(nil)
	return remoteSession(client, sr, func(remote string) CheckOutcome {
		pfx := revisionTestPrefix("psinceresp")
		f, a1Leaf, a2Leaf := d.leaf("f"), d.leaf("A1"), d.leaf("A2")
		b1Leaf, b2Leaf := d.leaf("B1"), d.leaf("B2")
		// A (the target) commits r, then A1 on it.
		if _, err := client.TreePut(ctx, pfx+"f", f); err != nil {
			return FailCheck("put: " + err.Error())
		}
		r, err := revCommit(ctx, client, pfx)
		if err != nil {
			return FailCheck(err.Error())
		}
		if _, err := client.TreePut(ctx, pfx+"a", a1Leaf); err != nil {
			return FailCheck("put: " + err.Error())
		}
		a1, err := revCommit(ctx, client, pfx)
		if err != nil {
			return FailCheck(err.Error())
		}
		// B edits on r and pulls A: B's merge of A1 and B1.
		if err := d.adopt(ctx, client, pfx, r, a1); err != nil {
			return FailCheck(row + " fixture: B takes A1: " + err.Error())
		}
		b1, err := d.version(map[string]entity.Entity{"f": f, "b": b1Leaf}, r)
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		mb, err := d.version(map[string]entity.Entity{"f": f, "a": a1Leaf, "b": b1Leaf}, a1, b1)
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		d.head = mb
		d.refresh(sr)
		// A pulls B: it takes B's merge (a fast-forward), then edits again.
		resp, err := revCall(ctx, client, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: remote})
		if err != nil {
			return FailCheck("A pulls B: " + err.Error())
		}
		if len(sr.Asked()) == 0 {
			return notReached(row, resp)
		}
		if _, err := revMergeResult(resp); err != nil {
			return FailCheck(row + " fixture: A's pull of B's merge " + err.Error())
		}
		if h, err := revHead(ctx, client, pfx); err != nil || h != mb {
			return FailCheck(fmt.Sprintf("%s fixture: after A pulled B its head is %s (%v), want B's merge %s, a fast-forward from A1", row, h, err, mb))
		}
		if _, err := client.TreePut(ctx, pfx+"a", a2Leaf); err != nil {
			return FailCheck("put: " + err.Error())
		}
		a2, err := revCommit(ctx, client, pfx)
		if err != nil {
			return FailCheck(err.Error())
		}
		fetchVersions := func(since hash.Hash) ([]hash.Hash, types.ExecuteResponseData, error) {
			resp, err := revCall(ctx, client, "fetch", types.RevisionFetchParamsData{Prefix: pfx, Since: types.SinceList{since}})
			if err != nil || resp.Status != 200 {
				return nil, resp, err
			}
			var fr types.RevisionFetchResultData
			if _, err := decodeRevisionResult(resp, &fr); err != nil {
				return nil, resp, err
			}
			return fr.Versions, resp, nil
		}
		names := map[hash.Hash]string{r: "r", a1: "A1", b1: "B1", mb: "B's merge", a2: "A2"}
		named := func(vs []hash.Hash) string {
			var out []string
			for _, v := range vs {
				if n, ok := names[v]; ok {
					out = append(out, n)
				} else {
					out = append(out, v.String())
				}
			}
			return fmt.Sprint(out)
		}
		// B's since: the content versions under the head it last took from A.
		got, fresp, err := fetchVersions(a1)
		if err != nil || fresp.Status != 200 {
			return FailCheck(fmt.Sprintf("%s FAIL: fetch since [A1] answered %d %s (%v); want 200", row, fresp.Status, revisionErrorCode(fresp), err))
		}
		if !sameHashSet(got, []hash.Hash{a2, mb, b1}) {
			return FailCheck(fmt.Sprintf("%s FAIL: A and B each pulled the other once and A edited again; A's fetch since [A1] returned %s; want only the versions after A1: A2, B's merge, B1 (r and A1 are behind since) (EXTENSION-REVISION 3.21 section 4.4.6)", row, named(got)))
		}
		// Control: B's own head after a further edit, which A cannot place.
		own, err := d.version(map[string]entity.Entity{"f": f, "a": a1Leaf, "b": b2Leaf}, mb)
		if err != nil {
			return FailCheck("fixture: " + err.Error())
		}
		got, fresp, err = fetchVersions(own)
		if err != nil || fresp.Status != 200 {
			return FailCheck(fmt.Sprintf("%s control FAIL: fetch whose since is B's own head, not a version of A's history, answered %d %s (%v); want 200: an unplaceable since is a watermark, not a fault", row, fresp.Status, revisionErrorCode(fresp), err))
		}
		if !sameHashSet(got, []hash.Hash{a2, mb, b1, a1, r}) {
			return FailCheck(fmt.Sprintf("%s control FAIL: fetch since B's own head, which A cannot place, returned %s; want the whole history: A2, B's merge, B1, A1, r", row, named(got)))
		}
		return PassCheck("A and B each pulled the other once and A edited again: B's pull with no since sent [A1], the head it last took from A, and a caller's since stands; A's fetch since [A1] returns only A2, B's merge and B1, and since B's own head, which A cannot place, the whole history")
	})
}

// sameHashSet reports whether got and want hold the same versions, each once.
func sameHashSet(got, want []hash.Hash) bool {
	if len(got) != len(want) {
		return false
	}
	in := map[hash.Hash]bool{}
	for _, v := range want {
		in[v] = true
	}
	for _, v := range got {
		if !in[v] {
			return false
		}
		delete(in, v)
	}
	return len(in) == 0
}

// unreachablePeer gives the target a transport profile for a fresh peer id
// at a local port nothing listens on, and returns the peer id, the address,
// and a cleanup that removes the profile.
func unreachablePeer(ctx context.Context, client *PeerClient) (string, string, func(), error) {
	kp, err := crypto.Generate()
	if err != nil {
		return "", "", func() {}, err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", func() {}, err
	}
	addr := l.Addr().String()
	l.Close()
	pid := kp.PeerID()
	ih, err := types.ComputePeerIdentityHashFromPeerID(pid)
	if err != nil {
		return "", "", func() {}, err
	}
	prefix := "system/peer/transport/" + types.PeerIdentityHashHex(ih) + "/"
	ent := tcpProfileEntityFor(string(pid), addr)
	for _, k := range []string{"primary", "primary-http"} {
		if _, err := client.TreePut(ctx, prefix+k, ent); err != nil {
			return "", "", func() {}, fmt.Errorf("publish the transport profile: %w", err)
		}
	}
	return string(pid), addr, func() { kvRemovePaths(ctx, client, prefix+"primary", prefix+"primary-http") }, nil
}

// sinceHolds reports whether h is a member of `since` (FOLLOWING Am. 15
// section 26.3: a list).
func sinceHolds(s types.SinceList, h hash.Hash) bool {
	for _, m := range s {
		if m == h {
			return true
		}
	}
	return false
}

// sinceIs reports whether `since` is exactly the one version h.
func sinceIs(s types.SinceList, h hash.Hash) bool {
	return len(s) == 1 && s[0] == h
}

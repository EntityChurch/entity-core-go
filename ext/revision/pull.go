package revision

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// handlePull implements the pull operation per EXTENSION-REVISION
// §4.4.8: the convenience composition of cross-peer fetch +
// incremental fetch-entities trie walk + local merge. Input type is
// `system/revision/pull-params` (H-7, PROPOSAL-A-KEPT-VERSION-… §3c.3, §3g.2):
// fetch-params' fields except `frontier` — the cursor pull drives itself, so
// a caller's is neither read nor forwarded — with `Remote` identifying the
// peer to pull from,
// plus an optional per-call `strategy` and `deletion_resolution` forwarded
// unchanged to the merge. Output is `system/revision/merge-result`.
//
// Dispatched on the FOLLOWER (caller-local) — the handler makes
// outbound EXECUTEs to the remote and merges into the local DAG.
// Mirrors the SDK's `RevisionClient.Pull` orchestration; folding
// the trie-walk loop into a single handler op is what makes the
// operation chain-expressible (continuation transforms cannot
// iterate on the caller side; the iteration moves inside the op).
//
// Errors:
//   - 400 invalid_params       — prefix or remote missing/undecodable
//   - 400 invalid_strategy     — a per-call rule outside §2.3's tables,
//     refused before anything is fetched
//   - 403 capability_denied    — caller lacks pull cap on prefix
//   - the remote leg's failures (KEPT §3k.1, H-14; remoteLegFailure), and
//     on each no reference is written and nothing is merged:
//   - 503 recv_timeout / connection_broken — no answer (§6.12, as itself)
//   - 503 service_unavailable  — the dial reached no responder (§3o.1)
//   - 503 no_open_connection   — not attempted: dial-only and nothing open
//   - 502 remote_refused       — the remote answered an error; carries
//     remote_status and remote_code
//   - 502 protocol_error       — the remote answered, malformed (§6.12)
//   - 502 incomplete_walk      — the remote did not serve what its own
//     history declares; carries missing_hash and declared_by (§3n.2)
//   - 502 entity_too_large     — the remote listed an entity the trie needs
//     in too_large: it alone exceeds this connection's frame budget, so
//     asking again on this connection cannot succeed
//   - 200 status "remote_empty" — remote has no head at the prefix (a result, v3.13)
//   - 500 internal_error       — handler context lacks Execute hook

func (h *Handler) handlePull(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if resp := checkContext(hctx); resp != nil {
		return resp, nil
	}
	if hctx.Execute == nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error",
			"handler context missing Execute hook (required for outbound cross-peer dispatch)")
		return resp, nil
	}

	var params types.RevisionPullParamsData
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &params); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params", "could not decode pull params")
			return resp, nil
		}
	}
	if params.Prefix == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "prefix is required")
		return resp, nil
	}
	if resp := validRemoteName(params.Remote, "pull"); resp != nil {
		return resp, nil
	}
	override := mergeOverride{strategy: params.Strategy, deletionResolution: params.DeletionResolution}
	if resp := override.validate(); resp != nil {
		return resp, nil
	}
	localPrefix := resolvePrefix(params.Prefix, string(hctx.LocalPeerID))

	if resp := hctx.CheckCallerPath("pull", localPrefix); resp != nil {
		return resp, nil
	}

	// H-15 (KEPT §3k.2): a pull whose caller passes no `since` walks from the
	// last head it took from that remote, the exact lower bound of what is
	// new. The pointer is written only after its trie was admitted, so the
	// remote served it. A caller's own `since` stands.
	// The pointer is passed as the content versions under it (FOLLOWING
	// §26.3; per-file §12.4): a cross-link or derived pointer the remote has
	// replaced is reached by nothing there, and a `since` the remote cannot
	// place is dropped.
	since := []hash.Hash(params.Since)
	if len(since) == 0 {
		if ptr, ok := hctx.LocationIndex.Get(remotePath(PrefixHash(localPrefix), params.Remote)); ok {
			since = pointerCover(hctx, ptr)
		}
		if expSinceOwn {
			since = withOwnHead(hctx, localPrefix, since)
		}
	}

	// 1-3. fetch's client half — the outbound fetch, the whole trie, the
	//      remote-tracking reference — shared with client-mode fetch.
	tr, resp := h.transferRereading(ctx, hctx, transferParams{
		remote:       params.Remote,
		localPrefix:  localPrefix,
		remotePrefix: remotePrefixSent(params.RemotePrefix, params.Prefix, localPrefix),
		since:        since,
		depth:        params.Depth,
		allPages:     true,
	})
	if resp != nil {
		return resp, nil
	}
	if tr.head.IsZero() {
		// EXTENSION-REVISION §pull (v3.13): a remote with no versions at the
		// prefix is a RESULT, not a 500 — nothing failed internally, and the
		// declared merge-result type carries the outcome. Answer 200 with
		// status "remote_empty" and version absent.
		result := types.RevisionMergeResultData{Status: "remote_empty"}
		resultEntity, _ := result.ToEntity()
		return &handler.Response{Status: 200, Result: resultEntity}, nil
	}

	// 4. Local merge against the freshly-fetched remote head, deepening at a
	//    shallow boundary (FOLLOWING R-3 §3.3, Am. 3 §13.2, Am. 4 §14.1).
	return h.pullMerge(ctx, hctx, params, localPrefix, tr)
}

// pullRereads, when set, is told of each re-read §12.4 makes (a test's
// counter; nil otherwise).
var pullRereads func()

// transferRereading is transfer with per-file DRAFT 5 §12.4's one retry: a
// derived tree this peer could not compute (its parents lie beyond a shallow
// boundary, §10.3) is fetched, and the remote may have gone in again since
// its head was read. The transfer re-reads the head and fetches again, at
// most three times, then answers as before. At go only a one-page transfer
// (client-mode fetch with a depth) can hold a derived head and not its
// parents: pull reads every page before it admits anything.
func (h *Handler) transferRereading(ctx context.Context, hctx *handler.HandlerContext, p transferParams) (*transferResult, *handler.Response) {
	refused := false
	p.derivedRefused = &refused
	tr, resp := h.transfer(ctx, hctx, p)
	for i := 0; refused && !mutPfNoReread && i < 3; i++ {
		refused = false
		if pullRereads != nil {
			pullRereads()
		}
		tr, resp = h.transfer(ctx, hctx, p)
	}
	return tr, resp
}

// pullMerge is pull's merge half. Where the merge has no answer across a
// shallow boundary (409 shallow_history), pull does not merge on a guess:
// it asks the remote's `fetch` for a `frontier` page of the boundary's unheld
// parents, with no `since`, reads every page, and merges again. The remote
// pointer stays at the head the first page named. One deepen per boundary:
// if the same boundary still decides after every page, the answer is 502
// incomplete_walk, missing_hash the smallest unheld parent, declared_by the
// boundary. A 409 naming a version whose parents are all held (the base's
// rule record not held, §11.2) cannot be deepened, and is the answer.
func (h *Handler) pullMerge(ctx context.Context, hctx *handler.HandlerContext, params types.RevisionPullParamsData, localPrefix string, tr *transferResult) (*handler.Response, error) {
	deepened := map[hash.Hash]bool{}
	for {
		resp, err := h.pullMergeOnce(ctx, hctx, params, localPrefix, tr)
		if err != nil {
			return resp, err
		}
		boundary, ok := shallowVersion(resp)
		if !ok {
			return resp, nil
		}
		missing := unheldParents(hctx, boundary)
		if len(missing) == 0 {
			return resp, nil
		}
		if deepened[boundary] {
			r, _ := tree.IncompleteWalkResponse(&tree.IncompleteWalkError{Missing: missing[0], DeclaredBy: boundary})
			return r, nil
		}
		deepened[boundary] = true
		more, fail := h.transfer(ctx, hctx, transferParams{
			remote:         params.Remote,
			localPrefix:    localPrefix,
			remotePrefix:   remotePrefixSent(params.RemotePrefix, params.Prefix, localPrefix),
			frontier:       missing,
			allPages:       true,
			deepenHead:     tr.head,
			deepenBoundary: boundary,
		})
		if fail != nil {
			return fail, nil
		}
		for k := range more.received {
			tr.received[k] = struct{}{}
		}
		for k := range more.readable {
			tr.readable[k] = struct{}{}
		}
		for k, v := range more.staged {
			tr.staged[k] = v
		}
	}
}

// unheldParents is the boundary's parents not held as versions, sorted as
// unsigned bytes.
func unheldParents(hctx *handler.HandlerContext, boundary hash.Hash) []hash.Hash {
	v, ok := loadVersion(hctx, boundary)
	if !ok {
		return nil
	}
	var out []hash.Hash
	for _, p := range v.Parents {
		if p.IsZero() {
			continue
		}
		if _, held := loadVersion(hctx, p); !held {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return hashLess(out[i], out[j]) })
	return out
}

// pullBeforeMergeHook is a test seam: called after a pull's transfer and
// before its merge, the moment a concurrent operation can move a reference
// the transfer reached a node through (core -Q, ADMIT-ONCE-PER-OPERATION).
var pullBeforeMergeHook func(hctx *handler.HandlerContext)

// pullMergeOnce is one merge of the pulled head.
func (h *Handler) pullMergeOnce(ctx context.Context, hctx *handler.HandlerContext, params types.RevisionPullParamsData, localPrefix string, tr *transferResult) (*handler.Response, error) {
	if pullBeforeMergeHook != nil {
		pullBeforeMergeHook(hctx)
	}
	mergeReq := &handler.Request{
		Operation: "merge",
		Context:   hctx,
	}
	mergeParams := types.RevisionMergeParamsData{
		Prefix:              localPrefix,
		RemoteVersion:       tr.head,
		Strategy:            params.Strategy,
		DeletionResolution:  params.DeletionResolution,
		KeepBothFields:      params.KeepBothFields,
		KeepBothOrder:       params.KeepBothOrder,
		KeepBothOrderBeside: params.KeepBothOrderBeside,
	}
	mergeEnt, err := mergeParams.ToEntity()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error",
			"encode merge params: "+err.Error())
		return resp, nil
	}
	mergeReq.Params = mergeEnt
	// What the remote sent in this same operation is supplied (A-67 §1:
	// "received by pull"), and its signatures are carried, as `included`'s
	// are to a request (A-67 §15.1, §15.2; arch -22-a G-21b-5, G-21b-6): a
	// hook that keeps a statement's signature as the merge binds it finds
	// the one the remote sent, and keeping it is that hook's binding — part
	// of the operation's bound set. A signature no hook keeps is discarded.
	defer carryReceivedSignatures(hctx, tr.staged)()
	sup := make(supplied, len(tr.received)+len(tr.readable))
	for k := range tr.received {
		sup[k] = struct{}{}
	}
	for k := range tr.readable {
		sup[k] = struct{}{}
	}
	return h.mergeAs(ctx, mergeReq, sup, "pull")
}

// carryReceivedSignatures adds to hctx's carried signatures every
// `system/signature` a transfer received that passes §3.5's read recipe for
// its own signer and target, exactly as the dispatcher plans an inbound
// EXECUTE's `included` (protocol.CarriedSignatures). Nothing is bound: a hook
// that relies on one keeps it through keep. It returns the function that
// restores the context's own set.
func carryReceivedSignatures(hctx *handler.HandlerContext, staged map[hash.Hash]entity.Entity) func() {
	prev := hctx.CarriedSignatures
	restore := func() { hctx.CarriedSignatures = prev }
	recv := protocol.CarriedSignatures(store.DurableContent(hctx.Store), store.DurableIndex(hctx.LocationIndex), staged)
	if len(recv) == 0 {
		return restore
	}
	carried := make(map[hash.Hash][]handler.CarriedSignature, len(prev)+len(recv))
	for t, cs := range prev {
		carried[t] = append([]handler.CarriedSignature(nil), cs...)
	}
	for t, cs := range recv {
		carried[t] = append(carried[t], cs...)
	}
	hctx.CarriedSignatures = carried
	return restore
}

// handleFetchClient is `fetch` in CLIENT mode (params.remote set): it runs on
// the follower, does pull's outbound fetch and the full trie walk, writes
// `system/revision/{H}/remotes/{remote}` to the received head, and merges
// nothing (ext A-67 DRAFT 3 Amendment 1 §13.1, the `fetch` row; core -L
// Amendment 3 item 1). The result is the fetch envelope it received, so a
// `fetch → merge` chain composes as before — and the merge needs nothing
// carried, because the reference now reaches the version.
//
// This is go's reading, reported back to arch: landed §4.4.6 has one
// `fetch`, the responder, and the ruling gives `fetch` a reference write
// that only the follower can make. go's fetch-params already carries
// `remote`, so its presence selects the follower half. Without `remote`,
// fetch is the responder, unchanged (handleFetch).
func (h *Handler) handleFetchClient(ctx context.Context, hctx *handler.HandlerContext, params types.RevisionFetchParamsData, since []hash.Hash) (*handler.Response, error) {
	if hctx.Execute == nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error",
			"handler context missing Execute hook (required for outbound cross-peer dispatch)")
		return resp, nil
	}
	if resp := validRemoteName(params.Remote, "fetch"); resp != nil {
		return resp, nil
	}
	localPrefix := resolvePrefix(params.Prefix, string(hctx.LocalPeerID))
	// Authorized as pull is (A-67 §14.1; arch -21-r §1.2, G-20d-1): client
	// mode dials a third peer and writes this peer's reference, so a caller
	// holding only `fetch` — a grant to read this peer's history — is refused
	// before any outbound act. Checking `fetch` here was a confused deputy.
	if resp := hctx.CheckCallerPath("pull", localPrefix); resp != nil {
		return resp, nil
	}
	tr, resp := h.transferRereading(ctx, hctx, transferParams{
		remote:       params.Remote,
		localPrefix:  localPrefix,
		remotePrefix: remotePrefixSent(params.RemotePrefix, params.Prefix, localPrefix),
		since:        since,
		depth:        params.Depth,
		frontier:     params.Frontier,
	})
	if resp != nil {
		return resp, nil
	}
	envEntity, err := tr.envelope()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error", "failed to create envelope entity")
		return resp, nil
	}
	return &handler.Response{Status: 200, Result: envEntity}, nil
}

// validRemoteName refuses a remote that cannot name exactly one
// remote-tracking reference: absent, or carrying a path separator or a dot
// segment, which would put the reference write somewhere other than
// remotes/{remote}.
func validRemoteName(remote, op string) *handler.Response {
	if remote == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params",
			"remote peer-id is required for "+op)
		return resp
	}
	if strings.ContainsAny(remote, `/\`) || remote == "." || remote == ".." {
		resp, _ := handler.NewErrorResponse(400, "invalid_params",
			"remote must be a peer-id: one path segment")
		return resp
	}
	// The reference is remotes/{peer_id of the responder}, verbatim as it
	// appears as a namespace root, never a caller-chosen string (A-67 §14.1;
	// FOLLOWING DRAFT 2 §11.3). The transfer dials exactly this peer, and the
	// dial refuses a responder whose proof names any other (ExpectPeer,
	// §4.7), so a pointer lands only under the authenticated responder's id.
	// A spelling that is not canonical can never be that id: refused here,
	// rather than read as an unreachable remote once the dial fails.
	if !crypto.IsCanonicalPeerID(crypto.PeerID(remote)) {
		resp, _ := handler.NewErrorResponse(400, "invalid_params",
			"remote must be a canonical peer-id: "+remote+" is not one")
		return resp
	}
	return nil
}

type transferParams struct {
	remote       string
	localPrefix  string // absolute
	remotePrefix string
	since        []hash.Hash
	depth        *uint64
	// frontier is the cursor of the outbound fetch (KEPT §3f.4). Client-mode
	// fetch forwards the caller's; pull's later pages set it.
	frontier []hash.Hash
	// allPages: read every page of the remote fetch before using it (H-12,
	// pull). Client-mode fetch reads one page and reports has_more.
	allPages bool
	// deepenHead, when set, makes this transfer a deepen (FOLLOWING Am. 3
	// §13.2): `frontier` is a boundary's unheld parents, the versions it
	// admits are those the frontier reaches, and the reference is rebound to
	// deepenHead — the head the first page named — never to a head the
	// remote has since moved to, whose closure this peer has not fetched.
	deepenHead hash.Hash
	// deepenBoundary is the boundary whose parents a deepen asks for.
	deepenBoundary hash.Hash
	// derivedRefused, when set, is told that the transfer was refused a
	// derived version's tree it could not compute (per-file DRAFT 5 §12.4,
	// the shallow case): the remote went in again, and a re-read may pass.
	derivedRefused *bool
}

// transferResult is what one transfer received.
type transferResult struct {
	head     hash.Hash   // the remote head received; zero = the remote is empty
	versions []hash.Hash // every version received, DAG order
	included map[hash.Hash]entity.Entity
	hasMore  bool
	// received is every entity received from the remote in this operation,
	// keyed by the hash this peer computed (A-67 §1, "supplied").
	received supplied
	// readable is every node and leaf the transfer admitted because the
	// principal could read it locally when it checked, and so did not fetch.
	readable supplied
	// staged is what was received, by the same hash: supplied to this
	// operation, and persisted only where it is bound (A-67 §14.1).
	staged map[hash.Hash]entity.Entity
	// pages is how many fetch pages were read.
	pages int
	// headDeclarer is the fetch result that named head: what declared it,
	// should its entry not arrive (§3k.1's fourth row).
	headDeclarer hash.Hash
}

func (tr *transferResult) envelope() (entity.Entity, error) {
	hasMore := tr.hasMore
	root, err := types.RevisionFetchResultData{Head: tr.head, Versions: tr.versions, HasMore: &hasMore}.ToEntity()
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.Envelope{Root: root, Included: tr.included}.ToEntity()
}

// transfer is the client half of fetch, shared by pull and client-mode fetch:
// the outbound `fetch`, then `fetch-entities` rounds until the trie of EVERY
// version the reference will make reachable is present and admitted, then
// the remote-tracking reference.
//
// The reference is written ONLY after the trie of every version it makes
// reachable is admitted, ancestors included — not the head's alone (core -L
// Amendment 5 item 1; A-67 DRAFT 3 Amendment 2 §14.1, the "what is admitted
// before the reference" row; arch -21-r G-20d-1 ②). The version entries the
// remote sent are persisted as they arrive, so without this a remote could
// name, in a PARENT version, a root held here for another principal, and the
// reference would then make that parent — and its trie — readable through
// this prefix's history. A version already in this prefix's history before
// the operation began was admitted by the operation that wrote the reference
// reaching it, and is not walked again.
//
// What the remote sends is STAGED, never stored on receipt (A-67 §14.1's
// staging row, whose sites include `pull` and `fetch`'s client half; §15.1;
// arch -22-a G-21b-2, G-21b-5): it is resolvable by hash for this operation
// alone, as `included` is to a request, through a request-scoped overlay over
// the store. Only the bound set — every entry, trie node and leaf of the
// versions the reference makes reachable — is persisted, as one step, after
// every check has passed and before the reference, the transfer's first
// binding. A transfer that ends with anything missing is a refused
// operation: it writes no reference, answers 502, and persists nothing it
// received. An entity received and reached by no binding is discarded.
//
// Until 2026-11-22 every page and round was Store.Put as it arrived, on a
// ruling (-21-r) that holding it was harmless. §15.1 withdrew it: an
// existing reference can reach a version whose entry is not held, below a
// `since`, and persisting that entry makes a root the remote chose readable
// through the reference.
func (h *Handler) transfer(ctx context.Context, hctx *handler.HandlerContext, p transferParams) (*transferResult, *handler.Response) {
	remoteURI := fmt.Sprintf("entity://%s/system/revision", p.remote)
	tr := &transferResult{included: map[hash.Hash]entity.Entity{}, received: supplied{}, readable: supplied{}, staged: map[hash.Hash]entity.Entity{}}
	ph := PrefixHash(p.localPrefix)
	// This prefix's history as it stood before anything was received: what
	// pages need not ask for, and what the admission walk need not re-admit.
	localHistory := newLocalHistory(hctx.Store, versionAnchors(hctx, ph))

	// Every read of the transfer goes through the staging overlay. The
	// context reads its own store again before anything is persisted or
	// bound, and on every return.
	stage := store.NewRequestOverlay(string(hctx.LocalPeerID))
	own := hctx.Store
	hctx.Store = stage.Content(own)
	defer func() { hctx.Store = own }()

	// ingest stages what the remote sent and records it as received, by the
	// hash this peer computes. It reports how many entities were new to
	// this operation.
	ingest := func(ents map[hash.Hash]entity.Entity) (int, *handler.Response) {
		n := 0
		for _, ent := range ents {
			if ent.Validate() != nil {
				continue
			}
			if _, dup := tr.received[ent.ContentHash]; !dup {
				n++
				tr.received[ent.ContentHash] = struct{}{}
				tr.staged[ent.ContentHash] = ent
				stage.Hold(ent)
			}
		}
		return n, nil
	}

	// 1. The outbound fetch — every page of it for pull (H-12).
	if resp := h.transferFetch(ctx, hctx, p, remoteURI, tr, ingest); resp != nil {
		return nil, resp
	}
	if p.allPages {
		if resp := h.transferRemainingPages(ctx, hctx, p, remoteURI, tr, localHistory, ingest); resp != nil {
			return nil, resp
		}
	}
	if !p.deepenHead.IsZero() {
		tr.head = p.deepenHead
	}
	if tr.head.IsZero() {
		return tr, nil
	}

	// 2. Every version the reference will make reachable: walk parent links
	//    from the received head over the version entries held now, stopping
	//    at this prefix's history as it stood. Each one's trie must be
	//    admitted — received in this operation, or readable here — before
	//    the reference is written.
	if _, ok := loadVersion(hctx, tr.head); !ok {
		resp, _ := tree.IncompleteWalkResponse(&tree.IncompleteWalkError{Missing: tr.head, DeclaredBy: tr.headDeclarer})
		return nil, resp
	}
	// A node the remote names is used only if it was received in this
	// operation or the principal may read it locally; one held here for
	// someone else is fetched, never skipped (core -L Amendment 3 item 2).
	// What this check admitted because the principal could read it locally
	// is recorded (tr.readable), and the operation's merge admits it the
	// same way: a reference a concurrent operation moves between the two
	// checks must not turn a node this transfer relied on, and so did not
	// fetch, into one the merge refuses (404 version_not_found to its own
	// head, retried silently by the next follow).
	readable := admittedBy(nil, localReadable(hctx, p.localPrefix, ph))
	admitted := func(h hash.Hash, leaf bool) bool {
		if _, ok := tr.received[h]; ok {
			return true
		}
		if readable(h, leaf) {
			if !mutAdmitRecheck {
				tr.readable[h] = struct{}{}
			}
			return true
		}
		return false
	}
	// complete holds every node of a trie already found whole and admitted in
	// this operation; a later version's walk does not re-enter it.
	complete := map[hash.Hash]bool{}
	// A deepen's head is already in the history; what it newly reaches is
	// the frontier, walked from there.
	starts := []hash.Hash{tr.head}
	if !p.deepenHead.IsZero() {
		starts = p.frontier
	}
	toAdmit := versionsToAdmit(hctx, starts, localHistory)
	// Per-file DRAFT 5 §12.4 site 1: a derived version's tree is computed
	// from its parents, after every writing version's trie is in, never
	// fetched. What the computation made is held for this operation, as
	// what the remote sent is, and persisted where it is bound.
	derive := !mutPfDerivedFetch
	computed := map[hash.Hash]entity.Entity{}
	supplied := map[hash.Hash]bool{} // derived trees supplied whole (supplyTree)
	for _, v := range toAdmit {
		if derive && v.Derived {
			continue
		}
		if resp := h.transferTrie(ctx, hctx, p, remoteURI, v.hash, v.Root, admitted, complete, ingest); resp != nil {
			return nil, resp
		}
	}
	if derive {
		// Oldest first: a writing version above an older derived version
		// reads that version's tree as its base state, so it is computed
		// before anything reads it. Read before it was computed, its records
		// were not held yet, and the walk took them as absent (go -16-l).
		var derived []admitEntry
		for _, v := range toAdmit {
			if v.Derived {
				derived = append(derived, v)
			}
		}
		gw := newPfWalk(hctx.Store, nil)
		sort.SliceStable(derived, func(i, j int) bool {
			if mutPfHeadFirst {
				return gw.gen(derived[i].hash) > gw.gen(derived[j].hash)
			}
			return gw.gen(derived[i].hash) < gw.gen(derived[j].hash)
		})
		for _, v := range derived {
			made, ok, resp := h.receiveDerived(hctx, ph, v.hash, v.RevisionEntryData)
			if resp != nil {
				return nil, resp
			}
			if ok {
				for k, e := range made {
					computed[k] = e
					stage.Hold(e)
				}
				// The tree is a function of parents this operation admitted,
				// so every node of it is supplied to this operation (A-67
				// §1), the nodes it shares with a parent's tree included.
				// Without this, a merge of D1 after a concurrent pull moved
				// the remote reference to D2 (which does not descend from
				// D1, §10.4) found D1 reachable from no reference and its
				// trie not supplied, and refused its own head 404
				// version_not_found: about a hundred silent refusals a
				// many-peer run, each retried by the next follow.
				supplyTree(hctx, tr, v.Root)
				supplied[v.Root] = true
				continue
			}
			if resp := h.transferTrie(ctx, hctx, p, remoteURI, v.hash, v.Root, admitted, complete, ingest); resp != nil {
				if p.derivedRefused != nil && snapshotRefused(resp) {
					*p.derivedRefused = true
				}
				return nil, resp
			}
		}
	}

	// A derived version this operation received that was held already (it
	// is not in toAdmit, and was not computed here) is supplied the same
	// way once its check has passed: its tree is a function of its parents.
	// Without this, a derived head held from an earlier operation whose
	// remote reference had since moved to a version not descending from it
	// was refused by this pull's own merge (its conflict records, leaves of
	// the computed tree, were neither supplied nor readable).
	if derive {
		cw := newPfWalk(hctx.Store, h.pfc())
		cw.marks = &checkMarks{li: hctx.LocationIndex, ph: ph, readOnly: true}
		for _, v := range tr.versions {
			e, ok := loadVersion(hctx, v)
			if !ok || !e.Derived || supplied[e.Root] {
				continue
			}
			if !cw.isChecked(v) {
				if _, ok, resp := h.receiveDerived(hctx, ph, v, e); resp != nil {
					return nil, resp
				} else if !ok {
					continue
				}
			}
			supplyTree(hctx, tr, e.Root)
			supplied[e.Root] = true
		}
	}

	// 3. The bound set, persisted as one step now that every check has
	//    passed, before the first binding (A-67 §14.1): what this operation
	//    received of every version the reference makes reachable and of
	//    every node and leaf of its trie. The rest of what was staged is
	//    discarded with the overlay.
	bound := map[hash.Hash]bool{}
	for _, v := range toAdmit {
		bound[v.hash] = true
		tree.CollectReachableHashes(hctx.Store, v.Root, bound)
	}
	hctx.Store = own
	for bh := range bound {
		ent, ok := tr.staged[bh]
		if !ok {
			if ent, ok = computed[bh]; !ok {
				continue
			}
		}
		if _, err := hctx.Store.Put(ent); err != nil {
			resp, _ := handler.NewErrorResponse(500, "storage_error",
				"persist the transfer's bound set: "+err.Error())
			return nil, resp
		}
	}

	// 4. The remote-tracking reference, under the handler grant, now that the
	//    trie of every version it reaches is in (ext §13.1/§14.1 `fetch`
	//    rows; §9.5's table).
	if _, resp := bind(hctx, remotePath(ph, p.remote), tr.head, "fetch"); resp != nil {
		return nil, resp
	}
	return tr, nil
}

// localHistory is this prefix's history as it stood before anything was
// received: a version held in the store the operation began with (never the
// staging overlay) and reachable by parent links from one of its references.
//
// A5, the puller's half: a pull asks it only about versions it names (a
// page's parents, the walk down from the received head), so it expands the
// references' history only as deep as the generation asked about (behind.go),
// never whole. A pull one version behind on 3,000 versions read 3,023
// entities of its own store to build the set; it reads a handful.
//
// It keeps the bound the whole set kept: past admitWalkLimit versions read,
// a version not yet reached is not in the history, which fails closed (the
// transfer admits its trie again).
type localHistory struct {
	b     *behindSet
	whole map[hash.Hash]bool // mut_historywhole: the set built whole, as before A5
}

func newLocalHistory(own store.ContentStore, anchors []hash.Hash) *localHistory {
	if mutHistoryWhole {
		return &localHistory{whole: historySet(own, anchors)}
	}
	return &localHistory{b: newBehindSet(own, anchors)}
}

func (l *localHistory) has(v hash.Hash) bool {
	if l.b == nil {
		return l.whole[v]
	}
	// Held first, asked of this store: a version not held is in no history
	// this store holds. Never read off the generation, which is kept for the
	// process by hash and so answers for a version another store holds
	// (completeness is per store, not per hash: packet -17-k's trap).
	if _, held := l.b.x.load(v); !held {
		return false
	}
	if l.b.x.loads >= admitWalkLimit {
		return l.b.known[v]
	}
	return l.b.has(v)
}

// historySet is every version reachable by parent links from anchors and
// held in cs, loading at most admitWalkLimit versions. Only the mutation
// builds it now (localHistory).
func historySet(cs store.ContentStore, anchors []hash.Hash) map[hash.Hash]bool {
	seen := map[hash.Hash]bool{}
	queue := make([]hash.Hash, 0, len(anchors))
	for _, a := range anchors {
		if !a.IsZero() && !seen[a] {
			seen[a] = true
			queue = append(queue, a)
		}
	}
	in := map[hash.Hash]bool{}
	for loaded := 0; len(queue) > 0 && loaded < admitWalkLimit; loaded++ {
		cur := queue[0]
		queue = queue[1:]
		v, ok := loadVersionFromStore(cs, cur)
		if !ok {
			continue
		}
		in[cur] = true
		for _, p := range v.Parents {
			if !seen[p] {
				seen[p] = true
				queue = append(queue, p)
			}
		}
	}
	return in
}

// admitEntry is a version entry and the hash it is held under.
type admitEntry struct {
	hash hash.Hash
	types.RevisionEntryData
}

// versionsToAdmit is every version held here and reachable by parent links
// from starts that is not in history, the starts first. A parent not held is not
// reachable and admits nothing; a parent held for another history IS
// reachable once the reference is written, and so is returned.
func versionsToAdmit(hctx *handler.HandlerContext, starts []hash.Hash, history *localHistory) []admitEntry {
	var out []admitEntry
	seen := map[hash.Hash]bool{}
	var queue []hash.Hash
	for _, st := range starts {
		if !seen[st] {
			seen[st] = true
			queue = append(queue, st)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if history.has(cur) {
			continue
		}
		v, ok := loadVersion(hctx, cur)
		if !ok {
			continue
		}
		out = append(out, admitEntry{hash: cur, RevisionEntryData: v})
		for _, p := range v.Parents {
			if !seen[p] {
				seen[p] = true
				queue = append(queue, p)
			}
		}
	}
	return out
}

// transferTrie runs fetch-entities rounds until the trie at root (declared
// by the version version) is whole and admitted. Each round asks for every
// hash still missing; a round that receives none of them ends the transfer:
// the remote does not hold what its own version names (a commit race), or
// withholds it. The trie is fixed by root's hash, so the rounds end.
//
// This round-progress rule is kept (KEPT §3g.2; arch -22-a G-21b-1). Its
// answer is 502 incomplete_walk with the first hash still missing and the
// node that declared it (KEPT §3n.2: one condition, the landed TREE §3.8 code,
// terminal). go answered 502 incomplete_fetch until 2026-12-10.
func (h *Handler) transferTrie(ctx context.Context, hctx *handler.HandlerContext, p transferParams, remoteURI string, version, root hash.Hash,
	admitted func(hash.Hash, bool) bool, complete map[hash.Hash]bool,
	ingest func(map[hash.Hash]entity.Entity) (int, *handler.Response)) *handler.Response {
	for round := 1; ; round++ {
		visited := map[hash.Hash]bool{}
		declaredBy := map[hash.Hash]hash.Hash{root: version}
		missing := collectMissingTrie(hctx.Store, root, admitted, complete, visited, declaredBy)
		if len(missing) == 0 {
			for n := range visited {
				complete[n] = true
			}
			return nil
		}
		feParams := types.RevisionFetchEntitiesParamsData{
			Prefix:   p.remotePrefix,
			Snapshot: root,
			Hashes:   missing,
		}
		feEnt, err := feParams.ToEntity()
		if err != nil {
			resp, _ := handler.NewErrorResponse(500, "internal_error",
				"encode fetch-entities params: "+err.Error())
			return resp
		}
		feResp, err := hctx.Execute(ctx, remoteURI, "fetch-entities", feEnt)
		if err != nil || feResp == nil || feResp.Status >= 400 {
			return remoteLegFailure(fmt.Sprintf("fetch-entities round %d", round), p.remote, feResp, err)
		}
		if feResp.Result.Type != "system/envelope" {
			return malformedAnswer(fmt.Sprintf("fetch-entities round %d", round), p.remote,
				fmt.Sprintf("unexpected result type %q", feResp.Result.Type))
		}
		var feEnv entity.Envelope
		if err := ecf.Decode(feResp.Result.Data, &feEnv); err != nil {
			return malformedAnswer(fmt.Sprintf("fetch-entities round %d", round), p.remote, "decode envelope: "+err.Error())
		}
		if _, resp := ingest(feEnv.Included); resp != nil {
			return resp
		}
		// A deferred hash is asked for again by the next round, which asks
		// for whatever the trie still lacks. A too_large one alone exceeds
		// this connection's frame budget (frame-budget proposal DRAFT 2 D-5):
		// asking again cannot succeed, so stop and say so, never
		// incomplete_walk, which names a node the remote did not serve.
		if feEnv.Root.Type == types.TypeRevisionFetchEntitiesResult {
			if fr, derr := types.RevisionFetchEntitiesResultDataFromEntity(feEnv.Root); derr == nil {
				if h, ok := firstAsked(fr.TooLarge, missing); ok {
					resp, _ := handler.NewErrorResponse(502, tooLargeCode,
						fmt.Sprintf("round %d: entity %s is too large to fetch over this connection from %s",
							round, h, p.remote))
					return resp
				}
			}
		}
		// Progress is counted over what was ASKED for: entities the remote
		// adds unasked do not keep the rounds going.
		progressed := false
		for _, m := range missing {
			if _, ok := carriedHash(feEnv.Included, m); ok {
				progressed = true
				break
			}
		}
		if !progressed {
			// Merging, or pointing a reference, now would advance onto a
			// version whose trie is not here. Terminal (TREE §3.8 R5).
			resp, _ := tree.IncompleteWalkResponse(&tree.IncompleteWalkError{Missing: missing[0], DeclaredBy: declaredBy[missing[0]]})
			return resp
		}
	}
}

// tooLargeCode is pull's answer when the remote lists a hash it was asked for
// in too_large: 502 entity_too_large (frame-budget proposal DRAFT 3 D-5), the
// same code ext/content's EnsureClosure returns.
const tooLargeCode = "entity_too_large"

// firstAsked returns the first hash of listed that was asked for.
func firstAsked(listed, asked []hash.Hash) (hash.Hash, bool) {
	for _, l := range listed {
		for _, a := range asked {
			if l == a {
				return l, true
			}
		}
	}
	return hash.Hash{}, false
}

// carriedHash reports whether an envelope's included carries h, by the hash this peer
// computes (never the map key the remote chose).
func carriedHash(included map[hash.Hash]entity.Entity, h hash.Hash) (entity.Entity, bool) {
	if e, ok := included[h]; ok && e.Validate() == nil && e.ContentHash == h {
		return e, true
	}
	for _, e := range included {
		if e.Validate() == nil && e.ContentHash == h {
			return e, true
		}
	}
	return entity.Entity{}, false
}

// transferFetch is one page of the outbound `fetch` of a transfer. The first
// page sets the head; a later page (a frontier read) adds versions only.
func (h *Handler) transferFetch(ctx context.Context, hctx *handler.HandlerContext, p transferParams, remoteURI string, tr *transferResult,
	ingest func(map[hash.Hash]entity.Entity) (int, *handler.Response)) *handler.Response {
	fetchParams := types.RevisionFetchParamsData{
		Prefix:   p.remotePrefix,
		Depth:    p.depth,
		Frontier: p.frontier,
	}
	fetchEnt, err := encodeFetchParams(fetchParams, p.since)
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error",
			"encode remote fetch params: "+err.Error())
		return resp
	}
	fetchResp, err := hctx.Execute(ctx, remoteURI, "fetch", fetchEnt)
	if err == nil && (tr.pages > 0 || !p.deepenHead.IsZero()) {
		// A frontier pull sent is parents the remote's own versions declared
		// (a later page, H-12; a deepen, §13.2). 404 version_not_found to it
		// is a remote that did not serve what its history declares: 502
		// incomplete_walk, never remote_refused (KEPT §3p.2, REV-PULL-DEEPEN-404).
		if resp := declaredFrontierRefused(hctx, fetchResp, p, tr); resp != nil {
			return resp
		}
	}
	if err != nil || fetchResp == nil || fetchResp.Status >= 400 {
		return remoteLegFailure("fetch", p.remote, fetchResp, err)
	}
	if fetchResp.Result.Type != "system/envelope" {
		return malformedAnswer("fetch", p.remote, "expected system/envelope; got "+fetchResp.Result.Type)
	}
	var env entity.Envelope
	if err := ecf.Decode(fetchResp.Result.Data, &env); err != nil {
		return malformedAnswer("fetch", p.remote, "decode envelope: "+err.Error())
	}
	fetchResult, err := types.RevisionFetchResultDataFromEntity(env.Root)
	if err != nil {
		return malformedAnswer("fetch", p.remote, "decode fetch-result: "+err.Error())
	}
	if fetchReceived != nil {
		held := 0
		for _, v := range fetchResult.Versions {
			if _, ok := loadVersionFromStore(hctx.Store, v); ok {
				held++
			}
		}
		bytes, heldBytes := 0, 0
		for k, e := range env.Included {
			n := len(e.Data) + len(e.Type)
			bytes += n
			if _, ok := hctx.Store.Get(k); ok {
				heldBytes += n
			}
		}
		fetchReceived(len(fetchResult.Versions), held, bytes, heldBytes)
	}
	if _, resp := ingest(env.Included); resp != nil {
		return resp
	}
	for k, v := range env.Included {
		tr.included[k] = v
	}
	if tr.pages == 0 {
		tr.head = fetchResult.Head
		tr.headDeclarer = env.Root.ContentHash
	}
	tr.pages++
	have := make(map[hash.Hash]bool, len(tr.versions))
	for _, v := range tr.versions {
		have[v] = true
	}
	for _, v := range fetchResult.Versions {
		if !have[v] {
			have[v] = true
			tr.versions = append(tr.versions, v)
		}
	}
	tr.hasMore = fetchResult.HasMore != nil && *fetchResult.HasMore
	return nil
}

// transferRemainingPages is H-12 as KEPT §3f.4 sharpens it (arch -21-r
// G-20d-2): while `has_more` holds, pull repeats `fetch` with `frontier` set
// to the parents named by received versions that are neither received nor
// in the local history, and merges only after the last page. One version is
// not enough: a page boundary in a history with merges cuts several
// branches. The caller's `since` and `depth` are kept on every page.
//
// There is no page cap and no doubling. go bounded this loop at 32 pages
// (502 incomplete_fetch) and, lacking a cursor, re-asked the head with
// `depth` doubled; a page cap is a limit two peers set differently, so it
// is a divergence, and it went with the doubling once the cursor landed
// (§3f.4). The loop ends because each page must add a version: a remote
// that says `has_more` and sends nothing new is a failed fetch.
func (h *Handler) transferRemainingPages(ctx context.Context, hctx *handler.HandlerContext, p transferParams, remoteURI string, tr *transferResult,
	localHistory *localHistory, ingest func(map[hash.Hash]entity.Entity) (int, *handler.Response)) *handler.Response {
	for tr.hasMore {
		frontier := pageFrontier(hctx, tr.versions, localHistory, p.since)
		if len(frontier) == 0 {
			// Every parent the received versions name is received or
			// already here: nothing the remote could add is needed.
			return nil
		}
		p.frontier = frontier
		before := len(tr.versions)
		if resp := h.transferFetch(ctx, hctx, p, remoteURI, tr, ingest); resp != nil {
			return resp
		}
		if len(tr.versions) == before {
			// has_more, and none of the parents its own versions declare:
			// the remote did not serve what its history declares (§3k.1).
			resp, _ := tree.IncompleteWalkResponse(&tree.IncompleteWalkError{Missing: frontier[0], DeclaredBy: parentDeclarer(hctx, tr.versions, frontier[0])})
			return resp
		}
	}
	return nil
}

// pageFrontier is §3f.4's next cursor: the parents named by received
// versions that are neither received nor in the local history (nor at or
// behind `since`, KEPT §3g.1, where the walk returns nothing), in a stable
// order.
func pageFrontier(hctx *handler.HandlerContext, received []hash.Hash, localHistory *localHistory, since []hash.Hash) []hash.Hash {
	behind := newBehindSet(hctx.Store, since)
	got := make(map[hash.Hash]bool, len(received))
	for _, v := range received {
		got[v] = true
	}
	seen := map[hash.Hash]bool{}
	var out []hash.Hash
	for _, v := range received {
		ver, ok := loadVersion(hctx, v)
		if !ok {
			continue
		}
		for _, parent := range ver.Parents {
			if parent.IsZero() || got[parent] || seen[parent] || localHistory.has(parent) || behind.has(parent) {
				continue
			}
			seen[parent] = true
			out = append(out, parent)
		}
	}
	return out
}

// collectMissingPullHashes walks the trie rooted at `root` and returns every
// trie node and leaf hash this operation may not yet use: one not held, OR
// one held that `admitted` refuses (core -L Amendment 3 item 2; A-67 §13.1,
// the pull/push row). A node held here for someone else is therefore
// requested from the remote, never skipped; content addressing makes the
// re-receive idempotent. Only an admitted node is walked into, so nothing
// below an unadmitted node is read from the local store. Mirrors the SDK
// Pull walker (entity-workbench-go/entitysdk/revision.go::collectMissingLeafHashes)
// but returns trie nodes too — `fetch` carries only the root trie node.
func collectMissingPullHashes(cs interface {
	Get(hash.Hash) (entity.Entity, bool)
	Has(hash.Hash) bool
}, root hash.Hash, admitted func(h hash.Hash, leaf bool) bool) []hash.Hash {
	return collectMissingTrie(cs, root, admitted, nil, nil, nil)
}

// collectMissingTrie is collectMissingPullHashes that does not enter a node
// in complete (a subtree already found whole and admitted), records in
// visited (when non-nil) every admitted node it entered, and in declaredBy
// (when non-nil) the node that declared each hash it reached.
func collectMissingTrie(cs interface {
	Get(hash.Hash) (entity.Entity, bool)
	Has(hash.Hash) bool
}, root hash.Hash, admitted func(h hash.Hash, leaf bool) bool, complete, visited map[hash.Hash]bool, declaredBy map[hash.Hash]hash.Hash) []hash.Hash {
	if root.IsZero() {
		return nil
	}
	seen := map[hash.Hash]bool{}
	var missing []hash.Hash
	var visit func(h hash.Hash)
	visit = func(h hash.Hash) {
		if h.IsZero() || seen[h] || complete[h] {
			return
		}
		seen[h] = true
		if !admitted(h, false) {
			missing = append(missing, h)
			return
		}
		nodeEnt, ok := cs.Get(h)
		if !ok {
			// Trie node not local yet — request it.
			missing = append(missing, h)
			return
		}
		if visited != nil {
			visited[h] = true
		}
		if nodeEnt.Type != types.TypeTreeSnapshotNode {
			// Not a trie node — treat as leaf, no children to walk.
			return
		}
		var nd types.SnapshotNodeData
		if err := ecf.Decode(nodeEnt.Data, &nd); err != nil {
			return
		}
		for _, entry := range nd.Data {
			if entry.IsBucket() {
				for _, t := range entry.Bucket {
					if t.ValueHash.IsZero() || seen[t.ValueHash] {
						continue
					}
					seen[t.ValueHash] = true
					if declaredBy != nil {
						declaredBy[t.ValueHash] = h
					}
					if !admitted(t.ValueHash, true) || !cs.Has(t.ValueHash) {
						missing = append(missing, t.ValueHash)
					}
				}
			} else {
				if declaredBy != nil && !seen[*entry.Link] {
					declaredBy[*entry.Link] = h
				}
				visit(*entry.Link)
			}
		}
	}
	visit(root)
	return missing
}

// remoteLegFailure is pull's answer when a remote leg (fetch,
// fetch-entities) did not succeed (KEPT §3k.1, H-14): one code per remedy.
//
//   - No answer: the transport's code, as itself (§6.12: recv_timeout,
//     connection_broken; 503), for a request that was sent.
//   - The dial reached no responder: 503 service_unavailable (kept-version
//     §3o.1; GUIDE-CONFORMANCE §7a.1's answer to the same event). No usable
//     profile or no establishment: no request was sent, so no §6.12 code
//     applies, and no responder refused, so no §4.7 code does. Go's dial
//     reports no typed handshake refusal, so a responder's §4.7 refusal
//     reads as this too.
//   - Not attempted: 503 no_open_connection, as itself. The caller's own
//     dial-only policy declined to look; the remote leg did not run.
//   - The remote answered an error: 502 remote_refused, with the remote's
//     status and code in remote_status and remote_code, never its message.
//     An error answer with no code is §6.12's protocol_error.
//
// Go's caller-side answers that reach here as a response are
// no_open_connection and the live-HTTP fence's 501; any other error
// response is the remote's. A refusal by this peer's own outbound gate is
// not told apart from one the remote signed, and reads as remote_refused.
func remoteLegFailure(op, remote string, resp *handler.Response, err error) *handler.Response {
	if err != nil {
		msg := fmt.Sprintf("revision/%s on %s: %v", op, remote, err)
		switch code, _ := handler.TransportErrorCode(err); code {
		case handler.CodeRecvTimeout:
			r, _ := handler.NewErrorResponse(503, handler.CodeRecvTimeout, msg)
			return r
		case handler.CodeConnectionBroken:
			r, _ := handler.NewErrorResponse(503, handler.CodeConnectionBroken, msg)
			return r
		}
		r, _ := handler.NewErrorResponse(503, "service_unavailable",
			fmt.Sprintf("revision/%s on %s: the dial reached no responder, so nothing was sent: %v", op, remote, err))
		return r
	}
	if resp == nil {
		return malformedAnswer(op, remote, "no response")
	}
	var ed types.ErrorData
	if resp.Result.Type == types.TypeError {
		ed, _ = types.ErrorDataFromEntity(resp.Result)
	}
	if ed.Code == "" {
		return malformedAnswer(op, remote, fmt.Sprintf("an error answer (%d) with no code", resp.Status))
	}
	if resp.Status == 503 && ed.Code == handler.CodeNoOpenConnection {
		r, _ := handler.NewErrorResponse(503, handler.CodeNoOpenConnection, fmt.Sprintf("revision/%s on %s: not attempted: %s", op, remote, ed.Message))
		return r
	}
	status := uint64(resp.Status)
	r, _ := handler.NewResponse(502, types.TypeError, types.ErrorData{
		Code:         "remote_refused",
		Message:      fmt.Sprintf("revision/%s on %s: the remote answered %d %s", op, remote, resp.Status, ed.Code),
		RemoteStatus: &status,
		RemoteCode:   ed.Code,
	})
	return r
}

// malformedAnswer is §6.12's protocol_error for a remote leg whose answer
// arrived and is not the answer the operation declares.
func malformedAnswer(op, remote, what string) *handler.Response {
	r, _ := handler.NewErrorResponse(502, "protocol_error", fmt.Sprintf("revision/%s on %s: %s", op, remote, what))
	return r
}

// declaredFrontierRefused is KEPT §3p.2's first row: the remote answered
// 404 version_not_found to a frontier of parents its own versions declared.
// The missing hash is the smallest of the frontier as unsigned bytes (the
// answer does not say which one it refused), declared by the version that
// named it — for a deepen, the boundary.
func declaredFrontierRefused(hctx *handler.HandlerContext, resp *handler.Response, p transferParams, tr *transferResult) *handler.Response {
	if resp == nil || resp.Status != 404 || len(p.frontier) == 0 || resp.Result.Type != types.TypeError {
		return nil
	}
	if ed, err := types.ErrorDataFromEntity(resp.Result); err != nil || ed.Code != "version_not_found" {
		return nil
	}
	missing := p.frontier[0]
	for _, f := range p.frontier[1:] {
		if hashLess(f, missing) {
			missing = f
		}
	}
	declarer := parentDeclarer(hctx, tr.versions, missing)
	if declarer.IsZero() && !p.deepenHead.IsZero() {
		declarer = p.deepenBoundary
	}
	r, _ := tree.IncompleteWalkResponse(&tree.IncompleteWalkError{Missing: missing, DeclaredBy: declarer})
	return r
}

// parentDeclarer is the received version that names parent among its
// parents: what declared it, for incomplete_walk's declared_by.
func parentDeclarer(hctx *handler.HandlerContext, received []hash.Hash, parent hash.Hash) hash.Hash {
	for _, v := range received {
		ver, ok := loadVersion(hctx, v)
		if !ok {
			continue
		}
		for _, p := range ver.Parents {
			if p == parent {
				return v
			}
		}
	}
	return hash.Hash{}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// supplyTree adds every node and leaf of the tree at root to what the
// transfer supplies (A-67 §1): a derived version's tree, computed from
// parents this operation admitted, the nodes it shares with a parent's tree
// included. A §10.4 derived version is reached by no reference once its
// reference moves to the version that replaces it, so its merge reads its
// trie as supplied or not at all.
func supplyTree(hctx *handler.HandlerContext, tr *transferResult, root hash.Hash) {
	if mutAdmitRecheck {
		return
	}
	nodes := map[hash.Hash]bool{}
	tree.CollectReachableHashes(hctx.Store, root, nodes)
	for k := range nodes {
		tr.received[k] = struct{}{}
	}
}

// remotePrefixSent is the prefix a client-mode fetch or pull sends: the
// caller's remote_prefix, or else its prefix as given, never resolved here
// (EXTENSION-REVISION 3.23 §4.4.6, *The remote's prefix*): the remote
// resolves it in its own frame. An empty remote_prefix is absent.
func remotePrefixSent(remotePrefix, prefix, localPrefix string) string {
	if remotePrefix == "" && mutRemotePrefixResolved {
		return localPrefix
	}
	return firstNonEmpty(remotePrefix, prefix)
}

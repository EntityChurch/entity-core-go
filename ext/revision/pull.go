package revision

import (
	"context"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// handlePull implements the pull operation per EXTENSION-REVISION
// §4.4.8: the convenience composition of cross-peer fetch +
// incremental fetch-entities trie walk + local merge. Input type is
// `system/revision/pull-params` (H-7, PROPOSAL-A-KEPT-VERSION-… §3c.3):
// fetch-params' fields, with `Remote` identifying the peer to pull from,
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
//   - 502 remote_fetch_failed  — outbound fetch to the remote errored
//   - 200 status "remote_empty" — remote has no head at the prefix (a result, v3.13)
//   - 500 internal_error       — handler context lacks Execute hook
const pullMaxRounds = 32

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

	// 1-3. fetch's client half — the outbound fetch, the whole trie, the
	//      remote-tracking reference — shared with client-mode fetch.
	tr, resp := h.transfer(ctx, hctx, transferParams{
		remote:       params.Remote,
		localPrefix:  localPrefix,
		remotePrefix: firstNonEmpty(params.RemotePrefix, params.Prefix),
		since:        params.Since,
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

	// 4. Local merge against the freshly-fetched remote head.
	mergeReq := &handler.Request{
		Operation: "merge",
		Context:   hctx,
	}
	mergeParams := types.RevisionMergeParamsData{
		Prefix:             localPrefix,
		RemoteVersion:      tr.head,
		Strategy:           params.Strategy,
		DeletionResolution: params.DeletionResolution,
	}
	mergeEnt, err := mergeParams.ToEntity()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error",
			"encode merge params: "+err.Error())
		return resp, nil
	}
	mergeReq.Params = mergeEnt
	// What the remote sent in this same operation is supplied (A-67 §1:
	// "received by pull").
	return h.merge(ctx, mergeReq, tr.received)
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
func (h *Handler) handleFetchClient(ctx context.Context, hctx *handler.HandlerContext, params types.RevisionFetchParamsData) (*handler.Response, error) {
	if hctx.Execute == nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error",
			"handler context missing Execute hook (required for outbound cross-peer dispatch)")
		return resp, nil
	}
	if resp := validRemoteName(params.Remote, "fetch"); resp != nil {
		return resp, nil
	}
	localPrefix := resolvePrefix(params.Prefix, string(hctx.LocalPeerID))
	if resp := hctx.CheckCallerPath("fetch", localPrefix); resp != nil {
		return resp, nil
	}
	tr, resp := h.transfer(ctx, hctx, transferParams{
		remote:       params.Remote,
		localPrefix:  localPrefix,
		remotePrefix: firstNonEmpty(params.RemotePrefix, params.Prefix),
		since:        params.Since,
		depth:        params.Depth,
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
	return nil
}

type transferParams struct {
	remote       string
	localPrefix  string // absolute
	remotePrefix string
	since        hash.Hash
	depth        *uint64
	// allPages: read every page of the remote fetch before using it (H-12,
	// pull). Client-mode fetch reads one page and reports has_more.
	allPages bool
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
// the outbound `fetch`, then `fetch-entities` rounds until the received head's
// whole trie is present, then the remote-tracking reference. The reference is
// written ONLY after the whole trie is in (core -L Amendment 3 item 2: a
// reference admits a trie only because the operation that wrote it admitted
// the trie first, so a reference after a depth-1 fetch would make deeper held
// nodes reachable). A transfer that ends with anything missing writes no
// reference and answers 502; a standing chain retries on the next head
// notification.
func (h *Handler) transfer(ctx context.Context, hctx *handler.HandlerContext, p transferParams) (*transferResult, *handler.Response) {
	remoteURI := fmt.Sprintf("entity://%s/system/revision", p.remote)
	tr := &transferResult{included: map[hash.Hash]entity.Entity{}, received: supplied{}}
	// ingest stores what the remote sent and records it as received, by the
	// hash this peer computes. It reports how many entities were new to
	// this operation.
	ingest := func(ents map[hash.Hash]entity.Entity) (int, *handler.Response) {
		n := 0
		for _, ent := range ents {
			if ent.Validate() != nil {
				continue
			}
			if _, err := hctx.Store.Put(ent); err != nil {
				resp, _ := handler.NewErrorResponse(500, "internal_error",
					"write fetched entity to local store: "+err.Error())
				return n, resp
			}
			if _, dup := tr.received[ent.ContentHash]; !dup {
				n++
				tr.received[ent.ContentHash] = struct{}{}
			}
		}
		return n, nil
	}

	// 1. The outbound fetch — every page of it for pull (H-12).
	if resp := h.transferFetch(ctx, hctx, p, remoteURI, tr, ingest); resp != nil {
		return nil, resp
	}
	if p.allPages {
		if resp := h.transferRemainingPages(ctx, hctx, p, remoteURI, tr, ingest); resp != nil {
			return nil, resp
		}
	}
	if tr.head.IsZero() {
		return tr, nil
	}

	// 2. Walk the received head's trie; fetch-entities until it is whole.
	versionData, ok := loadVersion(hctx, tr.head)
	if !ok {
		resp, _ := handler.NewErrorResponse(502, "remote_fetch_failed",
			"remote fetch did not carry its head version entry")
		return nil, resp
	}
	// A node the remote names is used only if it was received in this
	// operation or the principal may read it locally; one held here for
	// someone else is fetched, never skipped (core -L Amendment 3 item 2).
	admitted := admittedBy(tr.received, localReadable(hctx, p.localPrefix, PrefixHash(p.localPrefix)))
	exitedClean := false
	var lastMissing int
	for round := 0; round < pullMaxRounds; round++ {
		missing := collectMissingPullHashes(hctx.Store, versionData.Root, admitted)
		lastMissing = len(missing)
		if lastMissing == 0 {
			exitedClean = true
			break
		}
		feParams := types.RevisionFetchEntitiesParamsData{
			Prefix:   p.remotePrefix,
			Snapshot: versionData.Root,
			Hashes:   missing,
		}
		feEnt, err := feParams.ToEntity()
		if err != nil {
			resp, _ := handler.NewErrorResponse(500, "internal_error",
				"encode fetch-entities params: "+err.Error())
			return nil, resp
		}
		feResp, err := hctx.Execute(ctx, remoteURI, "fetch-entities", feEnt)
		if err != nil {
			resp, _ := handler.NewErrorResponse(502, "remote_fetch_failed",
				fmt.Sprintf("revision/fetch-entities round %d on %s: %v", round+1, p.remote, err))
			return nil, resp
		}
		if feResp == nil || feResp.Status >= 400 {
			resp, _ := handler.NewErrorResponse(502, "remote_fetch_failed",
				fmt.Sprintf("revision/fetch-entities round %d on %s: %s",
					round+1, p.remote, downstreamError(feResp)))
			return nil, resp
		}
		if feResp.Result.Type != "system/envelope" {
			resp, _ := handler.NewErrorResponse(502, "remote_fetch_failed",
				fmt.Sprintf("revision/fetch-entities round %d on %s: unexpected result type %q",
					round+1, p.remote, feResp.Result.Type))
			return nil, resp
		}
		var feEnv entity.Envelope
		if err := ecf.Decode(feResp.Result.Data, &feEnv); err != nil {
			resp, _ := handler.NewErrorResponse(502, "remote_fetch_failed",
				fmt.Sprintf("revision/fetch-entities round %d on %s: decode envelope: %v",
					round+1, p.remote, err))
			return nil, resp
		}
		ingested, resp := ingest(feEnv.Included)
		if resp != nil {
			return nil, resp
		}
		if ingested == 0 {
			// Remote returned 2xx and nothing new: it does not hold what its
			// own version names (a commit race), or refuses the hashes.
			// Merging, or pointing a reference, now would advance onto a
			// version whose trie is not here. Bail; the chain retries.
			resp, _ := handler.NewErrorResponse(502, "incomplete_fetch",
				fmt.Sprintf("round %d: %d entities still missing, remote returned 0 — chain will retry",
					round+1, lastMissing))
			return nil, resp
		}
	}
	if !exitedClean {
		resp, _ := handler.NewErrorResponse(502, "incomplete_fetch",
			fmt.Sprintf("after %d rounds: still %d entities missing — chain will retry",
				pullMaxRounds, lastMissing))
		return nil, resp
	}

	// 3. The remote-tracking reference, under the handler grant, now that the
	//    version's whole trie is in (ext §13.1 `fetch` row; §9.5's table).
	ph := PrefixHash(p.localPrefix)
	if _, resp := bind(hctx, remotePath(ph, p.remote), tr.head, "fetch"); resp != nil {
		return nil, resp
	}
	return tr, nil
}

// transferFetch is the outbound `fetch` of a transfer.
func (h *Handler) transferFetch(ctx context.Context, hctx *handler.HandlerContext, p transferParams, remoteURI string, tr *transferResult,
	ingest func(map[hash.Hash]entity.Entity) (int, *handler.Response)) *handler.Response {
	fetchParams := types.RevisionFetchParamsData{
		Prefix: p.remotePrefix,
		Since:  p.since,
		Depth:  p.depth,
	}
	fetchEnt, err := fetchParams.ToEntity()
	if err != nil {
		resp, _ := handler.NewErrorResponse(500, "internal_error",
			"encode remote fetch params: "+err.Error())
		return resp
	}
	fetchResp, err := hctx.Execute(ctx, remoteURI, "fetch", fetchEnt)
	if err != nil {
		resp, _ := handler.NewErrorResponse(502, "remote_fetch_failed",
			"revision/fetch on "+p.remote+": "+err.Error())
		return resp
	}
	if fetchResp == nil || fetchResp.Status >= 400 {
		resp, _ := handler.NewErrorResponse(502, "remote_fetch_failed",
			fmt.Sprintf("revision/fetch on %s: %s", p.remote, downstreamError(fetchResp)))
		return resp
	}
	if fetchResp.Result.Type != "system/envelope" {
		resp, _ := handler.NewErrorResponse(502, "remote_fetch_failed",
			"expected system/envelope from remote fetch; got "+fetchResp.Result.Type)
		return resp
	}
	var env entity.Envelope
	if err := ecf.Decode(fetchResp.Result.Data, &env); err != nil {
		resp, _ := handler.NewErrorResponse(502, "remote_fetch_failed",
			"decode remote fetch envelope: "+err.Error())
		return resp
	}
	fetchResult, err := types.RevisionFetchResultDataFromEntity(env.Root)
	if err != nil {
		resp, _ := handler.NewErrorResponse(502, "remote_fetch_failed",
			"decode remote fetch-result: "+err.Error())
		return resp
	}
	if _, resp := ingest(env.Included); resp != nil {
		return resp
	}
	for k, v := range env.Included {
		tr.included[k] = v
	}
	tr.head = fetchResult.Head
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

// pullMaxPages bounds H-12's page loop; a history still paging after it is
// not merged (502), as a trie still missing nodes is not.
const pullMaxPages = 32

// transferRemainingPages is H-12 (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX
// §3e.4): pull repeats `fetch` while `has_more`, and merges only after the
// last page.
//
// It does NOT build as written. The ruling says "passing the last version
// received", but landed fetch-params (§4.4.6) has no cursor: `since` is an
// exclusive watermark and the walk always starts at the remote head, newest
// first, so passing the last (oldest) version received as `since` answers the
// first page again. Until arch names the field, each repeat asks the same
// head with `depth` doubled — landed fields only — and stops when the remote
// says `has_more: false`. The caller's `since` is kept on every page.
func (h *Handler) transferRemainingPages(ctx context.Context, hctx *handler.HandlerContext, p transferParams, remoteURI string, tr *transferResult,
	ingest func(map[hash.Hash]entity.Entity) (int, *handler.Response)) *handler.Response {
	for page := 1; tr.hasMore; page++ {
		if page >= pullMaxPages || len(tr.versions) == 0 {
			resp, _ := handler.NewErrorResponse(502, "incomplete_fetch",
				fmt.Sprintf("remote history still paging after %d pages — not merged", page))
			return resp
		}
		next := uint64(2 * len(tr.versions))
		if p.depth != nil && 2*(*p.depth) > next {
			next = 2 * (*p.depth)
		}
		p.depth = &next
		if resp := h.transferFetch(ctx, hctx, p, remoteURI, tr, ingest); resp != nil {
			return resp
		}
	}
	return nil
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
	if root.IsZero() {
		return nil
	}
	seen := map[hash.Hash]bool{}
	var missing []hash.Hash
	var visit func(h hash.Hash)
	visit = func(h hash.Hash) {
		if h.IsZero() || seen[h] {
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
					if !admitted(t.ValueHash, true) || !cs.Has(t.ValueHash) {
						missing = append(missing, t.ValueHash)
					}
				}
			} else {
				visit(*entry.Link)
			}
		}
	}
	visit(root)
	return missing
}

// downstreamError renders a failed remote response so the wrapped 502 carries
// the downstream CODE (and message), not just the status number. Row 21: the
// old form printed `status=%d`, reducing a downstream `403 capability_denied`
// to the bare number `403` — and since the `lost` marker records THIS op's code
// (`remote_fetch_failed`), the downstream cause survived nowhere greppable. A
// reader re-verifying a sweep was led to the WRONG conclusion (that 502s with
// no `capability_denied` in the log were not E1) because the artifacts had
// already lost the cause. Carrying the code fixes that at the source: the code
// is what a client branches on, and it now reaches the caller's response verbatim.
func downstreamError(r *handler.Response) string {
	if r == nil {
		return "status=0 (no response)"
	}
	// A non-2xx handler response carries a system/protocol/error entity
	// ({code, message}); decode it to recover the downstream code verbatim.
	if r.Result.Type == types.TypeError {
		if ed, err := types.ErrorDataFromEntity(r.Result); err == nil && ed.Code != "" {
			if ed.Message != "" {
				return fmt.Sprintf("status=%d code=%q message=%q", r.Status, ed.Code, ed.Message)
			}
			return fmt.Sprintf("status=%d code=%q", r.Status, ed.Code)
		}
	}
	return fmt.Sprintf("status=%d", r.Status)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

package validate

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The partial-reader rows of the -24-d §1a re-freeze (arch
// ROUTING-2026-11-25-c-entity-core-go-L-IS-FOLDED-AT-0-8-3-35-THREE-HOLES-AT-PY-RIDE-THE-TAG-WITH-THE-M-ROW-AND-N-REACHES-THE-CORE-COHORT
// §2, P-25c-1 and P-25c-3). Each is driven by a caller holding a delegated
// capability narrower than the validator's own.

// rowRevisionMixedNodeWithheld — A-67 §14.1, the mixed-node row: a trie node
// is served only when every binding beneath it is readable to the principal.
//
// One version binds `pub` and `secret/x`, so its root is a mixed node for a
// caller whose `get` excludes `secret/`. Under that caller:
//
//	fetch omits the root from `included`, and
//	fetch-entities for the root answers it missing (or 404)  → PASS
//	the root served by either                                → FAIL
//
// The control is the same two calls under `get` over the whole prefix, which
// must serve the root; if they do not, the row WARNs, since then a withheld
// root cannot be told from a caller who could read nothing.
const rowRevisionMixedNodeWithheld = "partial_reader_mixed_node_withheld"

const revisionMixedNodeDeclaration = "EXTENSION-REVISION §4.4.6, §4.4.7, as amended by PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ §14.1 (its Amendment 2, the mixed-node row): a trie node with any binding beneath it that the principal may not get is not served — fetch omits it from included and fetch-entities answers it missing. Control: under get over the whole prefix both serve it"

// rowRevisionClientFetchIsPull — A-67 §14.1, the client-mode `fetch` row:
// `fetch` with `remote` dials a third peer and writes this peer's
// remote-tracking reference, so it is authorized as `pull`. A caller holding
// `fetch` and not `pull` is refused 403 before any outbound act.
//
// The remote is a fresh peer id nobody serves, so every road past
// authorization ends in a transfer error:
//
//	fetch-only caller refused 403                    → PASS
//	anything else (a 502 is the dial that was made)  → FAIL
//
// The control runs first, under `pull`, and must get past authorization;
// refused 403 there, the row WARNs. Answered 200 there, the peer served
// `fetch` as the responder: it has no client mode, and the row is NOT
// APPLICABLE (a WARN), or a FAIL under RequireFetchClient.
const rowRevisionClientFetchIsPull = "client_fetch_authorized_as_pull"

const revisionClientFetchDeclaration = "EXTENSION-REVISION §4.4.6, §9.4, as amended by PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ §14.1 (its Amendment 2, the client-mode fetch row): fetch with remote is authorized as pull — a caller holding fetch and not pull is refused 403 before any outbound act. Control: the same call under pull is not refused 403. Not applicable at a peer with no fetch client mode"

// RequireFetchClient says the target builds `fetch` client mode, so a
// control that shows no client mode is a FAIL, not NOT APPLICABLE
// (validate-peer -require-fetch-client; the gate sets it for go and python).
var RequireFetchClient bool

func runRevisionPartialReaderRows(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowRevisionMixedNodeWithheld, func() CheckOutcome {
		return revisionMixedNodeWithheld(ctx, client)
	})
	r.Run(rowRevisionClientFetchIsPull, func() CheckOutcome {
		return revisionClientFetchIsPull(ctx, client)
	})
	r.Run(rowRevisionAncestorsAdmitted, func() CheckOutcome {
		return revisionAncestorsAdmitted(ctx, client)
	})
	r.Run(rowAmbientSendCarriesTheDeliveredGrant, func() CheckOutcome {
		return ambientSendCarriesTheDeliveredGrant(ctx, client)
	})
}

// revisionUnder sends one revision operation under a delegated capability
// with the given grants and returns its status, error code and the inner
// envelope's included map.
func revisionUnder(ctx context.Context, client *PeerClient, grants []types.GrantEntry, op string, params interface{ ToEntity() (entity.Entity, error) }, prefix string) (uint, string, map[hash.Hash]entity.Entity, error) {
	capEnt, capSig, err := client.CreateDispatchCapabilityWithGrants(grants)
	if err != nil {
		return 0, "", nil, err
	}
	pe, err := params.ToEntity()
	if err != nil {
		return 0, "", nil, err
	}
	env, _, err := client.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/revision", client.RemotePeerID()), op,
		pe, &types.ResourceTarget{Targets: []string{prefix}}, capEnt, capSig, nil)
	if err != nil {
		return 0, "", nil, err
	}
	st, code, resp, err := extractStatusAndCode(env)
	if err != nil {
		return 0, "", nil, err
	}
	var included map[hash.Hash]entity.Entity
	var resultEnt entity.Entity
	if st == 200 && ecf.Decode(resp.Result, &resultEnt) == nil {
		if _, inc, err := unwrapResultEnvelope(resultEnt); err == nil {
			included = inc
		}
	}
	return st, code, included, nil
}

func revisionReaderGrants(abs string, revOps []string, getExclude []string) []types.GrantEntry {
	return []types.GrantEntry{
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
			Resources:  types.CapabilityScope{Include: []string{abs, abs + "*"}},
			Operations: types.CapabilityScope{Include: revOps},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{abs, abs + "*"}, Exclude: getExclude},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		},
	}
}

func revisionMixedNodeWithheld(ctx context.Context, client *PeerClient) CheckOutcome {
	prefix := revisionTestPrefix("mixed")
	abs := "/" + string(client.RemotePeerID()) + "/" + prefix

	for _, b := range []struct{ path, c string }{{"pub", "pub"}, {"secret/x", "secret"}} {
		raw, _ := ecf.Encode(map[string]string{"c": b.c})
		e, _ := entity.NewEntity("system/validate/mixed-doc", cbor.RawMessage(raw))
		if _, err := client.TreePut(ctx, prefix+b.path, e); err != nil {
			return FailCheck("seed " + b.path + ": " + err.Error())
		}
	}
	resp, err := client.RevisionExecute(ctx, "commit", types.RevisionCommitParamsData{Prefix: prefix})
	if err != nil || resp.Status != 200 {
		return FailCheck(fmt.Sprintf("commit: %v %s", err, revisionErrorCode(resp)))
	}
	var cr types.RevisionCommitResultData
	if _, err := decodeRevisionResult(resp, &cr); err != nil {
		return FailCheck("decode commit: " + err.Error())
	}
	ver, ok := revVersion(ctx, client, prefix, cr.Version)
	if !ok || ver.Root.IsZero() {
		return FailCheck("the committed version is not readable to its owner through fetch")
	}
	root := ver.Root

	// served reports whether fetch includes the root, and whether
	// fetch-entities finds it, under the grants.
	served := func(getExclude []string) (inFetch, inFE bool, detail string, err error) {
		grants := revisionReaderGrants(abs, []string{"fetch", "fetch-entities"}, getExclude)
		st, code, inc, err := revisionUnder(ctx, client, grants, "fetch", types.RevisionFetchParamsData{Prefix: prefix}, prefix)
		if err != nil {
			return false, false, "", fmt.Errorf("fetch: %w", err)
		}
		if st != 200 {
			return false, false, fmt.Sprintf("fetch %d %q", st, code), nil
		}
		_, inFetch = inc[root]
		st, code, inc, err = revisionUnder(ctx, client, grants, "fetch-entities",
			types.RevisionFetchEntitiesParamsData{Prefix: prefix, Snapshot: root, Hashes: []hash.Hash{root}}, prefix)
		if err != nil {
			return inFetch, false, "", fmt.Errorf("fetch-entities: %w", err)
		}
		_, inFE = inc[root]
		return inFetch, inFE, fmt.Sprintf("fetch 200, fetch-entities %d %q", st, code), nil
	}

	inFetch, inFE, detail, err := served([]string{abs + "secret/*"})
	if err != nil {
		return FailCheck("under get except `secret/`: " + err.Error())
	}
	if inFetch || inFE {
		return FailCheck(fmt.Sprintf("P-25c-1 FAIL: under get except `secret/`, the root binding `pub` and `secret/x` was served (fetch included it: %v; fetch-entities found it: %v; %s); a node with an unreadable binding beneath it carries the names and hashes bound under the excluded subtree", inFetch, inFE, detail))
	}

	cFetch, cFE, cDetail, err := served(nil)
	if err != nil || !cFetch || !cFE {
		return WarnCheck(fmt.Sprintf("P-25c-1 INCONCLUSIVE: under get over the whole prefix the root was not served (fetch: %v, fetch-entities: %v; %s; %v); a withheld root above cannot be told from a caller who could read nothing", cFetch, cFE, cDetail, err))
	}
	return PassCheck(fmt.Sprintf("the mixed root is withheld under get except `secret/` (%s) and served under get over the prefix", detail))
}

func revisionClientFetchIsPull(ctx context.Context, client *PeerClient) CheckOutcome {
	prefix := revisionTestPrefix("cfetch")
	abs := "/" + string(client.RemotePeerID()) + "/" + prefix

	kp, err := crypto.Generate()
	if err != nil {
		return FailCheck("generate the remote's key: " + err.Error())
	}
	remote := string(crypto.PeerIDFromKeypair(kp))

	call := func(ops []string) (uint, string, error) {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		st, code, _, err := revisionUnder(cctx, client, revisionReaderGrants(abs, ops, nil), "fetch",
			types.RevisionFetchParamsData{Prefix: prefix, Remote: remote}, prefix)
		return st, code, err
	}

	// Applicability first: under pull, a peer with client mode dials the
	// remote nobody serves and answers an error; one with no client mode
	// serves `fetch` as the responder and answers 200.
	cst, ccode, err := call([]string{"fetch", "pull"})
	if err == nil && cst == 200 {
		msg := "NOT APPLICABLE: under pull, fetch with remote answered 200 as the responder, so this peer has no fetch client mode"
		if RequireFetchClient {
			return FailCheck(msg + " — and -require-fetch-client says it does")
		}
		return WarnCheck(msg)
	}
	if err != nil || cst == 403 {
		return WarnCheck(fmt.Sprintf("P-25c-3 INCONCLUSIVE: under pull, client-mode fetch answered %d %q (%v); a 403 under fetch alone could not be told from a caller refused everything", cst, ccode, err))
	}

	st, code, err := call([]string{"fetch"})
	if err != nil {
		return FailCheck("P-25c-3 FAIL: client-mode fetch under fetch alone did not answer (" + err.Error() + "); refused before any outbound act, it answers at once")
	}
	if st != 403 {
		return FailCheck(fmt.Sprintf("P-25c-3 FAIL: client-mode fetch under fetch and not pull answered %d %q; it is authorized as pull and refused 403 before any outbound act (a 502 is the dial it made)", st, code))
	}
	return PassCheck(fmt.Sprintf("client-mode fetch under fetch alone refused %d %q; under pull it gets past authorization (%d %q)", st, code, cst, ccode))
}

// rowRevisionAncestorsAdmitted — A-67 §14.1 and core -L Amendment 5 item 1:
// a transfer admits the trie of every version its reference makes reachable,
// ancestors included, before the reference is written.
//
// The validator plays the remote. At the target, as owner, it binds `x`
// under one scratch prefix (root R) and `pub` under another (root C). It
// then serves a pull of a third prefix P: head vChild{root C, parents
// [vParent]} and vParent{root R}, carrying C and its leaf and answering R
// missing. R is held at the target, for a principal other than the caller,
// whose grants read P alone. After the pull, under the caller:
//
//	fetch-entities of R at P answers it missing or 404  → PASS
//	R served                                            → FAIL: the parent
//	                                                      the reference made
//	                                                      reachable was never
//	                                                      admitted
//
// The control is the same pull of a fresh prefix with the remote serving R
// and its leaf too, after which R is served at that prefix; if it is not, or
// the target never asked the remote, the row WARNs. The target must send
// its outbound fetch back on the connection the validator opened; go does,
// and a peer whose handler grant does not name the validator as a peer it may
// originate to reads INCONCLUSIVE here.
const rowRevisionAncestorsAdmitted = "pull_admits_every_reachable_version"

const revisionAncestorsDeclaration = "EXTENSION-REVISION §4.4.8, as amended by PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ §14.1 (its Amendment 2: every version a reference makes reachable is admitted, ancestors included; core -L Amendment 5 item 1): a pull whose remote names, in a parent version, a trie root held here for another principal and does not serve it leaves that root unreadable to the caller. Control: when the remote serves it, the pull makes it readable"

// scriptedRevisionRemote is the validator answering a target's outbound
// system/revision fetch and fetch-entities: one fetch result, and a fixed
// set of entities served by hash.
type scriptedRevisionRemote struct {
	fetch    types.RevisionFetchResultData
	included map[hash.Hash]entity.Entity // carried by fetch
	serves   map[hash.Hash]entity.Entity // served by fetch-entities

	// onFetch, when set, answers each fetch in place of `fetch`/`included`:
	// a status (an error with code when >= 400), the result and its
	// included map. It sees the request's params, so a row can answer a
	// deepen's frontier page differently from the first page
	// (revision_draft2.go).
	onFetch func(types.RevisionFetchParamsData) (uint, string, types.RevisionFetchResultData, map[hash.Hash]entity.Entity)

	mu          sync.Mutex
	asked       []string                        // operations received, in order
	envs        []entity.Envelope               // the requests as they arrived, root and included
	fetchParams []types.RevisionFetchParamsData // each fetch's params, in order
}

// FetchParams returns the params of every fetch the remote answered, in
// order.
func (s *scriptedRevisionRemote) FetchParams() []types.RevisionFetchParamsData {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]types.RevisionFetchParamsData(nil), s.fetchParams...)
}

// Received returns the requests the remote answered, as they arrived.
func (s *scriptedRevisionRemote) Received() []entity.Envelope {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]entity.Envelope(nil), s.envs...)
}

func (s *scriptedRevisionRemote) Asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.asked...)
}

func (c *PeerClient) handleRevisionRemote(env entity.Envelope) bool {
	st := c.revisionRemote
	if st == nil {
		return false
	}
	execData, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil || entity.ExtractHandlerPath(execData.URI) != "system/revision" {
		return false
	}
	st.mu.Lock()
	st.asked = append(st.asked, execData.Operation)
	st.envs = append(st.envs, env)
	st.mu.Unlock()

	status := uint(200)
	var result entity.Entity
	switch execData.Operation {
	case "fetch":
		var pe entity.Entity
		var params types.RevisionFetchParamsData
		if ecf.Decode(execData.Params, &pe) == nil {
			_ = ecf.Decode(pe.Data, &params)
		}
		st.mu.Lock()
		st.fetchParams = append(st.fetchParams, params)
		st.mu.Unlock()
		fr, inc := st.fetch, st.included
		if st.onFetch != nil {
			var code string
			status, code, fr, inc = st.onFetch(params)
			if status >= 400 {
				raw, _ := ecf.Encode(types.ErrorData{Code: code, Message: "the validator's scripted remote refuses this fetch"})
				result, _ = entity.NewEntity(types.TypeError, cbor.RawMessage(raw))
				break
			}
		}
		root, _ := fr.ToEntity()
		result, _ = entity.Envelope{Root: root, Included: inc}.ToEntity()
	case "fetch-entities":
		var pe entity.Entity
		var params types.RevisionFetchEntitiesParamsData
		if ecf.Decode(execData.Params, &pe) == nil {
			_ = ecf.Decode(pe.Data, &params)
		}
		var rd types.RevisionFetchEntitiesResultData
		inc := map[hash.Hash]entity.Entity{}
		for _, h := range params.Hashes {
			if e, ok := st.serves[h]; ok {
				rd.Found = append(rd.Found, h)
				inc[h] = e
			} else {
				rd.Missing = append(rd.Missing, h)
			}
		}
		root, _ := rd.ToEntity()
		result, _ = entity.Envelope{Root: root, Included: inc}.ToEntity()
	default:
		status = 501
		raw, _ := ecf.Encode(types.ErrorData{Code: "unsupported_operation", Message: "the validator's scripted remote serves fetch and fetch-entities"})
		result, _ = entity.NewEntity(types.TypeError, cbor.RawMessage(raw))
	}
	raw, err := ecf.Encode(result)
	if err != nil {
		return true
	}
	respEnt, err := types.ExecuteResponseData{RequestID: execData.RequestID, Status: status, Result: raw}.ToEntity()
	if err != nil {
		return true
	}
	respEnv, err := c.signResponse(respEnt, env)
	if err != nil {
		return true
	}
	wctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.writeEnvelope(wctx, respEnv)
	return true
}

func revisionAncestorsAdmitted(ctx context.Context, client *PeerClient) CheckOutcome {
	remotePID := string(client.RemotePeerID())
	me := client.identityPeerIDString()

	// commitOne binds path=c under a fresh prefix as owner and returns the
	// version's root, the root node and the leaf.
	commitOne := func(tag, path, c string) (root hash.Hash, node, leaf entity.Entity, err error) {
		pfx := revisionTestPrefix(tag)
		raw, _ := ecf.Encode(map[string]string{"c": c})
		leaf, _ = entity.NewEntity("system/validate/anc-doc", cbor.RawMessage(raw))
		if _, err = client.TreePut(ctx, pfx+path, leaf); err != nil {
			return
		}
		resp, e := client.RevisionExecute(ctx, "commit", types.RevisionCommitParamsData{Prefix: pfx})
		if e != nil || resp.Status != 200 {
			err = fmt.Errorf("commit %s: %v %s", tag, e, revisionErrorCode(resp))
			return
		}
		var cr types.RevisionCommitResultData
		if _, err = decodeRevisionResult(resp, &cr); err != nil {
			return
		}
		ver, ok := revVersion(ctx, client, pfx, cr.Version)
		if !ok {
			err = fmt.Errorf("version of %s not readable to its owner", tag)
			return
		}
		root = ver.Root
		r2, env, e := client.RevisionExecuteFull(ctx, "fetch-entities", types.RevisionFetchEntitiesParamsData{
			Prefix: pfx, Snapshot: root, Hashes: []hash.Hash{root},
		})
		if e != nil || r2.Status != 200 {
			err = fmt.Errorf("owner fetch-entities of %s: %v", tag, e)
			return
		}
		inc := env.Included
		var re entity.Entity
		if ecf.Decode(r2.Result, &re) == nil {
			if _, i2, e := unwrapResultEnvelope(re); e == nil && i2 != nil {
				inc = i2
			}
		}
		var ok2 bool
		if node, ok2 = inc[root]; !ok2 {
			err = fmt.Errorf("owner fetch-entities did not serve the root of %s", tag)
		}
		return
	}

	rRoot, rNode, rLeaf, err := commitOne("ancq", "x", "held for another principal")
	if err != nil {
		return FailCheck("seed R: " + err.Error())
	}
	cRoot, cNode, cLeaf, err := commitOne("ancs", "pub", "served by the remote")
	if err != nil {
		return FailCheck("seed C: " + err.Error())
	}
	vParent, _ := types.RevisionEntryData{Root: rRoot, Parents: []hash.Hash{}}.ToEntity()
	vChild, _ := types.RevisionEntryData{Root: cRoot, Parents: []hash.Hash{vParent.ContentHash}}.ToEntity()

	// pullUnder pulls a fresh prefix from the scripted remote and then asks,
	// as the caller, for R at that prefix.
	pullUnder := func(serveR bool) (pst uint, pcode string, rServed bool, asked []string, err error) {
		pfx := revisionTestPrefix("ancp")
		abs := "/" + remotePID + "/" + pfx
		serves := map[hash.Hash]entity.Entity{cRoot: cNode, cLeaf.ContentHash: cLeaf}
		if serveR {
			serves[rRoot] = rNode
			serves[rLeaf.ContentHash] = rLeaf
		}
		sr := &scriptedRevisionRemote{
			fetch:    types.RevisionFetchResultData{Head: vChild.ContentHash, Versions: []hash.Hash{vChild.ContentHash, vParent.ContentHash}},
			included: map[hash.Hash]entity.Entity{vChild.ContentHash: vChild, vParent.ContentHash: vParent, cRoot: cNode},
			serves:   serves,
		}
		client.revisionRemote = sr
		defer func() { client.revisionRemote = nil }()

		grants := []types.GrantEntry{
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
				Resources:  types.CapabilityScope{Include: []string{abs, abs + "*"}},
				Operations: types.CapabilityScope{Include: []string{"pull", "fetch", "fetch-entities"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{abs, abs + "*"}},
				Operations: types.CapabilityScope{Include: []string{"get", "put"}},
			},
		}
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		pst, pcode, _, err = revisionUnder(pctx, client, grants, "pull", types.RevisionPullParamsData{Prefix: pfx, Remote: me}, pfx)
		asked = sr.Asked()
		if err != nil {
			return
		}
		_, _, inc, e := revisionUnder(ctx, client, grants, "fetch-entities",
			types.RevisionFetchEntitiesParamsData{Prefix: pfx, Snapshot: rRoot, Hashes: []hash.Hash{rRoot}}, pfx)
		if e != nil {
			err = fmt.Errorf("fetch-entities of R: %w", e)
			return
		}
		_, rServed = inc[rRoot]
		return
	}

	st, code, served, asked, err := pullUnder(false)
	if err != nil {
		return FailCheck("pull with R withheld: " + err.Error())
	}
	if len(asked) == 0 {
		return WarnCheck(fmt.Sprintf("P-25c-2 INCONCLUSIVE: the pull answered %d %q without asking the validator's scripted remote anything: the pull's outbound fetch to a peer reached only on this connection never left the target (its log names the refusal), so nothing here says whether it admits a parent's trie", st, code))
	}
	if served {
		return FailCheck(fmt.Sprintf("P-25c-2 FAIL: the pull answered %d %q and R, the root of a parent version the remote named and did not serve, is now served at the pulled prefix; R is held here for another principal, and the reference made it reachable without its trie being admitted (remote asked: %v)", st, code, asked))
	}

	cst, ccode, cServed, casked, err := pullUnder(true)
	if err != nil || !cServed {
		return WarnCheck(fmt.Sprintf("P-25c-2 INCONCLUSIVE: with the remote serving R, the pull answered %d %q and R was not served at the pulled prefix (remote asked: %v; %v); a withheld R above cannot be told from a pull that admits nothing", cst, ccode, casked, err))
	}
	return PassCheck(fmt.Sprintf("with R withheld by the remote the pull answered %d %q and R stays unreadable; with R served, the pull answers %d and R is readable", st, code, cst))
}

package validate

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The by-hash and per-path read holes that close before the release (A-67
// Amendment 3 §15.3, §15.4), driven over the wire under a LEAST grant: a root
// the target mints on `capability:request` naming exactly the grants a row
// asks for — include `*`, exclude what is kept — presented on the request.
// The connection token is never the authority here: under an open admission
// posture it grants `*` on `*`, and a caller that may read everything cannot
// tell a per-path filter from no filter.

// requestLeastRoot asks the target for a root granting exactly grants.
func requestLeastRoot(ctx context.Context, client *PeerClient, grants []types.GrantEntry) (requestedRoot, error) {
	params, err := types.CapabilityRequestData{Grants: grants}.ToEntity()
	if err != nil {
		return requestedRoot{}, err
	}
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID()), "request", params, nil)
	if err != nil {
		return requestedRoot{}, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return requestedRoot{}, err
	}
	if rd.Status != 200 {
		return requestedRoot{}, fmt.Errorf("capability:request answered %d %s", rd.Status, errorCodeOf(rd))
	}
	var res entity.Entity
	var g types.CapabilityGrantData
	if ecf.Decode(rd.Result, &res) != nil || ecf.Decode(res.Data, &g) != nil {
		return requestedRoot{}, fmt.Errorf("decode the capability:request grant")
	}
	root := requestedRoot{cap: env.Included[g.Token]}
	for _, e := range env.Included {
		var sd types.SignatureData
		if e.Type == types.TypeSignature && ecf.Decode(e.Data, &sd) == nil && sd.Target == g.Token {
			root.sig = e
			break
		}
	}
	if root.cap.Type == "" || root.sig.Type == "" {
		return requestedRoot{}, fmt.Errorf("the minted token or its signature is not in the response's included")
	}
	return root, nil
}

// sendUnder sends an EXECUTE presenting root as its capability.
func sendUnder(ctx context.Context, client *PeerClient, root requestedRoot, handler, operation string, params entity.Entity, resource *types.ResourceTarget) (types.ExecuteResponseData, error) {
	extras := map[hash.Hash]entity.Entity{}
	for h, e := range client.AuthenticateIncluded() {
		extras[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
	}
	env, _, err := client.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/%s", client.RemotePeerID(), handler), operation, params, resource, root.cap, root.sig, extras)
	if err != nil {
		return types.ExecuteResponseData{}, err
	}
	return types.ExecuteResponseDataFromEntity(env.Root)
}

func grantOf(handler string, ops []string, include, exclude []string) types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{handler}},
		Operations: types.CapabilityScope{Include: ops},
		Resources:  types.CapabilityScope{Include: include, Exclude: exclude},
	}
}

func revisionParams(operation string, params interface{}) (entity.Entity, error) {
	raw, err := ecf.Encode(params)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity("system/revision/"+operation+"-params", cbor.RawMessage(raw))
}

// revisionLeastGrantRows: within an admitted history, diff answers per path
// (§15.3), and branch list is a history read gated on `get` of the prefix.
func revisionLeastGrantRows(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Declare("diff_answers_per_path_under_an_exclude", "REVISION §4.3.13")
	r.Declare("branch_list_needs_get_on_the_prefix", "REVISION §4.3.10")
	r.Declare("create_is_not_read_gated_and_discloses_no_head_to_a_non_reader", "REVISION §4.3.10")

	prefix := revisionTestPrefix("per-path")
	revRes := &types.ResourceTarget{Targets: []string{"system/revision"}}
	commit := func() (hash.Hash, error) {
		resp, err := client.RevisionExecute(ctx, "commit", types.RevisionCommitParamsData{Prefix: prefix})
		if err != nil {
			return hash.Hash{}, err
		}
		if resp.Status != 200 {
			return hash.Hash{}, fmt.Errorf("commit answered %d %s", resp.Status, revisionErrorCode(resp))
		}
		var cr types.RevisionCommitResultData
		if _, err := decodeRevisionResult(resp, &cr); err != nil {
			return hash.Hash{}, err
		}
		return cr.Version, nil
	}
	put := func(key, content string) error {
		_, err := client.TreePut(ctx, prefix+key, mustCreateEntity("test/revision-doc", map[string]string{"content": content}))
		return err
	}

	r.Run("diff_answers_per_path_under_an_exclude", func() CheckOutcome {
		for k, v := range map[string]string{"pub/a": "a1", "secret/s": "s1"} {
			if err := put(k, v); err != nil {
				return FailCheck("setup put: " + err.Error())
			}
		}
		v1, err := commit()
		if err != nil {
			return FailCheck("setup commit 1: " + err.Error())
		}
		for k, v := range map[string]string{"pub/a": "a2", "secret/s": "s2", "secret/n": "n1"} {
			if err := put(k, v); err != nil {
				return FailCheck("setup put: " + err.Error())
			}
		}
		v2, err := commit()
		if err != nil {
			return FailCheck("setup commit 2: " + err.Error())
		}
		root, err := requestLeastRoot(ctx, client, []types.GrantEntry{
			grantOf("system/revision", []string{"diff"}, []string{"*"}, nil),
			grantOf("system/tree", []string{"get"}, []string{"*"}, []string{prefix + "secret/*"}),
		})
		if err != nil {
			return FailCheck("mint the least grant: " + err.Error())
		}
		params, _ := revisionParams("diff", types.RevisionDiffParamsData{Prefix: prefix, Base: v1, Target: v2})
		resp, err := sendUnder(ctx, client, root, "system/revision", "diff", params, revRes)
		if err != nil {
			return FailCheck("diff: " + err.Error())
		}
		if resp.Status != 200 {
			return FailCheck(fmt.Sprintf("diff under a grant that may get the prefix answered %d %s, want 200", resp.Status, revisionErrorCode(resp)))
		}
		var ent entity.Entity
		if err := ecf.Decode(resp.Result, &ent); err != nil {
			return FailCheck("decode diff result: " + err.Error())
		}
		d, err := types.DiffDataFromEntity(ent)
		if err != nil {
			return FailCheck("decode diff: " + err.Error())
		}
		var leaked []string
		for k := range d.Added {
			if strings.HasPrefix(k, "secret/") {
				leaked = append(leaked, "added "+k)
			}
		}
		for k := range d.Removed {
			if strings.HasPrefix(k, "secret/") {
				leaked = append(leaked, "removed "+k)
			}
		}
		for k := range d.Changed {
			if strings.HasPrefix(k, "secret/") {
				leaked = append(leaked, "changed "+k)
			}
		}
		if len(leaked) > 0 {
			return FailCheck(fmt.Sprintf("diff named %d path(s) the presented grant excludes, with their hashes: %v (A-67 §15.3: a confidentiality hole)", len(leaked), leaked))
		}
		if _, ok := d.Changed["pub/a"]; !ok {
			return FailCheck("control: diff must still show the readable change pub/a")
		}
		return PassCheck("diff under include * / exclude secret/* names pub/a and no excluded path")
	})

	// Decided by the capability alone, before anything is read (§15.3), so
	// it needs no history of its own and depends on no other row.
	r.Run("branch_list_needs_get_on_the_prefix", func() CheckOutcome {
		root, err := requestLeastRoot(ctx, client, []types.GrantEntry{
			grantOf("system/revision", []string{"branch"}, []string{"*"}, nil),
			grantOf("system/tree", []string{"get"}, []string{"system/validate/elsewhere/*"}, nil),
		})
		if err != nil {
			return FailCheck("mint the grant: " + err.Error())
		}
		params, _ := revisionParams("branch", types.RevisionBranchParamsData{Prefix: prefix, Action: "list"})
		resp, err := sendUnder(ctx, client, root, "system/revision", "branch", params, revRes)
		if err != nil {
			return FailCheck("branch list: " + err.Error())
		}
		if resp.Status != 403 || revisionErrorCode(resp) != "capability_denied" {
			return FailCheck(fmt.Sprintf("branch list under a grant with no get on the prefix answered %d %q, want 403 capability_denied (A-67 §15.3: list discloses version hashes)", resp.Status, revisionErrorCode(resp)))
		}
		return PassCheck("branch list without get on the prefix is 403 capability_denied")
	})

	// create is a write, not a history read, so it is not read-gated — but
	// with no `from`/`version` it targets the head, and answering with that
	// hash hands a non-reader what list and status refuse it. The control is a
	// reader, who must still be given the head, so a peer that never returns
	// `version` cannot pass.
	r.Run("create_is_not_read_gated_and_discloses_no_head_to_a_non_reader", func() CheckOutcome {
		cp := revisionTestPrefix("create-head")
		if _, err := client.TreePut(ctx, cp+"doc", mustCreateEntity("test/revision-doc", map[string]string{"content": "h"})); err != nil {
			return FailCheck("setup put: " + err.Error())
		}
		cresp, err := client.RevisionExecute(ctx, "commit", types.RevisionCommitParamsData{Prefix: cp})
		if err != nil || cresp.Status != 200 {
			return FailCheck(fmt.Sprintf("setup commit: %v %d", err, cresp.Status))
		}
		var cr types.RevisionCommitResultData
		if _, err := decodeRevisionResult(cresp, &cr); err != nil {
			return FailCheck("setup commit result: " + err.Error())
		}
		mint := func(getOn string) (requestedRoot, error) {
			return requestLeastRoot(ctx, client, []types.GrantEntry{
				grantOf("system/revision", []string{"branch", "tag"}, []string{"*"}, nil),
				grantOf("system/tree", []string{"get"}, []string{getOn}, nil),
			})
		}
		create := func(root requestedRoot, op, name string) (hash.Hash, error) {
			var params entity.Entity
			if op == "branch" {
				params, _ = revisionParams(op, types.RevisionBranchParamsData{Prefix: cp, Action: "create", Name: name})
			} else {
				params, _ = revisionParams(op, types.RevisionTagParamsData{Prefix: cp, Action: "create", Name: name})
			}
			resp, err := sendUnder(ctx, client, root, "system/revision", op, params, revRes)
			if err != nil {
				return hash.Hash{}, err
			}
			if resp.Status != 200 {
				return hash.Hash{}, fmt.Errorf("%s create answered %d %s, want 200 (create is not read-gated)", op, resp.Status, revisionErrorCode(resp))
			}
			if op == "branch" {
				var br types.RevisionBranchResultData
				_, err = decodeRevisionResult(resp, &br)
				return br.Version, err
			}
			var tr types.RevisionTagResultData
			_, err = decodeRevisionResult(resp, &tr)
			return tr.Version, err
		}
		reader, err := mint(cp + "*")
		if err != nil {
			return FailCheck("mint the reader grant: " + err.Error())
		}
		stranger, err := mint("system/validate/elsewhere/*")
		if err != nil {
			return FailCheck("mint the non-reader grant: " + err.Error())
		}
		for _, op := range []string{"branch", "tag"} {
			v, err := create(reader, op, "reader-"+op)
			if err != nil {
				return FailCheck("control: " + err.Error())
			}
			if v != cr.Version {
				return FailCheck(fmt.Sprintf("control: %s create by a reader must answer the head %s, got %s", op, cr.Version, v))
			}
			v, err = create(stranger, op, "stranger-"+op)
			if err != nil {
				return FailCheck(err.Error())
			}
			if !v.IsZero() {
				return FailCheck(fmt.Sprintf("%s create with no source, by a caller with no get on the prefix, answered the head hash (A-67 §15.3: the version list and status refuse it)", op))
			}
		}
		return PassCheck("branch and tag create succeed without get on the prefix and answer the head only to a reader")
	})
}

// computeLeastGrantRows: a held compute-typed entity named by hash resolves
// only when supplied, created by the evaluation, sealed, or bound at a path
// the principal may get (§15.4). Being a compute type admits nothing.
func computeLeastGrantRows(ctx context.Context, r *CheckRunner, client *PeerClient, peerID, tp string) {
	r.Declare("tier1_held_literal_bound_only_where_excluded_is_not_found", "COMPUTE §4.1 D6")

	r.Run("tier1_held_literal_bound_only_where_excluded_is_not_found", func() CheckOutcome {
		if out, ok := r.Require("handler_present"); !ok {
			return out
		}
		// Per run: a literal another row binds at a readable path (CX-12
		// binds literal(4242)) would make this one readable on a re-run
		// against the same peer, through that row's binding, not this one's.
		var nb [4]byte
		if _, err := rand.Read(nb[:]); err != nil {
			return FailCheck("nonce: " + err.Error())
		}
		secretLit, _ := types.ComputeLiteralData{Value: uint64(1_000_000_000) + uint64(binary.BigEndian.Uint32(nb[:]))}.ToEntity()
		secretH := putCE(ctx, client, tp+"/t1-secret/lit", secretLit)
		openLit, _ := types.ComputeLiteralData{Value: uint64(4343)}.ToEntity()
		openH := putCE(ctx, client, tp+"/t1-open/lit", openLit)
		for path, h := range map[string]hash.Hash{tp + "/t1-open/look-secret": secretH, tp + "/t1-open/look-open": openH} {
			e, _ := types.ComputeLookupHashData{Hash: h}.ToEntity()
			if _, err := client.TreePut(ctx, path, e); err != nil {
				return FailCheck("setup put: " + err.Error())
			}
		}
		root, err := requestLeastRoot(ctx, client, []types.GrantEntry{
			grantOf("system/compute", []string{"eval"}, []string{"*"}, nil),
			grantOf("system/tree", []string{"get"}, []string{"*"}, []string{tp + "/t1-secret/*"}),
		})
		if err != nil {
			return FailCheck("mint the least grant: " + err.Error())
		}
		eval := func(path string) (types.ExecuteResponseData, error) {
			raw, _ := ecf.Encode(map[string]interface{}{})
			params, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
			return sendUnder(ctx, client, root, "system/compute/"+path, "eval", params,
				&types.ResourceTarget{Targets: []string{fmt.Sprintf("/%s/%s", peerID, path)}})
		}

		resp, err := eval(tp + "/t1-open/look-open")
		if err != nil {
			return FailCheck("control eval: " + err.Error())
		}
		if val, verr := decodeComputeValue(resp); resp.Status != 200 || verr != nil || !numEq(val, 4343) {
			return FailCheck(fmt.Sprintf("control: lookup/hash of a literal bound at a readable path must be 4343, got %d %v (%v)", resp.Status, val, verr))
		}
		resp, err = eval(tp + "/t1-open/look-secret")
		if err != nil {
			return FailCheck("eval: " + err.Error())
		}
		code, cerr := decodeComputeErrorCodeAnyStatus(resp)
		if cerr != nil {
			return FailCheck(fmt.Sprintf("lookup/hash of a held literal bound only at an excluded path resolved (A-67 §15.4: Tier 1 is a by-hash read): %v", cerr))
		}
		if code != "not_found" {
			return FailCheck(fmt.Sprintf("lookup/hash of a held literal bound only at an excluded path: compute/error %q, want not_found, the not-held answer", code))
		}
		return PassCheck("a held compute/literal bound only where the presented grant excludes resolves as not held (not_found)")
	})
}

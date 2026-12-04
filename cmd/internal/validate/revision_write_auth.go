package validate

import (
	"context"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// rowRevisionPutPerPath — EXTENSION-REVISION §9.5: every binding a revision
// operation writes into the caller's namespace is check_caller_path("put",
// path, …, "system/tree"), and if any path is denied the whole operation
// fails, with no partial writes.
//
// Driven on checkout, the one apply road a single peer reaches from the
// wire. Two versions of a prefix differ at `pub` and at `secret/x`. A caller
// holding checkout and get on the prefix, and put on it except `secret/`,
// checks out the older version:
//
//	refused 403, and neither path nor head moved     → PASS
//	200, or anything bound                           → FAIL
//
// The control is the same checkout under put over the whole prefix, which
// must succeed and restore both paths; refused, the row WARNs, since then a
// 403 above cannot be told from a caller who could check out nothing.
const rowRevisionPutPerPath = "write_put_per_path_checkout"

const revisionPutPerPathDeclaration = "EXTENSION-REVISION §9.5 (caller-authorized writes): a checkout that would bind a path the caller's capability does not cover for system/tree put is refused, and nothing is bound and head does not move. Control: the same checkout under put over the whole prefix succeeds"

func runRevisionPutPerPath(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowRevisionPutPerPath, func() CheckOutcome {
		prefix := revisionTestPrefix("w95")
		remote := string(client.RemotePeerID())
		abs := "/" + remote + "/" + prefix

		doc := func(c string) entity.Entity {
			raw, _ := ecf.Encode(map[string]string{"c": c})
			e, _ := entity.NewEntity("system/validate/w95-doc", cbor.RawMessage(raw))
			return e
		}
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
		put := func(path, c string) (hash.Hash, error) {
			e := doc(c)
			_, err := client.TreePut(ctx, prefix+path, e)
			return e.ContentHash, err
		}
		held := func(path string) hash.Hash {
			e, _, err := client.TreeGet(ctx, prefix+path)
			if err != nil {
				return hash.Hash{}
			}
			return e.ContentHash
		}
		head := func() hash.Hash {
			resp, err := client.RevisionExecute(ctx, "status", types.RevisionStatusParamsData{Prefix: prefix})
			if err != nil || resp.Status != 200 {
				return hash.Hash{}
			}
			var sd types.RevisionStatusData
			_, _ = decodeRevisionResult(resp, &sd)
			return sd.Head
		}

		pub1, err := put("pub", "pub v1")
		if err != nil {
			return FailCheck("seed v1: " + err.Error())
		}
		sec1, err := put("secret/x", "secret v1")
		if err != nil {
			return FailCheck("seed v1: " + err.Error())
		}
		v1, err := commit()
		if err != nil {
			return FailCheck("commit v1: " + err.Error())
		}
		pub2, _ := put("pub", "pub v2")
		sec2, _ := put("secret/x", "secret v2")
		v2, err := commit()
		if err != nil {
			return FailCheck("commit v2: " + err.Error())
		}

		checkoutUnder := func(putExclude []string) (uint, string, error) {
			capEnt, capSig, err := client.CreateDispatchCapabilityWithGrants([]types.GrantEntry{
				{
					Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
					Resources:  types.CapabilityScope{Include: []string{abs, abs + "*"}},
					Operations: types.CapabilityScope{Include: []string{"checkout"}},
				},
				{
					Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
					Resources:  types.CapabilityScope{Include: []string{abs, abs + "*"}},
					Operations: types.CapabilityScope{Include: []string{"get"}},
				},
				{
					Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
					Resources:  types.CapabilityScope{Include: []string{abs + "*"}, Exclude: putExclude},
					Operations: types.CapabilityScope{Include: []string{"put"}},
				},
			})
			if err != nil {
				return 0, "", err
			}
			params, err := types.RevisionCheckoutParamsData{Prefix: prefix, Version: v1}.ToEntity()
			if err != nil {
				return 0, "", err
			}
			env, _, err := client.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/revision", remote), "checkout",
				params, &types.ResourceTarget{Targets: []string{prefix}}, capEnt, capSig, nil)
			if err != nil {
				return 0, "", err
			}
			st, code, _, err := extractStatusAndCode(env)
			return st, code, err
		}

		st, code, err := checkoutUnder([]string{abs + "secret/*"})
		if err != nil {
			return FailCheck("checkout under the narrow put: " + err.Error())
		}
		gotPub, gotSec, gotHead := held("pub"), held("secret/x"), head()
		switch {
		case st >= 200 && st < 300:
			return FailCheck(fmt.Sprintf("W95 FAIL: checkout of v1 under put on the prefix except `secret/` answered %d; it binds `secret/x`, which the caller may not put (secret/x now v1: %v)", st, gotSec == sec1))
		case gotSec != sec2 || gotPub != pub2:
			return FailCheck(fmt.Sprintf("W95 FAIL: the refused checkout (%d %q) moved a binding: pub at v2 %v, secret/x at v2 %v — a denied path fails the whole operation, with no partial writes", st, code, gotPub == pub2, gotSec == sec2))
		case gotHead != v2:
			return FailCheck(fmt.Sprintf("W95 FAIL: the refused checkout (%d %q) moved head off v2", st, code))
		case st != 403:
			return FailCheck(fmt.Sprintf("W95 FAIL: the checkout answered %d %q; want 403", st, code))
		}

		cst, ccode, err := checkoutUnder(nil)
		if err != nil {
			return FailCheck("control checkout: " + err.Error())
		}
		if cst != 200 || held("pub") != pub1 || held("secret/x") != sec1 {
			return WarnCheck(fmt.Sprintf("W95 INCONCLUSIVE: the control checkout of v1 under put over the whole prefix answered %d %q (pub at v1 %v, secret/x at v1 %v); the 403 above cannot be told from a caller who could check out nothing", cst, ccode, held("pub") == pub1, held("secret/x") == sec1))
		}
		return PassCheck(fmt.Sprintf("checkout of v1 under put except `secret/` refused %d %q with nothing bound and head at v2; under put over the prefix it restores both paths", st, code))
	})
}

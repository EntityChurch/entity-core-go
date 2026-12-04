package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1 — proposal POST-0.8.3.31-A §5 (X-12),
// keystone G-K46-2. A mint at a caller's request is judged in the frame each
// grant was written in: canon(new, P) ⊆ canon(L, granter(L)), resources only
// (§5.5a surface 4). P is the peer under test, X a foreign granter, C the
// caller (C ≠ X). L is X→C under X's P-granted handshake token R, presented by
// C over C's own session — the wire path, not an in-process shortcut.
//
// Preconditions, stated rather than assumed: X and C are distinct fresh keys;
// each is named by a broad policy entry written first, so the policy ceiling
// (§6.2 request step 3, read locally) covers every ask and no arm measures it;
// the configure and register arms assert that nothing was written, and each
// has a positive control so a refusal is attributable to the frame.
//
// Reading both sides locally admits A, A′, B″, E and the H-drop arm and
// refuses B, B′ and the H-keep arm. Reading both in the caller's frame admits
// F. Only the frame-correct reading passes every arm.

const mintFrameRegisterPattern = "app/validate/mint-frame"

func mintFrameTreePut(include, exclude []string) types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: include, Exclude: exclude},
		Operations: types.CapabilityScope{Include: []string{"put"}},
	}
}

// mintFrameDispatch is the authority every leaf carries beside its tree grant
// so it can authorize the mint operation itself; it is never asked for.
func mintFrameDispatch() []types.GrantEntry {
	return []types.GrantEntry{
		{Handlers: types.CapabilityScope{Include: []string{"system/capability"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"request", "configure"}}},
		{Handlers: types.CapabilityScope{Include: []string{"system/handler"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"register", "unregister"}}},
		// The extension mints (§5's ROLE assign, IDENTITY configure and
		// CONTINUATION install variants, and ROLE define, cut E E-3):
		// dispatch authority only. None names system/tree or system/inbox,
		// so none can cover the bound under test.
		{Handlers: types.CapabilityScope{Include: []string{"system/role", "system/identity", "system/continuation"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"assign", "define", "configure", "install"}}},
	}
}

type mintFrameRig struct {
	admin, x, c *PeerClient
	x2kp        crypto.Keypair
	x2ID        entity.Entity
	P, X, X2    string
}

func (rig *mintFrameRig) close() {
	if rig.x != nil {
		rig.x.Close()
	}
	if rig.c != nil {
		rig.c.Close()
	}
}

func newMintFrameRig(ctx context.Context, admin *PeerClient) (*mintFrameRig, error) {
	broad := append([]types.GrantEntry{
		{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"put", "get"}}},
		{Handlers: types.CapabilityScope{Include: []string{"system/inbox"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"receive"}}},
	}, mintFrameDispatch()...)
	connect := func(note string) (*PeerClient, error) {
		kp, err := crypto.Generate()
		if err != nil {
			return nil, err
		}
		id, err := kp.IdentityEntity()
		if err != nil {
			return nil, err
		}
		if err := configurePolicy(ctx, admin, hex.EncodeToString(id.ContentHash.Bytes()), broad, nil, note); err != nil {
			return nil, fmt.Errorf("name %s with a broad entry: %w", note, err)
		}
		return connectAsKeypair(ctx, admin.addr, kp)
	}
	rig := &mintFrameRig{admin: admin, P: string(admin.RemotePeerID())}
	var err error
	if rig.x, err = connect("validate-peer AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1: the foreign granter X"); err != nil {
		return nil, err
	}
	if rig.c, err = connect("validate-peer AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1: the caller C"); err != nil {
		rig.close()
		return nil, err
	}
	if rig.x.IdentityEntity().ContentHash == rig.c.IdentityEntity().ContentHash {
		rig.close()
		return nil, fmt.Errorf("precondition: C must not be X")
	}
	rig.X = string(rig.x.Keypair().PeerID())
	if rig.x2kp, err = crypto.Generate(); err != nil {
		rig.close()
		return nil, err
	}
	if rig.x2ID, err = rig.x2kp.IdentityEntity(); err != nil {
		rig.close()
		return nil, err
	}
	rig.X2 = string(rig.x2kp.PeerID())
	return rig, nil
}

// link signs a capability granter→grantee under parent, expiring no later
// than the parent.
func mintFrameLink(granterKP crypto.Keypair, granterID entity.Entity, grantee hash.Hash, parent entity.Entity, grants []types.GrantEntry) (entity.Entity, entity.Entity, error) {
	pd, err := types.CapabilityTokenDataFromEntity(parent)
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	return createCapabilityToken(types.CapabilityTokenData{
		Grants:    grants,
		Granter:   types.SingleSigGranter(granterID.ContentHash),
		Grantee:   grantee,
		Parent:    &parent.ContentHash,
		CreatedAt: uint64(time.Now().UnixMilli()) - 1000,
		ExpiresAt: pd.ExpiresAt,
	}, granterKP, granterID)
}

// leaf is X→C carrying `tree` and the dispatch grants; mid, when set, is an
// X→X2 link and the leaf is X2→C under it (arm G).
type mintFrameChain struct {
	leaf, leafSig entity.Entity
	extra         map[hash.Hash]entity.Entity
}

func (rig *mintFrameRig) chain(tree types.GrantEntry, viaX2 *types.GrantEntry) (mintFrameChain, error) {
	grants := append([]types.GrantEntry{tree}, mintFrameDispatch()...)
	cID := rig.c.IdentityEntity().ContentHash
	r := rig.x.CapEntity()
	extra := map[hash.Hash]entity.Entity{r.ContentHash: r}
	for h, ent := range rig.x.AuthenticateIncluded() {
		extra[h] = entity.Entity{Type: ent.Type, Data: ent.Data, ContentHash: h}
	}
	xID := rig.x.IdentityEntity()
	extra[xID.ContentHash] = xID
	if viaX2 == nil {
		leaf, sig, err := mintFrameLink(rig.x.Keypair(), xID, cID, r, grants)
		return mintFrameChain{leaf: leaf, leafSig: sig, extra: extra}, err
	}
	mid, midSig, err := mintFrameLink(rig.x.Keypair(), xID, rig.x2ID.ContentHash, r, append([]types.GrantEntry{*viaX2}, mintFrameDispatch()...))
	if err != nil {
		return mintFrameChain{}, err
	}
	extra[mid.ContentHash], extra[midSig.ContentHash], extra[rig.x2ID.ContentHash] = mid, midSig, rig.x2ID
	leaf, sig, err := mintFrameLink(rig.x2kp, rig.x2ID, cID, mid, grants)
	return mintFrameChain{leaf: leaf, leafSig: sig, extra: extra}, err
}

// send presents ch.leaf as C's capability for op at P.
func (rig *mintFrameRig) send(ch mintFrameChain, handlerPath, op string, params entity.Entity, resource *types.ResourceTarget) (entity.Envelope, error) {
	raw, err := ecf.Encode(params)
	if err != nil {
		return entity.Envelope{}, err
	}
	cID := rig.c.IdentityEntity()
	exec, err := types.ExecuteData{
		RequestID:  rig.c.NextRequestID(),
		URI:        fmt.Sprintf("entity://%s/%s", rig.P, handlerPath),
		Operation:  op,
		Params:     cbor.RawMessage(raw),
		Author:     cID.ContentHash,
		Capability: ch.leaf.ContentHash,
		Resource:   resource,
	}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	execSig, err := signEntity(exec.ContentHash, rig.c.Keypair(), cID)
	if err != nil {
		return entity.Envelope{}, err
	}
	included := map[hash.Hash]entity.Entity{
		cID.ContentHash:        cID,
		ch.leaf.ContentHash:    ch.leaf,
		ch.leafSig.ContentHash: ch.leafSig,
		execSig.ContentHash:    execSig,
	}
	for h, e := range ch.extra {
		included[h] = e
	}
	resp, _, err := rig.c.SendRawEnvelope(entity.NewEnvelope(exec, included))
	return resp, err
}

// request asks P to mint `ask`; on 200 it returns the minted grants.
func (rig *mintFrameRig) request(ch mintFrameChain, ask types.GrantEntry) (uint, string, []types.GrantEntry, error) {
	params, err := types.CapabilityRequestData{Grants: []types.GrantEntry{ask}}.ToEntity()
	if err != nil {
		return 0, "", nil, err
	}
	env, err := rig.send(ch, "system/capability", "request", params, nil)
	if err != nil {
		return 0, "", nil, err
	}
	st, code, _, _ := extractStatusAndCode(env)
	if st != 200 {
		return st, code, nil, nil
	}
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return st, code, nil, err
	}
	var res entity.Entity
	if err := ecf.Decode(rd.Result, &res); err != nil {
		return st, code, nil, fmt.Errorf("decode result: %w", err)
	}
	var g types.CapabilityGrantData
	if err := ecf.Decode(res.Data, &g); err != nil {
		return st, code, nil, fmt.Errorf("decode grant: %w", err)
	}
	tok, ok := env.Included[g.Token]
	if !ok {
		return st, code, nil, fmt.Errorf("minted token %s not in response included", g.Token)
	}
	td, err := types.CapabilityTokenDataFromEntity(tok)
	if err != nil {
		return st, code, nil, err
	}
	if h, single := td.Granter.SingleHash(); !single || h != rig.admin.RemotePeerIdentityHash() {
		return st, code, nil, fmt.Errorf("the minted token's granter is not P")
	}
	return st, code, td.Grants, nil
}

// mintFrameAbsent reports whether nothing is bound at path. Only a 404 is
// absence: any other failure to read is an error, never a pass, so a refused
// mint is not scored "nothing written" by a read that did not happen.
func mintFrameAbsent(ctx context.Context, c *PeerClient, path string) (bool, error) {
	_, _, err := c.TreeGet(ctx, path)
	if err == nil {
		return false, nil
	}
	if strings.Contains(err.Error(), "tree get status 404") {
		return true, nil
	}
	return false, fmt.Errorf("could not read %s, so absence is not established: %w", path, err)
}

func runAuthzMintFrame(ctx context.Context, admin *PeerClient, r *CheckRunner) {
	r.Declare("authz_mint_foreign_granter_subset_request", "V7 §5.5a/§6.2 (proposal POST-0.8.3.31-A §1, X-12; AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1): a request mint reads the ask in P's frame and the presented capability in its granter's — arms A–H")
	r.Declare("authz_mint_foreign_granter_subset_configure", "V7 §5.5a/§6.2 (proposal POST-0.8.3.31-A §1, X-12; AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1): configure — an entry outside the presented capability, read in its granter's frame, is 403 and nothing is written")
	r.Declare("authz_mint_foreign_granter_subset_register", "V7 §5.5a/§6.2 (proposal POST-0.8.3.31-A §1, X-12; AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1): register — a handler grant outside the presented capability, read in its granter's frame, is 403 and nothing is written")

	var rig *mintFrameRig
	defer func() {
		if rig != nil {
			rig.close()
		}
	}()
	r.Run("authz_mint_foreign_granter_subset_request", func() CheckOutcome {
		var err error
		if rig, err = newMintFrameRig(ctx, admin); err != nil {
			return FailCheck("the rig could not be built, so no arm ran (a FAIL, not a SKIP: every arm needs it): " + err.Error())
		}
		P, X, X2 := rig.P, rig.X, rig.X2
		inc := func(s ...string) []string { return s }
		mid := mintFrameTreePut(inc("/*/data/*"), nil)
		type arm struct {
			name string
			leaf types.GrantEntry
			via  *types.GrantEntry
			ask  types.GrantEntry
			want uint
		}
		var failed []string
		for _, a := range []arm{
			{"A", mintFrameTreePut(inc("data/*"), nil), nil, mintFrameTreePut(inc("data/*"), nil), 403},
			{"A′", mintFrameTreePut(inc("data/*"), nil), nil, mintFrameTreePut(inc("/"+P+"/data/*"), nil), 403},
			{"B", mintFrameTreePut(inc("data/*"), nil), nil, mintFrameTreePut(inc("/"+X+"/data/sub/*"), nil), 200},
			{"B′", mintFrameTreePut(inc("data/*"), nil), nil, mintFrameTreePut(inc("/"+X+"/data/*"), nil), 200},
			{"B″", mintFrameTreePut(inc("data/*"), nil), nil, mintFrameTreePut(inc("data/sub/*"), nil), 403},
			{"C", mintFrameTreePut(inc("/"+P+"/data/*"), nil), nil, mintFrameTreePut(inc("data/*"), nil), 200},
			{"E", mintFrameTreePut(inc("*"), nil), nil, mintFrameTreePut(inc("*"), nil), 403},
			{"F", mintFrameTreePut(inc("/"+X+"/data/*"), nil), nil, mintFrameTreePut(inc("data/*"), nil), 403},
			{"G", mintFrameTreePut(inc("data/*"), nil), &mid, mintFrameTreePut(inc("/"+X+"/data/*"), nil), 403},
			{"G control", mintFrameTreePut(inc("data/*"), nil), &mid, mintFrameTreePut(inc("/"+X2+"/data/*"), nil), 200},
			{"H drop", mintFrameTreePut(inc("/*/*"), inc("data/*")), nil, mintFrameTreePut(inc("/*/*"), inc("/"+P+"/data/*")), 403},
			{"H keep", mintFrameTreePut(inc("/*/*"), inc("data/*")), nil, mintFrameTreePut(inc("/*/*"), inc("/"+X+"/data/*")), 200},
		} {
			ch, err := rig.chain(a.leaf, a.via)
			if err != nil {
				return FailCheck(fmt.Sprintf("arm %s: build the chain: %v", a.name, err))
			}
			st, code, minted, err := rig.request(ch, a.ask)
			switch {
			case err != nil:
				failed = append(failed, fmt.Sprintf("%s: %v", a.name, err))
			case st != a.want:
				failed = append(failed, fmt.Sprintf("%s: %d %q, want %d", a.name, st, code, a.want))
			case a.want == 403 && code != "scope_exceeds_authority":
				failed = append(failed, fmt.Sprintf("%s: 403 %q, want scope_exceeds_authority", a.name, code))
			case a.want == 200 && !reflect.DeepEqual(minted, []types.GrantEntry{a.ask}):
				failed = append(failed, fmt.Sprintf("%s: minted %+v, want exactly the ask", a.name, minted))
			}
		}
		// D: a P-rooted capability reads in P's frame — C's own handshake token.
		if st, code, _, err := requestOwnCap(ctx, rig.c, []types.GrantEntry{mintFrameTreePut(inc("data/*"), nil)}, nil); err != nil || st != 200 {
			failed = append(failed, fmt.Sprintf("D (P-rooted): %d %q %v, want 200", st, code, err))
		}
		if len(failed) > 0 {
			return FailCheck(fmt.Sprintf("%d of 13 arms wrong: %v", len(failed), failed))
		}
		return PassCheck("13 of 13 arms: A, A′, B″, E, F, G, H-drop refused 403 scope_exceeds_authority; B, B′, C, D, G-control, H-keep minted exactly the ask")
	})

	r.Run("authz_mint_foreign_granter_subset_configure", func() CheckOutcome {
		if rig == nil {
			return FailCheck("the rig was not built (see the request row)")
		}
		ch, err := rig.chain(mintFrameTreePut([]string{"data/*"}, nil), nil)
		if err != nil {
			return FailCheck("build the chain: " + err.Error())
		}
		configure := func(grant types.GrantEntry) (uint, string, string, error) {
			kp, err := crypto.Generate()
			if err != nil {
				return 0, "", "", err
			}
			id, _ := kp.IdentityEntity()
			pattern := hex.EncodeToString(id.ContentHash.Bytes())
			params, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: []types.GrantEntry{grant}, Notes: "validate-peer AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1"}.ToEntity()
			if err != nil {
				return 0, "", "", err
			}
			path := "system/capability/policy/" + pattern
			env, err := rig.send(ch, "system/capability", "configure", params, &types.ResourceTarget{Targets: []string{path}})
			if err != nil {
				return 0, "", "", err
			}
			st, code, _, _ := extractStatusAndCode(env)
			return st, code, path, nil
		}
		if st, code, _, err := configure(mintFrameTreePut([]string{"/" + rig.X + "/data/*"}, nil)); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("positive control: an entry inside the presented capability (/%s/data/*) answered %d %q (%v), so a refusal below is not attributable to the frame", rig.X, st, code, err))
		}
		st, code, path, err := configure(mintFrameTreePut([]string{"data/*"}, nil))
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		if st != 403 || code != "scope_exceeds_authority" {
			return FailCheck(fmt.Sprintf("an entry granting data/* (= /%s/data/*) under X's leaf data/* (= /%s/data/*) answered %d %q, want 403 scope_exceeds_authority — an over-wide entry is re-minted as a bearer token at every later handshake (E6)", rig.P, rig.X, st, code))
		}
		if absent, aerr := mintFrameAbsent(ctx, rig.admin, path); aerr != nil {
			return FailCheck(aerr.Error())
		} else if !absent {
			return FailCheck("the refused configure wrote the entry anyway at " + path)
		}
		return PassCheck("inside → 200; data/* under a foreign leaf's data/* → 403 scope_exceeds_authority and nothing written")
	})

	r.Run("authz_mint_foreign_granter_subset_register", func() CheckOutcome {
		if rig == nil {
			return FailCheck("the rig was not built (see the request row)")
		}
		ch, err := rig.chain(mintFrameTreePut([]string{"data/*"}, nil), nil)
		if err != nil {
			return FailCheck("build the chain: " + err.Error())
		}
		register := func(pattern string, scope types.GrantEntry) (uint, string, error) {
			req, err := types.RegisterRequestData{
				Manifest: types.HandlerManifestData{
					Pattern: pattern, Name: pattern, ExpressionPath: pattern + "/expr",
					Operations: map[string]types.HandlerOperationSpec{"compute": {InputType: "primitive/any", OutputType: "primitive/any"}},
				},
				RequestedScope: []types.GrantEntry{scope},
			}.ToEntity()
			if err != nil {
				return 0, "", err
			}
			env, err := rig.send(ch, "system/handler", "register", req, &types.ResourceTarget{Targets: []string{"system/handler/" + pattern}})
			if err != nil {
				return 0, "", err
			}
			st, code, _, _ := extractStatusAndCode(env)
			return st, code, nil
		}
		ctl, neg := mintFrameRegisterPattern+"/control", mintFrameRegisterPattern+"/refused"
		_ = unregisterHandler(ctx, rig.admin, rig.P, ctl)
		_ = unregisterHandler(ctx, rig.admin, rig.P, neg)
		st, code, err := register(ctl, mintFrameTreePut([]string{"/" + rig.X + "/data/*"}, nil))
		_ = unregisterHandler(ctx, rig.admin, rig.P, ctl)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("positive control: a register whose grant is inside the presented capability answered %d %q (%v), so a refusal below is not attributable to the frame", st, code, err))
		}
		st, code, err = register(neg, mintFrameTreePut([]string{"data/*"}, nil))
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		if st != 403 || code != "scope_exceeds_authority" {
			_ = unregisterHandler(ctx, rig.admin, rig.P, neg)
			return FailCheck(fmt.Sprintf("a handler grant data/* (= /%s/data/*) under X's leaf data/* answered %d %q, want 403 scope_exceeds_authority", rig.P, st, code))
		}
		for _, p := range []string{"system/handler/" + neg, "system/capability/grants/" + neg} {
			if absent, aerr := mintFrameAbsent(ctx, rig.admin, p); aerr != nil {
				return FailCheck(aerr.Error())
			} else if !absent {
				return FailCheck("the refused register wrote " + p)
			}
		}
		return PassCheck("inside → 200; data/* under a foreign leaf's data/* → 403 scope_exceeds_authority, no handler and no grant written")
	})

	runAuthzMintFrameExt(ctx, admin, func() *mintFrameRig { return rig }, r)
}

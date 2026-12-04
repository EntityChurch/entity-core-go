package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/identity"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
	"go.entitychurch.org/entity-core-go/ext/role"
	rolesdk "go.entitychurch.org/entity-core-go/ext/role/sdk"
)

// The three extension variants proposal POST-0.8.3.31-A §5 names for
// AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1 beside `configure` and `register`:
// ROLE assign, IDENTITY `configure`, and CONTINUATION install's `deliver_to`;
// and ROLE define, whose RL2 refusal EXTENSION-ROLE 2.6 §9.6 gives the same
// code (cut E, E-3).
// Each reuses the request row's rig — X→C presented by C over C's own
// session — and each has a positive control, so a refusal is attributable to
// the frame and not to anything else in the request.

// runAuthzMintFrameExt runs the three variants. Each routes through an
// extension's handler, so under --profile core it skips (core §9.0,
// extensionCarveOut); otherwise rig is nil when the request row could not
// build it, and every row then FAILs, never SKIPs.
func runAuthzMintFrameExt(ctx context.Context, admin *PeerClient, rig func() *mintFrameRig, r *CheckRunner) {
	r.Declare("authz_mint_foreign_granter_subset_role_assign", "V7 §5.5a/§6.2 (proposal POST-0.8.3.31-A §1, X-12; AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1): ROLE assign — a role grant outside the presented capability, read in its granter's frame, is 403 and nothing is assigned")
	r.Declare("authz_mint_foreign_granter_subset_role_define", "EXTENSION-ROLE 2.6 §9.6 (V7 §5.5a surface 4; cut E E-3): ROLE define — role grants outside the presented capability, read in their granter's frame, is 403 scope_exceeds_authority and no definition is written")
	r.Declare("authz_mint_foreign_granter_subset_identity_configure", "V7 §5.5a/§6.2 (proposal POST-0.8.3.31-A §1, X-12; AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1): IDENTITY configure — controller_grants outside the presented capability, read in its granter's frame, is 403 and peer_config is not written")
	r.Declare("authz_mint_foreign_granter_subset_continuation_deliver_to", "V7 §5.5a/§6.2 (proposal POST-0.8.3.31-A §1, X-12; AUTHZ-MINT-FOREIGN-GRANTER-SUBSET-1): CONTINUATION install — a deliver_to outside the presented capability, read in its granter's frame, is 403 and nothing is installed")

	r.Run("authz_mint_foreign_granter_subset_role_assign", func() CheckOutcome {
		if o, ok := extensionCarveOut(admin, "EXTENSION-ROLE (system/role)"); ok {
			return o
		}
		rg := rig()
		if rg == nil {
			return FailCheck("the rig was not built (see the request row)")
		}
		return mintFrameRoleAssign(ctx, rg)
	})
	r.Run("authz_mint_foreign_granter_subset_role_define", func() CheckOutcome {
		if o, ok := extensionCarveOut(admin, "EXTENSION-ROLE (system/role)"); ok {
			return o
		}
		rg := rig()
		if rg == nil {
			return FailCheck("the rig was not built (see the request row)")
		}
		return mintFrameRoleDefine(ctx, rg)
	})
	r.Run("authz_mint_foreign_granter_subset_identity_configure", func() CheckOutcome {
		if o, ok := extensionCarveOut(admin, "EXTENSION-IDENTITY (system/identity)"); ok {
			return o
		}
		rg := rig()
		if rg == nil {
			return FailCheck("the rig was not built (see the request row)")
		}
		return mintFrameIdentityConfigure(ctx, rg)
	})
	r.Run("authz_mint_foreign_granter_subset_continuation_deliver_to", func() CheckOutcome {
		if o, ok := extensionCarveOut(admin, "EXTENSION-CONTINUATION (system/continuation)"); ok {
			return o
		}
		rg := rig()
		if rg == nil {
			return FailCheck("the rig was not built (see the request row)")
		}
		return mintFrameContinuationDeliverTo(ctx, rg)
	})
}

func mintFrameStatus(env entity.Envelope, err error) (uint, string, error) {
	if err != nil {
		return 0, "", err
	}
	st, code, _, _ := extractStatusAndCode(env)
	return st, code, nil
}

// ROLE assign (EXTENSION-ROLE §4.3 step 5, E7). The role's grants are P's —
// what P will sign — and read in P's frame; the caller's capability reads in
// X's. The control role grants /{X}/data/*, inside L; the refused role grants
// data/* (= /{P}/data/*). The refusal is a mint at a caller's request, so it
// is core §6.2 rule 1's 403 scope_exceeds_authority (POST-0.8.3.31-A DRAFT 3
// E7, ruled 2026-11-09); until cut D EXTENSION-ROLE's RL2 code
// assigner_authority_insufficient was asked for.
func mintFrameRoleAssign(ctx context.Context, rig *mintFrameRig) CheckOutcome {
	ch, err := rig.chain(mintFrameTreePut([]string{"data/*"}, nil), nil)
	if err != nil {
		return FailCheck("build the chain: " + err.Error())
	}
	roleCtx := fmt.Sprintf("validate/mint-frame/%d", time.Now().UnixNano())
	sdk := rolesdk.NewClient(rig.admin)
	for name, res := range map[string]string{"control": "/" + rig.X + "/data/*", "refused": "data/*"} {
		if st, _, err := sdk.Define(ctx, roleCtx, name, []types.GrantEntry{mintFrameTreePut([]string{res}, nil)}, nil); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("the rig could not define role %q (%s) at P: %d %v", name, res, st, err))
		}
	}
	kp, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	assignee, err := kp.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	assign := func(name string) (uint, string, error) {
		params, err := types.RoleAssignRequestData{Role: name}.ToEntity()
		if err != nil {
			return 0, "", err
		}
		path := role.AssignmentPath(roleCtx, assignee.ContentHash, name)
		return mintFrameStatus(rig.send(ch, "system/role", "assign", params, &types.ResourceTarget{Targets: []string{path}}))
	}
	st, code, err := assign("control")
	_, _, _ = sdk.Unassign(ctx, roleCtx, assignee.ContentHash, "control")
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("positive control: a role granting /%s/data/* (inside the presented capability) answered %d %q (%v), so a refusal below is not attributable to the frame", rig.X, st, code, err))
	}
	st, code, err = assign("refused")
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st != 403 || code != "scope_exceeds_authority" {
		_, _, _ = sdk.Unassign(ctx, roleCtx, assignee.ContentHash, "refused")
		return FailCheck(fmt.Sprintf("a role granting data/* (= /%s/data/*) assigned under X's leaf data/* (= /%s/data/*) answered %d %q, want 403 scope_exceeds_authority (EXTENSION-ROLE §4.3 step 5; core §6.2 rule 1, DRAFT 3 E7)", rig.P, rig.X, st, code))
	}
	for _, p := range []string{role.AssignmentPath(roleCtx, assignee.ContentHash, "refused"), role.DerivedTokenLinkPath(roleCtx, assignee.ContentHash, "refused")} {
		if absent, aerr := mintFrameAbsent(ctx, rig.admin, p); aerr != nil {
			return FailCheck(aerr.Error())
		} else if !absent {
			return FailCheck("the refused assign wrote " + p)
		}
	}
	return PassCheck("role /{X}/data/* → 200; role data/* under a foreign leaf's data/* → 403 scope_exceeds_authority, no assignment and no derived token written")
}

// ROLE define (EXTENSION-ROLE 2.6 §9.6): RL2 at definition-write time. The
// role's grants read in P's frame, the caller's capability in X's — the same
// two resources as the assign arm, sent over X→C's chain rather than by the
// admin. Until cut E go answered 403 definer_authority_insufficient here, and
// only assign's code was driven.
func mintFrameRoleDefine(ctx context.Context, rig *mintFrameRig) CheckOutcome {
	ch, err := rig.chain(mintFrameTreePut([]string{"data/*"}, nil), nil)
	if err != nil {
		return FailCheck("build the chain: " + err.Error())
	}
	roleCtx := fmt.Sprintf("validate/mint-frame-define/%d", time.Now().UnixNano())
	define := func(name, res string) (uint, string, error) {
		params, err := types.RoleDefineRequestData{Grants: []types.GrantEntry{mintFrameTreePut([]string{res}, nil)}}.ToEntity()
		if err != nil {
			return 0, "", err
		}
		path := role.RoleDefinitionPath(roleCtx, name)
		return mintFrameStatus(rig.send(ch, "system/role", "define", params, &types.ResourceTarget{Targets: []string{path}}))
	}
	st, code, err := define("control", "/"+rig.X+"/data/*")
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("positive control: a define granting /%s/data/* (inside the presented capability) answered %d %q (%v), so a refusal below is not attributable to the frame", rig.X, st, code, err))
	}
	st, code, err = define("refused", "data/*")
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st != 403 || code != "scope_exceeds_authority" {
		return FailCheck(fmt.Sprintf("a define granting data/* (= /%s/data/*) under X's leaf data/* (= /%s/data/*) answered %d %q, want 403 scope_exceeds_authority (EXTENSION-ROLE 2.6 §9.6)", rig.P, rig.X, st, code))
	}
	if absent, aerr := mintFrameAbsent(ctx, rig.admin, role.RoleDefinitionPath(roleCtx, "refused")); aerr != nil {
		return FailCheck(aerr.Error())
	} else if !absent {
		return FailCheck("the refused define wrote " + role.RoleDefinitionPath(roleCtx, "refused"))
	}
	return PassCheck("define /{X}/data/* → 200; define data/* under a foreign leaf's data/* → 403 scope_exceeds_authority, no definition written")
}

// IDENTITY configure (§6.0a phase 3). Phase 1 refuses a quorum that does not
// exist (404 quorum_not_found) before the bound runs, so the rig names a real
// quorum at P — one founder, no controller cert, so phase 4 mints nothing and
// the only write is peer_config.
//
// A caller-requested configure overwrites P's peer_config, and other rows on
// the same peer read it. So the refused arm runs first, against the record as
// it stood after the rig's create_quorum; the control runs second; and the record is put back as it was —
// removed if there was none. A record that cannot be put back is a FAIL.
func mintFrameIdentityConfigure(ctx context.Context, rig *mintFrameRig) CheckOutcome {
	ch, err := rig.chain(mintFrameTreePut([]string{"data/*"}, nil), nil)
	if err != nil {
		return FailCheck("build the chain: " + err.Error())
	}
	path := identity.PeerConfigPath
	read := func() (entity.Entity, bool, error) {
		absent, err := mintFrameAbsent(ctx, rig.admin, path)
		if err != nil || absent {
			return entity.Entity{}, false, err
		}
		got, _, err := rig.admin.TreeGet(ctx, path)
		if err != nil {
			return entity.Entity{}, false, err
		}
		// Re-derive the hash from {type, data}: what is compared is the
		// record's content, not a field the response carried.
		ent, err := entity.NewEntity(got.Type, got.Data)
		return ent, err == nil, err
	}
	before, had, err := read()
	if err != nil {
		return FailCheck("read peer_config before the row: " + err.Error())
	}
	restore := func() error {
		if had {
			if _, err := rig.admin.TreePut(ctx, path, before); err != nil {
				return fmt.Errorf("put peer_config back: %w", err)
			}
		} else if st, err := rig.admin.TreeRemove(ctx, path); err != nil || st != 200 {
			return fmt.Errorf("remove the control's peer_config: %d %v", st, err)
		}
		now, has, err := read()
		if err != nil {
			return err
		}
		if has != had || now.ContentHash != before.ContentHash {
			return fmt.Errorf("peer_config is not what it was before the row")
		}
		return nil
	}

	founders, err := makeNAuxSigners(1)
	if err != nil {
		return FailCheck(err.Error())
	}
	if _, err := rig.admin.TreePut(ctx, fmt.Sprintf("%s/quorum/%d/founder", mintFrameRegisterPattern, time.Now().UnixNano()), founders[0].identity); err != nil {
		return FailCheck("the rig could not stage the quorum's founder at P: " + err.Error())
	}
	st, q, err := identitysdk.NewClient(rig.admin).CreateQuorum(ctx, []hash.Hash{founders[0].identity.ContentHash}, 1, "validate-mint-frame")
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("the rig could not create a quorum at P (%d %v); without one phase 1 answers 404 quorum_not_found before the bound runs", st, err))
	}
	// What the refused configure must leave untouched is the record as it
	// stands after the rig's own create_quorum, not before it (py
	// A-PY-07b-4): a seat that still seeds peer_config there (repair set §7.8
	// removes the seed; cut D) would otherwise read as the configure's write.
	// The restore still puts back the record from before the row.
	staged, hasStaged, err := read()
	if err != nil {
		rerr := restore()
		return FailCheck(fmt.Sprintf("read peer_config after the rig's create_quorum: %v; restore: %v", err, rerr))
	}
	configure := func(res string) (uint, string, error) {
		params, err := types.IdentityConfigureRequestData{TrustsQuorum: q.QuorumID, ControllerGrants: []types.GrantEntry{mintFrameTreePut([]string{res}, nil)}}.ToEntity()
		if err != nil {
			return 0, "", err
		}
		return mintFrameStatus(rig.send(ch, "system/identity", "configure", params, &types.ResourceTarget{Targets: []string{path}}))
	}

	st, code, err := configure("data/*")
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st != 403 || code != "scope_exceeds_authority" {
		rerr := restore()
		return FailCheck(fmt.Sprintf("controller_grants data/* (= /%s/data/*) under X's leaf data/* (= /%s/data/*), naming a quorum that exists, answered %d %q, want 403 scope_exceeds_authority (IDENTITY §6.0a phase 3); restore: %v", rig.P, rig.X, st, code, rerr))
	}
	now, has, err := read()
	if err != nil {
		return FailCheck("read peer_config after the refusal: " + err.Error())
	}
	if has != hasStaged || now.ContentHash != staged.ContentHash {
		rerr := restore()
		return FailCheck(fmt.Sprintf("the refused configure rewrote peer_config; restore: %v", rerr))
	}

	st, code, err = configure("/" + rig.X + "/data/*")
	rerr := restore()
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("positive control: controller_grants /%s/data/* (inside the presented capability) answered %d %q (%v), so the refusal above is not attributable to the frame; restore: %v", rig.X, st, code, err, rerr))
	}
	if rerr != nil {
		return FailCheck("the control's peer_config could not be put back, and later rows read it: " + rerr.Error())
	}
	return PassCheck(fmt.Sprintf("controller_grants data/* under a foreign leaf's data/* → 403 scope_exceeds_authority and peer_config untouched; /{X}/data/* → 200; peer_config put back (had one: %v)", had))
}

// CONTINUATION install's deliver_to (§3.6a v1.27). The deliver_token this
// peer will mint names one path in its own inbox, so the ask is always
// /{P}/…: the control presents a leaf naming that path absolutely (arm C),
// the refused arm the same leaf peer-relative (arm A, = /{X}/…). Nothing else
// in the two requests differs. The continuation's target is X's, so install
// verifies no local dispatch chain (that is the advance's, at X).
func mintFrameContinuationDeliverTo(ctx context.Context, rig *mintFrameRig) CheckOutcome {
	stamp := time.Now().UnixNano()
	inbox := fmt.Sprintf("system/inbox/validate-mint-frame/%d", stamp)
	inboxGrant := func(res string) types.GrantEntry {
		return types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
			Resources:  types.CapabilityScope{Include: []string{res}},
			Operations: types.CapabilityScope{Include: []string{"receive"}},
		}
	}
	// C's own dispatch_capability: C is its granter, which is what install's
	// in-chain check asks of the writer.
	cID := rig.c.IdentityEntity()
	dcap, dsig, err := createCapabilityToken(types.CapabilityTokenData{
		Grants:    []types.GrantEntry{mintFrameTreePut([]string{"/" + rig.X + "/data/*"}, nil)},
		Granter:   types.SingleSigGranter(cID.ContentHash),
		Grantee:   cID.ContentHash,
		CreatedAt: uint64(time.Now().UnixMilli()) - 1000,
	}, rig.c.Keypair(), cID)
	if err != nil {
		return FailCheck("the rig could not mint C's dispatch_capability: " + err.Error())
	}
	install := func(leafRes, installPath string) (uint, string, error) {
		ch, err := rig.chain(inboxGrant(leafRes), nil)
		if err != nil {
			return 0, "", err
		}
		extra := make(map[hash.Hash]entity.Entity, len(ch.extra)+2)
		for h, e := range ch.extra {
			extra[h] = e
		}
		extra[dcap.ContentHash], extra[dsig.ContentHash] = dcap, dsig
		ch.extra = extra
		cont, err := types.ContinuationData{
			Target:             "entity://" + rig.X + "/system/tree",
			Operation:          "put",
			DeliverTo:          &types.DeliverySpec{URI: "entity://" + rig.P + "/" + inbox + "/result", Operation: "receive"},
			DispatchCapability: dcap.ContentHash,
		}.ToEntity()
		if err != nil {
			return 0, "", err
		}
		return mintFrameStatus(rig.send(ch, "system/continuation", "install", cont, &types.ResourceTarget{Targets: []string{installPath}}))
	}
	refusedPath := fmt.Sprintf("%s/continuation/%d/refused", mintFrameRegisterPattern, stamp)
	controlPath := fmt.Sprintf("%s/continuation/%d/control", mintFrameRegisterPattern, stamp)

	st, code, err := install(inbox+"/*", refusedPath)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st != 403 || code != "scope_exceeds_authority" {
		_, _ = rig.admin.TreeRemove(ctx, refusedPath)
		return FailCheck(fmt.Sprintf("a deliver_to into /%s/%s/result under X's leaf %s/* (= /%s/%s/*) answered %d %q, want 403 scope_exceeds_authority (EXTENSION-CONTINUATION §3.6a)", rig.P, inbox, inbox, rig.X, inbox, st, code))
	}
	if absent, aerr := mintFrameAbsent(ctx, rig.admin, refusedPath); aerr != nil {
		return FailCheck(aerr.Error())
	} else if !absent {
		return FailCheck("the refused install bound a continuation at " + refusedPath)
	}
	st, code, err = install("/"+rig.P+"/"+inbox+"/*", controlPath)
	if st == 200 {
		if rs, rerr := rig.admin.TreeRemove(ctx, controlPath); rerr != nil || rs != 200 {
			return FailCheck(fmt.Sprintf("the control's continuation at %s could not be removed: %d %v", controlPath, rs, rerr))
		}
	}
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("positive control: the same install under X's leaf /%s/%s/* (inside, read in any frame) answered %d %q (%v), so the refusal above is not attributable to the frame", rig.P, inbox, st, code, err))
	}
	return PassCheck("deliver_to into P's inbox under a foreign leaf's peer-relative " + "inbox pattern → 403 scope_exceeds_authority and nothing installed; the same leaf naming P → 200")
}

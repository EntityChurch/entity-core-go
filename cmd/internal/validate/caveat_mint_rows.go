package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core PROPOSAL-POST-0.8.4-N DRAFT 1 §6: a mint at a caller's request is
// judged as a delegation from the presented leaf (ENTITY-CORE-PROTOCOL §6.2
// rule 4, §5.7 mint_caveats). Each row runs on a fresh key F named by a broad
// policy entry the harness writes, so F's handshake root covers request,
// configure and tree:get, and the entry is the ceiling of every ask. F
// delegates the links beneath its root with its own key (the rows' chains are
// F's, granter = grantee = F), so a refusal names a caveat and nothing else.
// CAVEAT-MINT-3 and -5b are where an off-by-one in the depth arithmetic shows
// (Am. 4 13.1: -5 expects 0, where a saturating D_j − (j + 2) also lands).
// CAVEAT-MINT-7 and -8 are Amendment 1's (section 10.6): a denying chain yields
// depth 0 at a handshake (section 10.4), and the ttl clamp binds what is held
// (section 10.3).
const (
	caveatMintRef = "core PROPOSAL-POST-0.8.4-N DRAFT 1 N1 (ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats)"

	rowCaveatMint1  = "caveat_mint_request_under_no_delegation_refused"
	rowCaveatMint2  = "caveat_mint_configure_under_no_delegation_refused"
	rowCaveatMint3  = "caveat_mint_request_carries_the_depth_that_remains"
	rowCaveatMint4  = "caveat_mint_request_lifetime_within_the_ttl"
	rowCaveatMint5  = "caveat_mint_request_depth_from_an_ancestor"
	rowCaveatMint5b = "caveat_mint_request_depth_from_an_ancestor_above_the_floor"
	rowCaveatMint6  = "caveat_mint_handshake_under_a_configured_entry_carries_its_depth"
	rowCaveatMint7  = "caveat_mint_handshake_under_a_denying_chain_carries_depth_zero"
	rowCaveatMint8  = "caveat_mint_ttl_clamp_binds_what_is_held_never_the_entry"

	// Each declaration is one literal, so the conformance register reads it.
	refCaveatMint1  = "core PROPOSAL-POST-0.8.4-N DRAFT 1, its row CAVEAT-MINT-1 (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats) — a request presenting a leaf delegated from the handshake root and carrying delegation_caveats {no_delegation: true} is 403 capability_denied and writes no issuance record, even though the leaf covers system/capability:request and the ask is within it: that antecedent is established by the control arm, the same leaf without delegation_caveats, which mints (200)"
	refCaveatMint2  = "core PROPOSAL-POST-0.8.4-N DRAFT 1, its row CAVEAT-MINT-2 (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats) — configure for another peer X, presenting a leaf carrying {no_delegation: true} whose grants cover the entry, is 403 capability_denied and writes nothing at system/capability/policy/{X}, even though the leaf covers configure on that path: the control arm establishes it, the same leaf without delegation_caveats writes the entry (200). Not applicable where the deployment grants no policy covering configure"
	refCaveatMint3  = "core PROPOSAL-POST-0.8.4-N DRAFT 1, its row CAVEAT-MINT-3 (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats) — a request under a leaf carrying {max_delegation_depth: 2} mints a token carrying max_delegation_depth 1: a child delegated from the token is admitted and a grandchild is 403 capability_denied; under {max_delegation_depth: 1} the token carries 0 and its first child is 403 capability_denied"
	refCaveatMint4  = "core PROPOSAL-POST-0.8.4-N DRAFT 1, its row CAVEAT-MINT-4 (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats) — a request with ttl_ms 3600000 under a leaf carrying {max_delegation_ttl: 60000} and expiring a day out answers 200 (clamped, never refused), its token's expires_at exactly created_at + 60000 and carrying no max_delegation_ttl; control: the leaf without caveats gives exactly created_at + 3600000 and no delegation_caveats"
	refCaveatMint5  = "core PROPOSAL-POST-0.8.4-N DRAFT 1, its row CAVEAT-MINT-5 (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats) — a three-link chain (the handshake root, a link carrying {max_delegation_depth: 2}, a caveat-free leaf beneath it): request mints a token carrying max_delegation_depth 0 (2 − 2); with that link at {max_delegation_depth: 1} the presented chain is admitted (a tree:get under it answers 200) and the mint is 403 capability_denied"
	refCaveatMint5b = "core PROPOSAL-POST-0.8.4-N Am. 4 13.1, its row CAVEAT-MINT-5b (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats) — as CAVEAT-MINT-5, the link two hops above the mint carrying {max_delegation_depth: 3}: request answers 200 and its token carries max_delegation_depth 1 (3 − 2), which D_j − j (2) and D_j − (j + 2) (0) both miss with no floor in the way; control as CAVEAT-MINT-5: that link at {max_delegation_depth: 1}, the chain admitted, the mint 403 capability_denied"
	refCaveatMint6  = "core PROPOSAL-POST-0.8.4-N DRAFT 1, its row CAVEAT-MINT-6 (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats, §4.4) — configure for X under a leaf carrying {max_delegation_depth: 2} succeeds and X's next handshake token carries max_delegation_depth 1, the entry holding no member it did not hold before; control: under {no_delegation: true}, configure for X with grants: [] (the withdrawal form) answers 200 and is written. Not applicable where the deployment grants no policy covering configure"
	refCaveatMint7  = "core PROPOSAL-POST-0.8.4-N Am. 1 section 10.6, its row CAVEAT-MINT-7 (section 10.4; ENTITY-CORE-PROTOCOL §4.4, §6.2 Mints at a caller's request rule 4) — configure for X with grants: [] under a leaf carrying {no_delegation: true} answers 200 (an empty mint passes nothing on), and X's next handshake token carries max_delegation_depth 0 and the floor's grants: a chain that denies outright is stricter than one with no hops left, so what it yields is no more delegable; the handshake is not a mint at a caller's request and does not refuse. Control: a handshake with no entry for the identity carries no delegation_caveats. Not applicable where the deployment grants no policy covering configure"
	refCaveatMint8  = "core PROPOSAL-POST-0.8.4-N Am. 1 section 10.6, its row CAVEAT-MINT-8 (section 10.3; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §4.4) — under a leaf carrying {max_delegation_ttl: 60000} and expiring a day out: ① register of a handler whose grant scope the leaf covers stores a grant whose expires_at is no later than its created_at + 60000; ② configure for X writes an entry whose expires_at is not clamped to 60000, and X's next handshake token expires no later than its own created_at + 60000. The clamp binds what is held — a token, a handler's grant — never a policy entry, which no one holds. Control: the leaf without caveats clamps neither. Not applicable where the deployment grants no policy covering configure and register"
)

func declareCaveatMintRows(r *CheckRunner) {
	r.Declare(rowCaveatMint1, refCaveatMint1)
	r.Declare(rowCaveatMint2, refCaveatMint2)
	r.Declare(rowCaveatMint3, refCaveatMint3)
	r.Declare(rowCaveatMint4, refCaveatMint4)
	r.Declare(rowCaveatMint5, refCaveatMint5)
	r.Declare(rowCaveatMint5b, refCaveatMint5b)
	r.Declare(rowCaveatMint6, refCaveatMint6)
	r.Declare(rowCaveatMint7, refCaveatMint7)
	r.Declare(rowCaveatMint8, refCaveatMint8)
	r.Declare(rowCaveatMint9, refCaveatMint9)
	r.Declare(rowCaveatMint10, refCaveatMint10)
	r.Declare(rowCaveatMintRegister, refCaveatMintRegister)
	r.Declare(rowCaveatMintTTLOverflow, refCaveatMintTTLOverflow)
	r.Declare(rowRoleChainDeny1, refRoleChainDeny1)
}

func runCaveatMintRows(ctx context.Context, r *CheckRunner, admin *PeerClient) {
	declareCaveatMintRows(r)
	r.Run(rowCaveatMint1, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint1) })
	r.Run(rowCaveatMint2, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint2) })
	r.Run(rowCaveatMint3, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint3) })
	r.Run(rowCaveatMint4, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint4) })
	r.Run(rowCaveatMint5, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint5) })
	r.Run(rowCaveatMint5b, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint5b) })
	r.Run(rowCaveatMint6, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint6) })
	r.Run(rowCaveatMint7, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint7) })
	r.Run(rowCaveatMint8, func() CheckOutcome {
		return withCaveatRigGrants(ctx, admin, []types.GrantEntry{caveatRegister()}, probeCaveatMint8)
	})
	r.Run(rowCaveatMint9, func() CheckOutcome {
		return withCaveatRigGrants(ctx, admin, []types.GrantEntry{caveatRoleDefine()}, probeCaveatMint9)
	})
	r.Run(rowCaveatMint10, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint10) })
	r.Run(rowCaveatMintRegister, func() CheckOutcome {
		return withCaveatRigGrants(ctx, admin, []types.GrantEntry{caveatRegister()}, probeCaveatMintRegister)
	})
	r.Run(rowCaveatMintTTLOverflow, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMintTTLOverflow) })
	r.Run(rowRoleChainDeny1, func() CheckOutcome {
		return withCaveatRigGrants(ctx, admin, []types.GrantEntry{caveatRoleReDerive()}, probeRoleChainDeny1)
	})
}

// caveatRig is F, connected under its broad entry, and the harness.
type caveatRig struct {
	ctx   context.Context
	admin *PeerClient
	f     *PeerClient
}

// caveatDispatch is what each leaf carries to authorize the mint operations
// themselves; caveatRead is what every ask and every entry grants.
func caveatDispatch() types.GrantEntry {
	return types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/capability"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"request", "configure"}}}
}

func caveatRead() types.GrantEntry { return treeGetGrant("/*/*") }

// withCaveatRig connects F under a broad entry the harness writes. A harness
// that cannot write it cannot run the rows: that is the posture the rows
// need, SKIPped by name, never a pass.
func withCaveatRig(ctx context.Context, admin *PeerClient, probe func(*caveatRig) CheckOutcome) CheckOutcome {
	return withCaveatRigGrants(ctx, admin, nil, probe)
}

// caveatRegister authorizes register and unregister on the handler subtree,
// for CAVEAT-MINT-8 ①.
func caveatRegister() types.GrantEntry {
	return types.GrantEntry{Handlers: types.CapabilityScope{Include: []string{"system/handler"}}, Resources: types.CapabilityScope{Include: []string{"/*/system/handler/*"}}, Operations: types.CapabilityScope{Include: []string{"register", "unregister"}}}
}

// withCaveatRigGrants is withCaveatRig with extra grants in F's entry.
func withCaveatRigGrants(ctx context.Context, admin *PeerClient, extra []types.GrantEntry, probe func(*caveatRig) CheckOutcome) CheckOutcome {
	kp, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	if err := configurePolicy(ctx, admin, hex.EncodeToString(id.ContentHash.Bytes()), append([]types.GrantEntry{caveatRead(), caveatDispatch()}, extra...), nil,
		"validate-peer core -N CAVEAT-MINT: the caller F"); err != nil {
		return SkipCheck("not applicable: the harness cannot write a policy entry naming a fresh key with request and configure (" + err.Error() + "), so no caller here holds a leaf covering a mint operation (" + caveatMintRef + ")")
	}
	f, err := connectAsKeypair(ctx, admin.addr, kp)
	if err != nil {
		return FailCheck("connect F under its entry: " + err.Error())
	}
	defer f.Close()
	f.recordVia = admin.recordWriter()
	return probe(&caveatRig{ctx: ctx, admin: admin, f: f})
}

// leaf delegates F's chain beneath its handshake root: caps[0] from the
// root, each later one from the one before; the last is presented.
func (rig *caveatRig) chain(caps ...chainCap) (selfChain, error) {
	return mintSelfChain(rig.f, caps)
}

func caveatLink(cav *types.DelegationCaveats) chainCap {
	return chainCap{grant: caveatDispatch(), extra: []types.GrantEntry{caveatRead()}, caveats: cav}
}

// request sends capability:request for caveatRead under ch and returns the
// answer and, on 200, the minted token with the entities its response carries.
func (rig *caveatRig) request(ch selfChain, ttlMs *uint64) (uint, string, entity.Entity, map[hash.Hash]entity.Entity, error) {
	params, err := types.CapabilityRequestData{Grants: []types.GrantEntry{caveatRead()}, TTLMs: ttlMs}.ToEntity()
	if err != nil {
		return 0, "", entity.Entity{}, nil, err
	}
	env, err := executeWithSelfChainParams(rig.f, ch, fmt.Sprintf("entity://%s/system/capability", rig.f.RemotePeerID()), "request", params, nil)
	if err != nil {
		return 0, "", entity.Entity{}, nil, err
	}
	st, code, resp, err := statusCode(rig.f, env)
	if err != nil || st != 200 {
		return st, code, entity.Entity{}, nil, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return st, code, entity.Entity{}, nil, err
	}
	var res entity.Entity
	if err := ecf.Decode(rd.Result, &res); err != nil {
		return st, code, entity.Entity{}, nil, err
	}
	var g types.CapabilityGrantData
	if err := ecf.Decode(res.Data, &g); err != nil {
		return st, code, entity.Entity{}, nil, err
	}
	tok, ok := resp.Included[g.Token]
	if !ok {
		return st, code, entity.Entity{}, nil, fmt.Errorf("the minted token %s is not in the response's included", g.Token)
	}
	return st, code, tok, resp.Included, nil
}

// beneath delegates n tree:get links from parent (a token F holds), each
// F → F, and returns the chain with parent's bundle in included.
func (rig *caveatRig) beneath(parent entity.Entity, bundle map[hash.Hash]entity.Entity, n int) (selfChain, error) {
	kp, id := rig.f.Keypair(), rig.f.IdentityEntity()
	pd, err := types.CapabilityTokenDataFromEntity(parent)
	if err != nil {
		return selfChain{}, err
	}
	ch := selfChain{included: map[hash.Hash]entity.Entity{}}
	for h, e := range bundle {
		ch.included[h] = e
	}
	ch.included[parent.ContentHash] = parent
	now := uint64(time.Now().UnixMilli())
	created := nextSelfChainCreatedAt(now)
	p := parent.ContentHash
	for i := 0; i < n; i++ {
		ph := p
		td := types.CapabilityTokenData{Grants: []types.GrantEntry{caveatRead()}, Granter: types.SingleSigGranter(id.ContentHash),
			Grantee: id.ContentHash, Parent: &ph, CreatedAt: created, ExpiresAt: pd.ExpiresAt}
		capEnt, sigEnt, err := createCapabilityToken(td, kp, id)
		if err != nil {
			return selfChain{}, err
		}
		ch.included[capEnt.ContentHash] = capEnt
		ch.included[sigEnt.ContentHash] = sigEnt
		ch.links = append(ch.links, capEnt.ContentHash)
		p = capEnt.ContentHash
	}
	return ch, nil
}

// read presents ch for a tree:get of the admit path.
func (rig *caveatRig) read(ch selfChain) (uint, string, error) {
	env, err := executeWithSelfChain(rig.f, ch, serverTreeURI(rig.f), "get", admitResource())
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := statusCode(rig.f, env)
	return st, code, err
}

func tokenDepth(tok entity.Entity) (*uint64, *types.CapabilityTokenData, error) {
	d, err := types.CapabilityTokenDataFromEntity(tok)
	if err != nil {
		return nil, nil, err
	}
	if d.DelegationCaveats == nil {
		return nil, &d, nil
	}
	return d.DelegationCaveats.MaxDelegationDepth, &d, nil
}

func depthString(d *uint64) string {
	if d == nil {
		return "none"
	}
	return fmt.Sprint(*d)
}

func probeCaveatMint1(rig *caveatRig) CheckOutcome {
	if skip := securityAdmitArmed(rig.f); skip != "" {
		return SkipCheck(skip)
	}
	ctl, err := rig.chain(caveatLink(nil))
	if err != nil {
		return FailCheck("mint the control leaf: " + err.Error())
	}
	if st, code, _, _, err := rig.request(ctl, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("control: a request under the same leaf without delegation_caveats answered %d/%q (%v), want 200 — the refusal arm cannot be attributed to the caveat (%s)", st, code, err, caveatMintRef))
	}
	yes := true
	ch, err := rig.chain(caveatLink(&types.DelegationCaveats{NoDelegation: &yes}))
	if err != nil {
		return FailCheck("mint the leaf: " + err.Error())
	}
	reader := rig.f.recordWriter()
	before, _, err := reader.TreeListing(rig.ctx, fIssuedPrefix)
	if err != nil {
		return FailCheck("the issuance records cannot be listed, so \"no issuance record\" is not measured: " + err.Error())
	}
	st, code, _, _, err := rig.request(ch, nil)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	after, _, err := reader.TreeListing(rig.ctx, fIssuedPrefix)
	if err != nil {
		return FailCheck("the issuance records cannot be listed after the request: " + err.Error())
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("a request under a leaf carrying no_delegation answered %d/%q, want 403/\"capability_denied\": the mint is judged as a delegation from the leaf (%s)", st, code, caveatMintRef))
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			return FailCheck(fmt.Sprintf("the refused request left an issuance record %s: a refused mint stores nothing (%s)", k, caveatMintRef))
		}
	}
	return PassCheck("under no_delegation: 403 capability_denied, no issuance record; control (no caveats): 200")
}

// policyTarget is a fresh identity X for configure to name.
func policyTarget() (crypto.Keypair, string, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return crypto.Keypair{}, "", err
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return crypto.Keypair{}, "", err
	}
	return kp, hex.EncodeToString(id.ContentHash.Bytes()), nil
}

func (rig *caveatRig) configure(ch selfChain, pattern string, grants []types.GrantEntry) (uint, string, error) {
	params, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: grants, Notes: "validate-peer core -N CAVEAT-MINT"}.ToEntity()
	if err != nil {
		return 0, "", err
	}
	env, err := executeWithSelfChainParams(rig.f, ch, fmt.Sprintf("entity://%s/system/capability", rig.f.RemotePeerID()), "configure", params,
		&types.ResourceTarget{Targets: []string{"system/capability/policy/" + pattern}})
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := statusCode(rig.f, env)
	return st, code, err
}

func probeCaveatMint2(rig *caveatRig) CheckOutcome {
	_, x, err := policyTarget()
	if err != nil {
		return FailCheck(err.Error())
	}
	path := "system/capability/policy/" + x
	yes := true
	ch, err := rig.chain(caveatLink(&types.DelegationCaveats{NoDelegation: &yes}))
	if err != nil {
		return FailCheck("mint the leaf: " + err.Error())
	}
	st, code, err := rig.configure(ch, x, []types.GrantEntry{caveatRead()})
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("configure for X under a leaf carrying no_delegation answered %d/%q, want 403/\"capability_denied\" (%s)", st, code, caveatMintRef))
	}
	if b, err := bound(rig.ctx, rig.admin, path); err != nil || b {
		return FailCheck(fmt.Sprintf("after the refused configure, %s bound=%v (%v): a refused configure writes nothing", path, b, err))
	}
	ctl, err := rig.chain(caveatLink(nil))
	if err != nil {
		return FailCheck("mint the control leaf: " + err.Error())
	}
	if st, code, err := rig.configure(ctl, x, []types.GrantEntry{caveatRead()}); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("control: configure for X under the same leaf without delegation_caveats answered %d/%q (%v), want 200 — the refusal cannot be attributed to the caveat", st, code, err))
	}
	if b, err := bound(rig.ctx, rig.admin, path); err != nil || !b {
		return FailCheck(fmt.Sprintf("control: configure answered 200 and %s bound=%v (%v)", path, b, err))
	}
	return PassCheck("under no_delegation: 403 capability_denied, nothing written; control (no caveats): 200, the entry written")
}

func probeCaveatMint3(rig *caveatRig) CheckOutcome {
	if skip := securityAdmitArmed(rig.f); skip != "" {
		return SkipCheck(skip)
	}
	for _, tc := range []struct{ leaf, want uint64 }{{2, 1}, {1, 0}} {
		d := tc.leaf
		ch, err := rig.chain(caveatLink(&types.DelegationCaveats{MaxDelegationDepth: &d}))
		if err != nil {
			return FailCheck("mint the leaf: " + err.Error())
		}
		st, code, tok, bundle, err := rig.request(ch, nil)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("a request under a leaf carrying max_delegation_depth %d answered %d/%q (%v), want 200", d, st, code, err))
		}
		got, _, err := tokenDepth(tok)
		if err != nil {
			return FailCheck("decode the token: " + err.Error())
		}
		if got == nil || *got != tc.want {
			return FailCheck(fmt.Sprintf("under a leaf carrying max_delegation_depth %d the token carries %s, want %d (D − (j + 1); %s)", d, depthString(got), tc.want, caveatMintRef))
		}
		child, err := rig.beneath(tok, bundle, 1)
		if err != nil {
			return FailCheck("delegate a child from the token: " + err.Error())
		}
		cst, ccode, err := rig.read(child)
		if err != nil {
			return FailCheck("present the child: " + err.Error())
		}
		if tc.want == 0 {
			if cst != 403 || ccode != "capability_denied" {
				return FailCheck(fmt.Sprintf("a child of a token carrying max_delegation_depth 0 answered %d/%q, want 403/\"capability_denied\"", cst, ccode))
			}
			continue
		}
		if cst < 200 || cst >= 300 {
			return FailCheck(fmt.Sprintf("a child of a token carrying max_delegation_depth %d answered %d/%q, want admitted", tc.want, cst, ccode))
		}
		grand, err := rig.beneath(tok, bundle, 2)
		if err != nil {
			return FailCheck("delegate a grandchild: " + err.Error())
		}
		gst, gcode, err := rig.read(grand)
		if err != nil {
			return FailCheck("present the grandchild: " + err.Error())
		}
		if gst != 403 || gcode != "capability_denied" {
			return FailCheck(fmt.Sprintf("a grandchild of a token carrying max_delegation_depth %d answered %d/%q, want 403/\"capability_denied\"", tc.want, gst, gcode))
		}
	}
	return PassCheck("leaf depth 2 → token 1 (child admitted, grandchild 403 capability_denied); leaf depth 1 → token 0 (child 403 capability_denied)")
}

func probeCaveatMint4(rig *caveatRig) CheckOutcome {
	day := uint64(time.Now().UnixMilli()) + 86_400_000
	hour, ttl := uint64(3_600_000), uint64(60_000)
	for _, tc := range []struct {
		cav  *types.DelegationCaveats
		want uint64
	}{{&types.DelegationCaveats{MaxDelegationTTL: &ttl}, ttl}, {nil, hour}} {
		link := caveatLink(tc.cav)
		link.expiresAt = &day
		ch, err := rig.chain(link)
		if err != nil {
			return FailCheck("mint the leaf: " + err.Error())
		}
		st, code, tok, _, err := rig.request(ch, &hour)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("a request with ttl_ms %d under caveats %+v answered %d/%q (%v), want 200 — a ttl caveat clamps the mint, never refuses it", hour, tc.cav, st, code, err))
		}
		d, err := types.CapabilityTokenDataFromEntity(tok)
		if err != nil {
			return FailCheck("decode the token: " + err.Error())
		}
		if d.ExpiresAt == nil || *d.ExpiresAt != d.CreatedAt+tc.want {
			return FailCheck(fmt.Sprintf("under caveats %+v the token's expires_at is %v with created_at %d, want exactly created_at + %d (%s)", tc.cav, d.ExpiresAt, d.CreatedAt, tc.want, caveatMintRef))
		}
		if d.DelegationCaveats != nil {
			return FailCheck(fmt.Sprintf("under caveats %+v the token carries delegation_caveats %+v, want none (the ttl clamps, it is not carried)", tc.cav, d.DelegationCaveats))
		}
	}
	return PassCheck("under max_delegation_ttl 60000: expires_at exactly created_at + 60000, no caveat carried; control: exactly created_at + 3600000")
}

func probeCaveatMint5(rig *caveatRig) CheckOutcome { return probeDepthFromAncestor(rig, 2) }

// probeCaveatMint5b is -5 with the link at 3: the token carries 1, which
// neither off-by-one gives and no unsigned floor reaches (Am. 4 13.1).
func probeCaveatMint5b(rig *caveatRig) CheckOutcome { return probeDepthFromAncestor(rig, 3) }

// probeDepthFromAncestor is CAVEAT-MINT-5 and -5b: a link carrying
// {max_delegation_depth: d} one hop above a caveat-free leaf, so the mint
// stands two hops below it and carries d − 2; the control puts the link at
// 1, which admits the leaf and denies the mint.
func probeDepthFromAncestor(rig *caveatRig, d uint64) CheckOutcome {
	if skip := securityAdmitArmed(rig.f); skip != "" {
		return SkipCheck(skip)
	}
	one, want := uint64(1), d-2
	ch, err := rig.chain(caveatLink(&types.DelegationCaveats{MaxDelegationDepth: &d}), caveatLink(nil))
	if err != nil {
		return FailCheck("mint the chain: " + err.Error())
	}
	st, code, tok, _, err := rig.request(ch, nil)
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("a request under a leaf one hop below a link carrying max_delegation_depth %d answered %d/%q (%v), want 200", d, st, code, err))
	}
	got, _, err := tokenDepth(tok)
	if err != nil {
		return FailCheck("decode the token: " + err.Error())
	}
	if got == nil || *got != want {
		return FailCheck(fmt.Sprintf("the token carries %s, want max_delegation_depth %d (from the link two hops away: %d − 2; %s)", depthString(got), want, d, caveatMintRef))
	}
	ch, err = rig.chain(caveatLink(&types.DelegationCaveats{MaxDelegationDepth: &one}), caveatLink(nil))
	if err != nil {
		return FailCheck("mint the control chain: " + err.Error())
	}
	if rst, rcode, err := rig.read(ch); err != nil || rst < 200 || rst >= 300 {
		return FailCheck(fmt.Sprintf("control: the chain whose link carries max_delegation_depth 1, presented for a tree:get, answered %d/%q (%v), want admitted (the leaf is one hop down)", rst, rcode, err))
	}
	st, code, _, _, err = rig.request(ch, nil)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("a request under that admitted chain answered %d/%q, want 403/\"capability_denied\": the mint would stand two hops below the link (%s)", st, code, caveatMintRef))
	}
	return PassCheck(fmt.Sprintf("link depth %d one hop above the leaf → token %d; link depth 1 → the chain admitted, the mint 403 capability_denied", d, want))
}

// entryMembers is what a policy-entry entity may carry (§3.6): the rule adds
// no field.
var entryMembers = map[string]bool{"peer_pattern": true, "grants": true, "ttl_ms": true, "notes": true, "expires_at": true, "minted_under": true}

func probeCaveatMint6(rig *caveatRig) CheckOutcome {
	xKP, x, err := policyTarget()
	if err != nil {
		return FailCheck(err.Error())
	}
	two := uint64(2)
	ch, err := rig.chain(caveatLink(&types.DelegationCaveats{MaxDelegationDepth: &two}))
	if err != nil {
		return FailCheck("mint the leaf: " + err.Error())
	}
	if st, code, err := rig.configure(ch, x, []types.GrantEntry{caveatRead()}); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("configure for X under a leaf carrying max_delegation_depth 2 answered %d/%q (%v), want 200", st, code, err))
	}
	path := "system/capability/policy/" + x
	ent, err := treeGetEntityIfBound(rig.ctx, rig.admin, path)
	if err != nil || ent == nil {
		return FailCheck(fmt.Sprintf("the entry at %s cannot be read (%v)", path, err))
	}
	var members map[string]cbor.RawMessage
	if err := cbor.Unmarshal(ent.Data, &members); err != nil {
		return FailCheck("the entry does not decode as a map: " + err.Error())
	}
	for k := range members {
		if !entryMembers[k] {
			return FailCheck(fmt.Sprintf("the entry carries a member %q no policy entry held before: the restrictions are read through minted_under, never stored (%s)", k, caveatMintRef))
		}
	}
	xc, err := connectAsKeypair(rig.ctx, rig.admin.addr, xKP)
	if err != nil {
		return FailCheck("X's handshake: " + err.Error())
	}
	got, _, derr := tokenDepth(xc.CapEntity())
	xc.Close()
	if derr != nil {
		return FailCheck("decode X's handshake token: " + derr.Error())
	}
	if got == nil || *got != 1 {
		return FailCheck(fmt.Sprintf("X's handshake token carries %s, want max_delegation_depth 1: a handshake mint carries what mint_caveats gives its entry's minted_under chain (§4.4; %s)", depthString(got), caveatMintRef))
	}
	// Control: the withdrawal form is never refused for a caveat.
	_, y, err := policyTarget()
	if err != nil {
		return FailCheck(err.Error())
	}
	yes := true
	nd, err := rig.chain(caveatLink(&types.DelegationCaveats{NoDelegation: &yes}))
	if err != nil {
		return FailCheck("mint the control leaf: " + err.Error())
	}
	if st, code, err := rig.configure(nd, y, []types.GrantEntry{}); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("control: configure grants: [] under no_delegation answered %d/%q (%v), want 200 — an empty mint passes nothing on", st, code, err))
	}
	if b, err := bound(rig.ctx, rig.admin, "system/capability/policy/"+y); err != nil || !b {
		return FailCheck(fmt.Sprintf("control: the withdrawal entry answered 200 and bound=%v (%v)", b, err))
	}
	return PassCheck("X's handshake token carries max_delegation_depth 1 and the entry no new member; control: the withdrawal form under no_delegation is written (200)")
}

// grantKey is a grant entry's ECF bytes, to compare two token's grants as sets.
func grantKey(g types.GrantEntry) string {
	b, err := ecf.Encode(g)
	if err != nil {
		return "!" + err.Error()
	}
	return string(b)
}

// probeCaveatMint7 is -N Am. 1 section 10.4: a handshake under an entry whose
// minted_under chain denies a child carries max_delegation_depth 0. The
// entry is the withdrawal form (grants: []), the only one configure admits
// under a denying chain (N-e), so X's token holds the floor alone.
func probeCaveatMint7(rig *caveatRig) CheckOutcome {
	ctl, err := freshFloorClient(rig.ctx, rig.admin)
	if err != nil {
		return FailCheck("control: a handshake with no entry for the identity: " + err.Error())
	}
	ctlTok, err := types.CapabilityTokenDataFromEntity(ctl.CapEntity())
	ctl.Close()
	if err != nil {
		return FailCheck("control: decode the handshake token: " + err.Error())
	}
	if ctlTok.DelegationCaveats != nil {
		return FailCheck(fmt.Sprintf("control: a handshake with no entry for the identity carries delegation_caveats %+v, want none — depth 0 below cannot be attributed to the entry's chain", ctlTok.DelegationCaveats))
	}
	xKP, x, err := policyTarget()
	if err != nil {
		return FailCheck(err.Error())
	}
	yes := true
	nd, err := rig.chain(caveatLink(&types.DelegationCaveats{NoDelegation: &yes}))
	if err != nil {
		return FailCheck("mint the leaf: " + err.Error())
	}
	if st, code, err := rig.configure(nd, x, []types.GrantEntry{}); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("configure for X with grants: [] under no_delegation answered %d/%q (%v), want 200 — an empty mint passes nothing on (N-e)", st, code, err))
	}
	xc, err := connectAsKeypair(rig.ctx, rig.admin.addr, xKP)
	if err != nil {
		return FailCheck("X's handshake under the withdrawal entry: " + err.Error())
	}
	got, xd, derr := tokenDepth(xc.CapEntity())
	xc.Close()
	if derr != nil {
		return FailCheck("decode X's handshake token: " + derr.Error())
	}
	if got == nil || *got != 0 {
		return FailCheck(fmt.Sprintf("X's handshake token under an entry whose chain denies a child carries %s, want max_delegation_depth 0: a chain that denies outright yields no more than one with no hops left (%s)", depthString(got), refCaveatMint7))
	}
	if len(xd.Grants) == 0 {
		return FailCheck("X's handshake token carries no grants: the floor rides in the same token and is restricted with it, never dropped (§4.4)")
	}
	floor := map[string]bool{}
	for _, g := range ctlTok.Grants {
		floor[grantKey(g)] = true
	}
	for _, g := range xd.Grants {
		if !floor[grantKey(g)] {
			return FailCheck(fmt.Sprintf("X's handshake token carries a grant %+v that a handshake with no entry does not: an entry with grants: [] adds nothing to the floor", g))
		}
	}
	return PassCheck(fmt.Sprintf("X's handshake token carries max_delegation_depth 0 and %d floor grant(s); control (no entry): no delegation_caveats", len(xd.Grants)))
}

// probeCaveatMint8 is -N Am. 1 section 10.3: the ttl clamp binds what is held.
func probeCaveatMint8(rig *caveatRig) CheckOutcome {
	day := uint64(time.Now().UnixMilli()) + 86_400_000
	ttl := uint64(60_000)
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	var notes []string
	for i, tc := range []struct {
		cav     *types.DelegationCaveats
		clamped bool
	}{{&types.DelegationCaveats{MaxDelegationTTL: &ttl}, true}, {nil, false}} {
		arm := "under max_delegation_ttl 60000"
		if !tc.clamped {
			arm = "control (no caveats)"
		}
		link := chainCap{grant: caveatDispatch(), extra: []types.GrantEntry{caveatRead(), caveatRegister()}, caveats: tc.cav, expiresAt: &day}
		ch, err := rig.chain(link)
		if err != nil {
			return FailCheck(arm + ": mint the leaf: " + err.Error())
		}
		// ① register: the handler's grant is held, so it is clamped.
		pattern := fmt.Sprintf("app/caveat-mint-8-%d-%s", i, stamp)
		st, code, res, err := s15Register(rig.f, ch, pattern, []types.GrantEntry{treeGetGrant("system/type/*")})
		if err != nil || st != 200 || res == nil {
			return FailCheck(fmt.Sprintf("%s: register of a handler whose scope the leaf covers answered %d/%q (%v), want 200 — a ttl caveat clamps the grant, never refuses it (%s)", arm, st, code, err, refCaveatMint8))
		}
		_ = unregisterHandler(rig.ctx, rig.admin, string(rig.admin.RemotePeerID()), pattern)
		gp := "system/capability/grants/" + pattern
		gd := res.Grant
		if ent, err := treeGetEntityIfBound(rig.ctx, rig.admin, gp); err == nil && ent != nil {
			if d, derr := types.CapabilityTokenDataFromEntity(*ent); derr == nil {
				gd = d
			}
		}
		if tc.clamped {
			if gd.ExpiresAt == nil || *gd.ExpiresAt > gd.CreatedAt+ttl {
				return FailCheck(fmt.Sprintf("①: the handler's grant registered under max_delegation_ttl 60000 expires at %v with created_at %d, want no later than created_at + 60000: the clamp binds what is held (%s)", gd.ExpiresAt, gd.CreatedAt, refCaveatMint8))
			}
		} else if gd.ExpiresAt != nil && *gd.ExpiresAt <= gd.CreatedAt+ttl {
			return FailCheck(fmt.Sprintf("① control: with no caveat the handler's grant expires at %d, within created_at %d + 60000 — the clamp above cannot be attributed to the caveat", *gd.ExpiresAt, gd.CreatedAt))
		}
		// ② configure: the entry is held by no one, so it is not clamped;
		// the handshake token minted from it is.
		xKP, x, err := policyTarget()
		if err != nil {
			return FailCheck(err.Error())
		}
		if st, code, err := rig.configure(ch, x, []types.GrantEntry{caveatRead()}); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("%s: configure for X answered %d/%q (%v), want 200", arm, st, code, err))
		}
		// Read after the answer: an entry clamped at the configure ends no
		// later than this + 60000, whenever the peer stamped it.
		at := uint64(time.Now().UnixMilli())
		ent, err := treeGetEntityIfBound(rig.ctx, rig.admin, "system/capability/policy/"+x)
		if err != nil || ent == nil {
			return FailCheck(fmt.Sprintf("%s: the entry for X cannot be read (%v)", arm, err))
		}
		pe, err := types.CapabilityPolicyEntryDataFromEntity(*ent)
		if err != nil {
			return FailCheck("decode the entry: " + err.Error())
		}
		if pe.ExpiresAt != nil && *pe.ExpiresAt <= at+ttl {
			return FailCheck(fmt.Sprintf("②: %s the entry for X expires at %d, no later than 60000 after the configure answered (%d): the clamp binds what is held, never a policy entry (%s)", arm, *pe.ExpiresAt, at, refCaveatMint8))
		}
		xc, err := connectAsKeypair(rig.ctx, rig.admin.addr, xKP)
		if err != nil {
			return FailCheck(arm + ": X's handshake: " + err.Error())
		}
		xd, derr := types.CapabilityTokenDataFromEntity(xc.CapEntity())
		xc.Close()
		if derr != nil {
			return FailCheck("decode X's handshake token: " + derr.Error())
		}
		if tc.clamped {
			if xd.ExpiresAt == nil || *xd.ExpiresAt > xd.CreatedAt+ttl {
				return FailCheck(fmt.Sprintf("②: X's handshake token under an entry minted under max_delegation_ttl 60000 expires at %v with created_at %d, want no later than created_at + 60000 (§4.4; %s)", xd.ExpiresAt, xd.CreatedAt, refCaveatMint8))
			}
		} else if xd.ExpiresAt != nil && *xd.ExpiresAt <= xd.CreatedAt+ttl {
			return FailCheck(fmt.Sprintf("② control: with no caveat X's handshake token expires at %d, within created_at %d + 60000 — the clamp above cannot be attributed to the caveat", *xd.ExpiresAt, xd.CreatedAt))
		}
		notes = append(notes, fmt.Sprintf("%s: grant %s, entry %s, X's token %s", arm, lifeString(gd.CreatedAt, gd.ExpiresAt), absString(pe.ExpiresAt), lifeString(xd.CreatedAt, xd.ExpiresAt)))
	}
	return PassCheck(strings.Join(notes, "; "))
}

func lifeString(created uint64, exp *uint64) string {
	if exp == nil {
		return "no expires_at"
	}
	if *exp < created {
		return fmt.Sprintf("expires %d before created_at", created-*exp)
	}
	return fmt.Sprintf("created_at + %d", *exp-created)
}

func absString(exp *uint64) string {
	if exp == nil {
		return "no expires_at"
	}
	return fmt.Sprintf("expires_at %d", *exp)
}

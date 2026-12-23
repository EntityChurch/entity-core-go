package validate

import (
	"context"
	"encoding/hex"
	"fmt"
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
// CAVEAT-MINT-3 and -5 are where an off-by-one in the depth arithmetic shows.
const (
	caveatMintRef = "core PROPOSAL-POST-0.8.4-N DRAFT 1 N1 (ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats)"

	rowCaveatMint1 = "caveat_mint_request_under_no_delegation_refused"
	rowCaveatMint2 = "caveat_mint_configure_under_no_delegation_refused"
	rowCaveatMint3 = "caveat_mint_request_carries_the_depth_that_remains"
	rowCaveatMint4 = "caveat_mint_request_lifetime_within_the_ttl"
	rowCaveatMint5 = "caveat_mint_request_depth_from_an_ancestor"
	rowCaveatMint6 = "caveat_mint_handshake_under_a_configured_entry_carries_its_depth"

	// Each declaration is one literal, so the conformance register reads it.
	refCaveatMint1 = "core PROPOSAL-POST-0.8.4-N DRAFT 1, its row CAVEAT-MINT-1 (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats) — a request presenting a leaf delegated from the handshake root and carrying delegation_caveats {no_delegation: true} is 403 capability_denied and writes no issuance record, even though the leaf covers system/capability:request and the ask is within it: that antecedent is established by the control arm, the same leaf without delegation_caveats, which mints (200)"
	refCaveatMint2 = "core PROPOSAL-POST-0.8.4-N DRAFT 1, its row CAVEAT-MINT-2 (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats) — configure for another peer X, presenting a leaf carrying {no_delegation: true} whose grants cover the entry, is 403 capability_denied and writes nothing at system/capability/policy/{X}, even though the leaf covers configure on that path: the control arm establishes it, the same leaf without delegation_caveats writes the entry (200). Not applicable where the deployment grants no policy covering configure"
	refCaveatMint3 = "core PROPOSAL-POST-0.8.4-N DRAFT 1, its row CAVEAT-MINT-3 (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats) — a request under a leaf carrying {max_delegation_depth: 2} mints a token carrying max_delegation_depth 1: a child delegated from the token is admitted and a grandchild is 403 capability_denied; under {max_delegation_depth: 1} the token carries 0 and its first child is 403 capability_denied"
	refCaveatMint4 = "core PROPOSAL-POST-0.8.4-N DRAFT 1, its row CAVEAT-MINT-4 (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats) — a request with ttl_ms 3600000 under a leaf carrying {max_delegation_ttl: 60000} and expiring a day out answers 200 (clamped, never refused), its token's expires_at exactly created_at + 60000 and carrying no max_delegation_ttl; control: the leaf without caveats gives exactly created_at + 3600000 and no delegation_caveats"
	refCaveatMint5 = "core PROPOSAL-POST-0.8.4-N DRAFT 1, its row CAVEAT-MINT-5 (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats) — a three-link chain (the handshake root, a link carrying {max_delegation_depth: 2}, a caveat-free leaf beneath it): request mints a token carrying max_delegation_depth 0 (2 − 2); with that link at {max_delegation_depth: 1} the presented chain is admitted (a tree:get under it answers 200) and the mint is 403 capability_denied"
	refCaveatMint6 = "core PROPOSAL-POST-0.8.4-N DRAFT 1, its row CAVEAT-MINT-6 (N1; ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rule 4, §5.7 mint_caveats, §4.4) — configure for X under a leaf carrying {max_delegation_depth: 2} succeeds and X's next handshake token carries max_delegation_depth 1, the entry holding no member it did not hold before; control: under {no_delegation: true}, configure for X with grants: [] (the withdrawal form) answers 200 and is written. Not applicable where the deployment grants no policy covering configure"
)

func declareCaveatMintRows(r *CheckRunner) {
	r.Declare(rowCaveatMint1, refCaveatMint1)
	r.Declare(rowCaveatMint2, refCaveatMint2)
	r.Declare(rowCaveatMint3, refCaveatMint3)
	r.Declare(rowCaveatMint4, refCaveatMint4)
	r.Declare(rowCaveatMint5, refCaveatMint5)
	r.Declare(rowCaveatMint6, refCaveatMint6)
}

func runCaveatMintRows(ctx context.Context, r *CheckRunner, admin *PeerClient) {
	declareCaveatMintRows(r)
	r.Run(rowCaveatMint1, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint1) })
	r.Run(rowCaveatMint2, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint2) })
	r.Run(rowCaveatMint3, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint3) })
	r.Run(rowCaveatMint4, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint4) })
	r.Run(rowCaveatMint5, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint5) })
	r.Run(rowCaveatMint6, func() CheckOutcome { return withCaveatRig(ctx, admin, probeCaveatMint6) })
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
	kp, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	if err := configurePolicy(ctx, admin, hex.EncodeToString(id.ContentHash.Bytes()), []types.GrantEntry{caveatRead(), caveatDispatch()}, nil,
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

func probeCaveatMint5(rig *caveatRig) CheckOutcome {
	if skip := securityAdmitArmed(rig.f); skip != "" {
		return SkipCheck(skip)
	}
	two, one := uint64(2), uint64(1)
	ch, err := rig.chain(caveatLink(&types.DelegationCaveats{MaxDelegationDepth: &two}), caveatLink(nil))
	if err != nil {
		return FailCheck("mint the chain: " + err.Error())
	}
	st, code, tok, _, err := rig.request(ch, nil)
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("a request under a leaf one hop below a link carrying max_delegation_depth 2 answered %d/%q (%v), want 200", st, code, err))
	}
	got, _, err := tokenDepth(tok)
	if err != nil {
		return FailCheck("decode the token: " + err.Error())
	}
	if got == nil || *got != 0 {
		return FailCheck(fmt.Sprintf("the token carries %s, want max_delegation_depth 0 (from the link two hops away: 2 − 2; %s)", depthString(got), caveatMintRef))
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
	return PassCheck("link depth 2 one hop above the leaf → token 0; link depth 1 → the chain admitted, the mint 403 capability_denied")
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

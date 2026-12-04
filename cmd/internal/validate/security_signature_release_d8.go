package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Companion DRAFT 8 items 6 and 20: every retention names the event that ends
// it, and COMPUTE's ends at §3.4's uninstall. The companion's §4 drives
// "stored authority keeps its chain" and "two keepers, one signature", which
// a peer that never releases anything passes; this row is the one that a
// never-releasing peer fails.
const rowKeepReleasedAtItsEnd = "signature_keep_released_at_its_end_event"

const keepReleaseRef = "companion DRAFT 8 items 6, 20 with core C DRAFT 8 item 3c — a COMPUTE install presenting a delegated link L, carried once with nothing stored beforehand; keep of L's granter signature → 200 (the installation retains L); then §3.4 uninstall; keep of the same signature → 404 target_not_held (the retention ended with the installation). A peer that does not host system/compute passes as not declared"

// Companion DRAFT 9 item 6 and §4 "a retention ends at its event", its two
// further arms. The event is that the authority is no longer bound, however
// that happens: the binding removed by a plain tree:put, or the installation
// replaced by a re-install whose chain drops L. A re-install whose chain
// still holds L keeps it.
const rowKeepReleasedWhenUnbound = "signature_keep_released_when_its_binding_is_removed"

const rowKeepReleasedWhenReplaced = "signature_keep_released_when_its_authority_is_replaced"

const keepReleaseUnboundRef = "V7 §6.2 as amended by post-0.8.3.30 C DRAFT 8 item 3c, with companion DRAFT 9 items 6, 20 — its row a retention ends at its event: a COMPUTE install presenting a delegated link L that nothing else holds; keep of L's granter signature → 200; the installation's binding at its subgraph_path removed by a plain tree:put; keep of the same signature → 404 target_not_held (the binding, not the operation, ends the retention). A peer that does not host system/compute passes as not declared"

const keepReleaseReplacedRef = "V7 §6.2 as amended by post-0.8.3.30 C DRAFT 8 item 3c, with companion DRAFT 9 items 6, 20 — its row a retention ends at its event: a COMPUTE install presenting a delegated link L; keep of L's granter signature → 200; a re-install at the same path whose chain contains L (a link delegated from L) → keep 200; a re-install at the same path whose chain does not contain L → keep 404 target_not_held (a replacement ends the replaced authority's retention). A peer that does not host system/compute passes as not declared"

// Companion DRAFT 10 item 6 and §4 "a retention ends at its event", its
// rebinding arm: a retention is decided per target, so a rebinding that
// changes only the authority's state releases nothing. Driven at the binding,
// as the removal arm is: the installation rebound by a plain tree:put as a
// frozen subgraph. A peer that read "the same authority" as the bound
// entity's hash releases L here; the replacement arm is its control.
const rowKeepHeldWhenRebound = "signature_keep_held_when_its_authority_is_rebound"

const keepHeldReboundRef = "V7 §6.2 as amended by post-0.8.3.30 C DRAFT 8 item 3c, with companion DRAFT 10 item 6 — its row a rebinding that keeps its chain: a COMPUTE install presenting a delegated link L; keep of L's granter signature → 200; the installation rebound at its subgraph_path by a plain tree:put as a frozen subgraph, its grant and expression unchanged; keep of the same signature → 200 (a target stays held while an authority the extension still binds relies on it). A peer that does not host system/compute passes as not declared"

// releaseInstall is one compute:install under a delegated capability leaf,
// with extras carried beside it: the answer, and the subgraph_path on 200.
func releaseInstall(client *PeerClient, leaf, leafSig entity.Entity, exprPath string, extras ...entity.Entity) (uint, string, string, error) {
	remote := string(client.RemotePeerID())
	installReq, _ := types.ComputeInstallRequestData{}.ToEntity()
	env, err := buildDelegatedExecute(client, leaf, leafSig, fmt.Sprintf("entity://%s/system/compute", remote), "install", installReq,
		&types.ResourceTarget{Targets: []string{"/" + remote + "/" + exprPath}})
	if err != nil {
		return 0, "", "", err
	}
	for _, e := range extras {
		env.Included[e.ContentHash] = e
	}
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return 0, "", "", err
	}
	st, code, resp, err := extractStatusAndCode(respEnv)
	if err != nil || st != 200 {
		return st, code, "", err
	}
	var resEnt entity.Entity
	var installed types.ComputeInstallResultData
	if err := ecf.Decode(resp.Result, &resEnt); err != nil || ecf.Decode(resEnt.Data, &installed) != nil || installed.SubgraphPath == "" {
		return st, code, "", fmt.Errorf("decode the install result's subgraph_path")
	}
	return st, code, installed.SubgraphPath, nil
}

// releaseFixture stores a literal expression under a fresh base, and mints a
// self-delegated link over it from the connection grant.
func releaseFixture(ctx context.Context, client *PeerClient, tag string) (base, exprPath string, grant types.GrantEntry, link, linkSig entity.Entity, fail *CheckOutcome) {
	remote := string(client.RemotePeerID())
	base = fmt.Sprintf("test/%s/%d", tag, time.Now().UnixNano())
	exprPath = base + "/expr"
	grant = types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/compute", "system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + remote + "/" + base + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"install", "get", "put"}},
	}
	link, linkSig, err := buildAttenuatedChildCap(client, grant)
	if err != nil {
		f := FailCheck("mint the delegated link: " + err.Error())
		return "", "", grant, link, linkSig, &f
	}
	lit, _ := types.ComputeLiteralData{Value: uint64(7)}.ToEntity()
	if st, code, err := putEntityAt(ctx, client, exprPath, lit, nil); err != nil || st != 200 {
		f := FailCheck(fmt.Sprintf("store the expression at %s: %d/%q (%v)", exprPath, st, code, err))
		return "", "", grant, link, linkSig, &f
	}
	return base, exprPath, grant, link, linkSig, nil
}

// probeKeepReleasedWhenUnbound: the installation's binding removed by a plain
// tree:put, not by uninstall, ends its retention.
func probeKeepReleasedWhenUnbound(ctx context.Context, client *PeerClient) CheckOutcome {
	_, exprPath, _, link, linkSig, fail := releaseFixture(ctx, client, "d9-unbound")
	if fail != nil {
		return *fail
	}
	st, code, subgraphPath, err := releaseInstall(client, link, linkSig, exprPath)
	if err != nil {
		return FailCheck("install: " + err.Error())
	}
	if st == 404 || st == 501 {
		return PassCheck(fmt.Sprintf("the target hosts no compute install (%d/%q); the row is required only of a peer that hosts COMPUTE (%s)", st, code, keepReleaseUnboundRef))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("install under the delegated link answered %d/%q, want 200 — the release below is unattributable", st, code))
	}
	held, err := keep(ctx, client, linkSig, client.IdentityEntity())
	if err != nil {
		return FailCheck("keep while installed: " + err.Error())
	}
	if held.status != 200 {
		return FailCheck(fmt.Sprintf("while the installation stands, keep of the link's granter signature answered %d/%q, want 200: the installation does not retain its chain, so the release below measures nothing", held.status, held.code))
	}
	if rst, err := client.TreeRemove(ctx, subgraphPath); err != nil || rst != 200 {
		return FailCheck(fmt.Sprintf("remove the installation's binding at %s by a plain tree:put: %d (%v), want 200 — the row needs a connection grant that writes there", subgraphPath, rst, err))
	}
	after, err := keep(ctx, client, linkSig, client.IdentityEntity())
	if err != nil {
		return FailCheck("keep after the removal: " + err.Error())
	}
	if after.status != 404 || after.code != "target_not_held" {
		return FailCheck(fmt.Sprintf("after the installation's binding was removed by a plain tree:put, keep of the link's granter signature answered %d/%q, want 404/target_not_held: the retention outlived the binding of the authority it serves (companion DRAFT 9 item 6: the binding, not the operation, ends it)", after.status, after.code))
	}
	return PassCheck("the installation retained its link (keep 200); a plain tree:put removing its binding released it (keep 404/target_not_held)")
}

// probeKeepReleasedWhenReplaced: a re-install at the same path whose chain
// holds L keeps L; one whose chain drops L releases it.
func probeKeepReleasedWhenReplaced(ctx context.Context, client *PeerClient) CheckOutcome {
	_, exprPath, grant, link, linkSig, fail := releaseFixture(ctx, client, "d9-replaced")
	if fail != nil {
		return *fail
	}
	st, code, first, err := releaseInstall(client, link, linkSig, exprPath)
	if err != nil {
		return FailCheck("install: " + err.Error())
	}
	if st == 404 || st == 501 {
		return PassCheck(fmt.Sprintf("the target hosts no compute install (%d/%q); the row is required only of a peer that hosts COMPUTE (%s)", st, code, keepReleaseReplacedRef))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("install under L answered %d/%q, want 200 — the release below is unattributable", st, code))
	}
	held, err := keep(ctx, client, linkSig, client.IdentityEntity())
	if err != nil {
		return FailCheck("keep while installed under L: " + err.Error())
	}
	if held.status != 200 {
		return FailCheck(fmt.Sprintf("while the installation under L stands, keep of L's granter signature answered %d/%q, want 200: the installation does not retain its chain, so the release below measures nothing", held.status, held.code))
	}

	// A re-install whose chain contains L: a link delegated from L.
	identity := client.IdentityEntity()
	childData := selfChildTokenData(client, grant)
	parent := link.ContentHash
	childData.Parent = &parent
	// A child expires no later than L: an attenuation that outlives its
	// parent is refused, and that refusal is not what this row measures.
	if lData, err := types.CapabilityTokenDataFromEntity(link); err == nil {
		childData.ExpiresAt = lData.ExpiresAt
	}
	child, childSig, err := createCapabilityToken(childData, client.Keypair(), identity)
	if err != nil {
		return FailCheck("mint a link delegated from L: " + err.Error())
	}
	st, code, again, err := releaseInstall(client, child, childSig, exprPath, link, linkSig)
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("re-install under a link delegated from L answered %d/%q (%v), want 200", st, code, err))
	}
	if again != first {
		return FailCheck(fmt.Sprintf("the re-install bound %s, not the first installation's %s: the replacement this row drives did not happen", again, first))
	}
	kept, err := keep(ctx, client, linkSig, identity)
	if err != nil {
		return FailCheck("keep after the re-install that keeps L: " + err.Error())
	}
	if kept.status != 200 {
		return FailCheck(fmt.Sprintf("after a re-install whose chain contains L, keep of L's granter signature answered %d/%q, want 200: a link the replacing authority also retains must stay held (companion DRAFT 9 item 6)", kept.status, kept.code))
	}

	// A re-install whose chain does not contain L.
	other, otherSig, err := buildAttenuatedChildCap(client, grant)
	if err != nil {
		return FailCheck("mint a link not delegated from L: " + err.Error())
	}
	st, code, third, err := releaseInstall(client, other, otherSig, exprPath)
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("re-install under a link not delegated from L answered %d/%q (%v), want 200", st, code, err))
	}
	if third != first {
		return FailCheck(fmt.Sprintf("the re-install bound %s, not the first installation's %s: the replacement this row drives did not happen", third, first))
	}
	after, err := keep(ctx, client, linkSig, identity)
	if err != nil {
		return FailCheck("keep after the re-install that drops L: " + err.Error())
	}
	if after.status != 404 || after.code != "target_not_held" {
		return FailCheck(fmt.Sprintf("after a re-install whose chain does not contain L, keep of L's granter signature answered %d/%q, want 404/target_not_held: the replaced installation's retention outlived its binding (companion DRAFT 9 item 6: a replacement ends it)", after.status, after.code))
	}
	return PassCheck("a re-install whose chain contains L kept it (keep 200); one whose chain drops L released it (keep 404/target_not_held)")
}

// probeKeepReleasedAtItsEnd presents a self-delegated link L (granter the
// validator, parent the connection grant) to compute:install, so the install
// keeps L and nothing else holds it: L is bound at no path. Before the
// uninstall keep finds L held; after it, L is held by nothing.
func probeKeepReleasedAtItsEnd(ctx context.Context, client *PeerClient) CheckOutcome {
	remote := string(client.RemotePeerID())
	base := fmt.Sprintf("test/d8-release/%d", time.Now().UnixNano())
	exprPath := base + "/expr"
	link, linkSig, err := buildAttenuatedChildCap(client, types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/compute", "system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + remote + "/" + base + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"install", "get", "put"}},
	})
	if err != nil {
		return FailCheck("mint the delegated link: " + err.Error())
	}
	lit, _ := types.ComputeLiteralData{Value: uint64(7)}.ToEntity()
	if st, code, err := putEntityAt(ctx, client, exprPath, lit, nil); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("store the expression at %s: %d/%q (%v)", exprPath, st, code, err))
	}

	computeURI := fmt.Sprintf("entity://%s/system/compute", remote)
	installReq, _ := types.ComputeInstallRequestData{}.ToEntity()
	env, err := buildDelegatedExecute(client, link, linkSig, computeURI, "install", installReq,
		&types.ResourceTarget{Targets: []string{"/" + remote + "/" + exprPath}})
	if err != nil {
		return FailCheck("build the install: " + err.Error())
	}
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return FailCheck("install send/recv: " + err.Error())
	}
	st, code, resp, err := extractStatusAndCode(respEnv)
	if err != nil {
		return FailCheck("decode the install answer: " + err.Error())
	}
	if st == 404 || st == 501 {
		return PassCheck(fmt.Sprintf("the target hosts no compute install (%d/%q); the row is required only of a peer that hosts COMPUTE (%s)", st, code, keepReleaseRef))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("install under the delegated link answered %d/%q, want 200 — the release below is unattributable", st, code))
	}
	var resEnt entity.Entity
	var installed types.ComputeInstallResultData
	if err := ecf.Decode(resp.Result, &resEnt); err != nil || ecf.Decode(resEnt.Data, &installed) != nil || installed.SubgraphPath == "" {
		return FailCheck("decode the install result's subgraph_path")
	}

	held, err := keep(ctx, client, linkSig, client.IdentityEntity())
	if err != nil {
		return FailCheck("keep while installed: " + err.Error())
	}
	if held.status != 200 {
		return FailCheck(fmt.Sprintf("while the installation stands, keep of the link's granter signature answered %d/%q, want 200: the installation does not retain its chain (companion item 20), so the release below measures nothing", held.status, held.code))
	}

	emptyParams, err := buildAnyParams(map[string]interface{}{})
	if err != nil {
		return FailCheck("build the uninstall params: " + err.Error())
	}
	uenv, _, err := client.SendExecute(ctx, computeURI, "uninstall", emptyParams,
		&types.ResourceTarget{Targets: []string{installed.SubgraphPath}})
	if err != nil {
		return FailCheck("uninstall send/recv: " + err.Error())
	}
	if ust, ucode, _, err := extractStatusAndCode(uenv); err != nil || ust != 200 {
		return FailCheck(fmt.Sprintf("uninstall of %s answered %d/%q (%v), want 200", installed.SubgraphPath, ust, ucode, err))
	}

	after, err := keep(ctx, client, linkSig, client.IdentityEntity())
	if err != nil {
		return FailCheck("keep after the uninstall: " + err.Error())
	}
	if after.status != 404 || after.code != "target_not_held" {
		return FailCheck(fmt.Sprintf("after §3.4 uninstall, keep of the link's granter signature answered %d/%q, want 404/target_not_held: the installation's retention of its chain outlived it (companion DRAFT 8 items 6, 20: a retention ends at its named event)", after.status, after.code))
	}
	return PassCheck("the installation retained its link (keep 200), and §3.4 uninstall released it (keep 404/target_not_held)")
}

// probeKeepHeldWhenRebound: the installation rebound with only its state
// changed (frozen) keeps L.
func probeKeepHeldWhenRebound(ctx context.Context, client *PeerClient) CheckOutcome {
	_, exprPath, _, link, linkSig, fail := releaseFixture(ctx, client, "d10-rebound")
	if fail != nil {
		return *fail
	}
	st, code, subgraphPath, err := releaseInstall(client, link, linkSig, exprPath)
	if err != nil {
		return FailCheck("install: " + err.Error())
	}
	if st == 404 || st == 501 {
		return PassCheck(fmt.Sprintf("the target hosts no compute install (%d/%q); the row is required only of a peer that hosts COMPUTE (%s)", st, code, keepHeldReboundRef))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("install under L answered %d/%q, want 200 — the row below is unattributable", st, code))
	}
	held, err := keep(ctx, client, linkSig, client.IdentityEntity())
	if err != nil {
		return FailCheck("keep while installed: " + err.Error())
	}
	if held.status != 200 {
		return FailCheck(fmt.Sprintf("while the installation stands, keep of L's granter signature answered %d/%q, want 200: the installation does not retain its chain, so the rebinding below measures nothing", held.status, held.code))
	}
	bound, _, err := client.TreeGet(ctx, subgraphPath)
	if err != nil {
		return FailCheck(fmt.Sprintf("read the installation at %s: %v", subgraphPath, err))
	}
	var sg types.ComputeSubgraphData
	if bound.Type != types.TypeComputeSubgraph || ecf.Decode(bound.Data, &sg) != nil {
		return FailCheck(fmt.Sprintf("the installation at %s is a %q that does not decode as a compute subgraph", subgraphPath, bound.Type))
	}
	if sg.Status == "frozen" {
		return FailCheck(fmt.Sprintf("the installation at %s is already frozen, so rebinding it frozen changes nothing", subgraphPath))
	}
	sg.Status = "frozen"
	frozen, err := sg.ToEntity()
	if err != nil {
		return FailCheck("encode the frozen subgraph: " + err.Error())
	}
	if pst, pcode, err := putEntityAt(ctx, client, subgraphPath, frozen, nil); err != nil || pst != 200 {
		return FailCheck(fmt.Sprintf("rebind the installation at %s as frozen by a plain tree:put: %d/%q (%v), want 200 — the row needs a connection grant that writes there", subgraphPath, pst, pcode, err))
	}
	after, err := keep(ctx, client, linkSig, client.IdentityEntity())
	if err != nil {
		return FailCheck("keep after the rebinding: " + err.Error())
	}
	if after.status != 200 {
		return FailCheck(fmt.Sprintf("after the installation was rebound frozen, its grant and expression unchanged, keep of L's granter signature answered %d/%q, want 200: a rebinding that keeps its chain released it (companion DRAFT 10 item 6: a target stays held while an authority still bound relies on it)", after.status, after.code))
	}
	return PassCheck("the installation retained L (keep 200); rebound frozen by a plain tree:put, it still holds L (keep 200)")
}

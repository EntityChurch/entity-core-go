package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core C DRAFT 10 item 3c and §6 "a core retention ends at its event": the
// authority register and configure store at a caller's request is held while
// it is bound, and its retention ends when it is no longer bound — by the
// ending operation (unregister; a policy entry's removal, CAP-3) or by a
// replacement at the same pattern or key. Release is per target: a
// replacement whose chain still contains L releases nothing of it. Each arm
// is its own row so a failure names its operation. A peer that does not
// host the operation passes as not declared, as the D8 rows do.
const (
	rowKeepCoreRegisterEnds  = "signature_keep_core_retention_ends_at_unregister_or_replacement"
	rowKeepCoreConfigureEnds = "signature_keep_core_retention_ends_at_removal_or_replacement"
)

const keepCoreRegisterRef = "V7 §6.2, §6.5 as amended by post-0.8.3.30 C DRAFT 10 item 3c — its §6 row a core retention ends at its event: register of a handler whose grant chain contains a delegated link L that nothing else holds → keep of L's granter signature 200; unregister → 404 target_not_held. Replacement: a register at the same pattern whose chain does not contain L → 404; one whose chain contains L → 200. Since post-0.8.3.31-A DRAFT 1 §2.4 a remote caller's keep is answered held only at a path P where the target is bound, so every keep of L's granter signature here, naming a path the caller may read, is 404 target_not_held: the row drives the retained-only arm, and the release is not observable at a remote keep"

const keepCoreConfigureRef = "V7 §6.9a, §6.5 as amended by post-0.8.3.30 C DRAFT 10 item 3c — its §6 row a core retention ends at its event, for configure at one policy key: configure under a chain containing a delegated link L that nothing else holds → keep of L's granter signature 200; the entry's removal (CAP-3, a plain tree:put) → 404 target_not_held. Replacement: a configure at the same key whose chain does not contain L → 404; one whose chain contains L → 200. Since post-0.8.3.31-A DRAFT 1 §2.4 a remote caller's keep is answered held only at a path P where the target is bound, so every keep of L's granter signature here, naming a path the caller may read, is 404 target_not_held: the row drives the retained-only arm, and the release is not observable at a remote keep"

// coreRetentionLinks mints L, a link delegated from L, and an unrelated link,
// all over grant: the three chains the rows present.
func coreRetentionLinks(client *PeerClient, grant types.GrantEntry) (l, lSig, child, childSig, other, otherSig entity.Entity, err error) {
	if l, lSig, err = buildAttenuatedChildCap(client, grant); err != nil {
		return
	}
	childData := selfChildTokenData(client, grant)
	parent := l.ContentHash
	childData.Parent = &parent
	if lData, derr := types.CapabilityTokenDataFromEntity(l); derr == nil {
		childData.ExpiresAt = lData.ExpiresAt
	}
	if child, childSig, err = createCapabilityToken(childData, client.Keypair(), client.IdentityEntity()); err != nil {
		return
	}
	// Distinct from L by construction: two links minted from the same grant
	// in the same millisecond are one token.
	otherData := selfChildTokenData(client, grant)
	otherData.CreatedAt--
	other, otherSig, err = createCapabilityToken(otherData, client.Keypair(), client.IdentityEntity())
	if err == nil && other.ContentHash == l.ContentHash {
		err = fmt.Errorf("the unrelated link is L")
	}
	return
}

// delegatedCall sends op under a delegated link, with extras carried beside it.
func delegatedCall(client *PeerClient, link, linkSig entity.Entity, handlerPath, op string, params entity.Entity, target string, extras ...entity.Entity) (uint, string, error) {
	remote := string(client.RemotePeerID())
	env, err := buildDelegatedExecute(client, link, linkSig, fmt.Sprintf("entity://%s/%s", remote, handlerPath), op, params,
		&types.ResourceTarget{Targets: []string{"/" + remote + "/" + target}})
	if err != nil {
		return 0, "", err
	}
	for _, e := range extras {
		env.Included[e.ContentHash] = e
	}
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := extractStatusAndCode(respEnv)
	return st, code, err
}

// keepSays is one keep of sig. Since post-0.8.3.31-A DRAFT 1 §2.4 a remote
// caller's keep of a target retained and bound at no path is 404
// target_not_held at every stage (retainedNotHeld); want and why are kept to
// name the stage.
func keepSays(ctx context.Context, client *PeerClient, sig entity.Entity, stage string, _ uint, _ string) *CheckOutcome {
	return retainedNotHeld(ctx, client, sig, stage)
}

func probeKeepCoreRegisterEnds(ctx context.Context, client *PeerClient) CheckOutcome {
	remote := string(client.RemotePeerID())
	pattern := fmt.Sprintf("test/c10/%d", time.Now().UnixNano())
	target := "system/handler/" + pattern
	grant := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/handler"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + remote + "/" + target}},
		Operations: types.CapabilityScope{Include: []string{"register", "unregister"}},
	}
	l, lSig, child, childSig, other, otherSig, err := coreRetentionLinks(client, grant)
	if err != nil {
		return FailCheck("mint the links: " + err.Error())
	}
	reqEnt, err := types.RegisterRequestData{RequestedScope: []types.GrantEntry{}, Manifest: types.HandlerManifestData{
		Pattern: pattern, Name: pattern,
		Operations: map[string]types.HandlerOperationSpec{"go": {InputType: "primitive/any", OutputType: "primitive/any"}},
	}}.ToEntity()
	if err != nil {
		return FailCheck("build register-request: " + err.Error())
	}
	register := func(link, sig entity.Entity, extras ...entity.Entity) (uint, string, error) {
		return delegatedCall(client, link, sig, "system/handler", "register", reqEnt, target, extras...)
	}
	unregister := func() error { return unregisterHandler(ctx, client, remote, pattern) }

	st, code, err := register(l, lSig)
	if err != nil {
		return FailCheck("register under L: " + err.Error())
	}
	if st == 404 || st == 501 {
		// register is core (§9.1: behavioral presence of register on the
		// handlers handler), so a not-found is non-conformant at every
		// profile. This passed until 2026-11-10.
		return FailCheck(fmt.Sprintf("register answered %d/%q: system/handler register is a §9.1 MUST at every profile, so a not-found is a defect, not an absent surface (%s)", st, code, keepCoreRegisterRef))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("register under the delegated link L answered %d/%q, want 200 — the row needs a connection grant that registers at %s", st, code, target))
	}
	defer func() { _ = unregister() }()
	if o := keepSays(ctx, client, lSig, "while registered under L", 200, "the authority register stores is held while its grant is bound (core C item 3c), so the release below measures nothing"); o != nil {
		return *o
	}
	if err := unregister(); err != nil {
		return FailCheck("unregister: " + err.Error())
	}
	if o := keepSays(ctx, client, lSig, "after unregister", 404, "the retention outlived the grant it serves (core C DRAFT 10 item 3c)"); o != nil {
		return *o
	}
	if st, code, err := register(other, otherSig); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("re-register under a link not delegated from L: %d/%q (%v), want 200", st, code, err))
	}
	if o := keepSays(ctx, client, lSig, "after a register at the same pattern whose chain does not contain L", 404, "a replacement that does not rely on L holds nothing of it"); o != nil {
		return *o
	}
	if err := unregister(); err != nil {
		return FailCheck("unregister the replacement: " + err.Error())
	}
	if st, code, err := register(child, childSig, l, lSig); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("re-register under a link delegated from L: %d/%q (%v), want 200", st, code, err))
	}
	if o := keepSays(ctx, client, lSig, "after a register at the same pattern whose chain contains L", 200, "a target an authority still bound relies on stays held (per target)"); o != nil {
		return *o
	}
	return PassCheck("L retained by register and bound at no path: keep 404/target_not_held while registered, after unregister, and after re-registers with and without L")
}

func probeKeepCoreConfigureEnds(ctx context.Context, client *PeerClient) CheckOutcome {
	remote := string(client.RemotePeerID())
	kp, err := crypto.Generate()
	if err != nil {
		return FailCheck("mint a peer pattern: " + err.Error())
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return FailCheck("mint a peer pattern: " + err.Error())
	}
	key := hex.EncodeToString(id.ContentHash.Bytes()) // hex: never canonicalized
	target := "system/capability/policy/" + key
	grant := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + remote + "/" + target}},
		Operations: types.CapabilityScope{Include: []string{"configure"}},
	}
	l, lSig, child, childSig, other, otherSig, err := coreRetentionLinks(client, grant)
	if err != nil {
		return FailCheck("mint the links: " + err.Error())
	}
	params, err := types.CapabilityPolicyEntryData{PeerPattern: key, Grants: []types.GrantEntry{}, Notes: "validate-peer C DRAFT 10"}.ToEntity()
	if err != nil {
		return FailCheck("build policy-entry: " + err.Error())
	}
	configure := func(link, sig entity.Entity, extras ...entity.Entity) (uint, string, error) {
		return delegatedCall(client, link, sig, "system/capability", "configure", params, target, extras...)
	}
	remove := func() error {
		st, err := client.TreeRemove(ctx, target)
		if err != nil || st != 200 {
			return fmt.Errorf("remove the entry at %s by a plain tree:put: %d (%v), want 200 — the row needs a connection grant that writes there", target, st, err)
		}
		return nil
	}

	st, code, err := configure(l, lSig)
	if err != nil {
		return FailCheck("configure under L: " + err.Error())
	}
	if st == 404 || st == 501 {
		// configure is core (§11: the capability handler's delegate, revoke
		// and configure are core operations), so a not-found is
		// non-conformant at every profile. This passed until 2026-11-10.
		return FailCheck(fmt.Sprintf("configure answered %d/%q: system/capability configure is a core operation at every profile, so a not-found is a defect, not an absent surface (%s)", st, code, keepCoreConfigureRef))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("configure under the delegated link L answered %d/%q, want 200 — the row needs a connection grant that configures at %s", st, code, target))
	}
	defer func() { _, _ = client.TreeRemove(ctx, target) }()
	if o := keepSays(ctx, client, lSig, "while the entry configured under L is bound", 200, "the authority configure stores is held while the entry is bound (core C item 3c), so the release below measures nothing"); o != nil {
		return *o
	}
	if err := remove(); err != nil {
		return FailCheck(err.Error())
	}
	if o := keepSays(ctx, client, lSig, "after the entry's removal", 404, "the retention outlived the entry it serves (core C DRAFT 10 item 3c; CAP-3 removal is the ending operation)"); o != nil {
		return *o
	}
	if st, code, err := configure(other, otherSig); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("configure at the same key under a link not delegated from L: %d/%q (%v), want 200", st, code, err))
	}
	if o := keepSays(ctx, client, lSig, "after a configure at the same key whose chain does not contain L", 404, "a replacement that does not rely on L holds nothing of it"); o != nil {
		return *o
	}
	if st, code, err := configure(child, childSig, l, lSig); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("configure at the same key under a link delegated from L: %d/%q (%v), want 200", st, code, err))
	}
	if o := keepSays(ctx, client, lSig, "after a configure at the same key whose chain contains L", 200, "a target an authority still bound relies on stays held (per target)"); o != nil {
		return *o
	}
	if st, code, err := configure(other, otherSig); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("configure at the same key under a link not delegated from L, again: %d/%q (%v), want 200", st, code, err))
	}
	if o := keepSays(ctx, client, lSig, "after a configure at the same key replaced the entry that relied on L", 404, "a configure at the same key ends the replaced entry's retention (core C DRAFT 10 item 3c)"); o != nil {
		return *o
	}
	return PassCheck("L retained by configure and bound at no path: keep 404/target_not_held at every stage — configured, removed, replaced with and without L")
}

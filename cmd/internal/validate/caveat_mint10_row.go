package validate

import (
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowCaveatMint10 = "caveat_mint_request_left_with_no_lifetime_is_capability_expired"
	refCaveatMint10 = "core PROPOSAL-POST-0.8.4-N Am. 3 (section 12), its row CAVEAT-MINT-10 (ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's request rules 2 and 4) — system/capability:request for grants the presented leaf covers, presenting a leaf that carries {max_delegation_ttl: 0} → 403 capability_expired and no token minted (no issuance record): rule 4's clamp sets the lifetime and does not exempt the mint from rule 2. Control: the same request under a leaf carrying {max_delegation_ttl: 60000} → 200, the token's expires_at no later than its created_at + 60000"
)

func probeCaveatMint10(rig *caveatRig) CheckOutcome {
	if skip := securityAdmitArmed(rig.f); skip != "" {
		return SkipCheck(skip)
	}
	day := uint64(time.Now().UnixMilli()) + 86_400_000
	ttl, zero := uint64(60_000), uint64(0)

	ctlLink := caveatLink(&types.DelegationCaveats{MaxDelegationTTL: &ttl})
	ctlLink.expiresAt = &day
	ctl, err := rig.chain(ctlLink)
	if err != nil {
		return FailCheck("mint the control leaf: " + err.Error())
	}
	st, code, tok, _, err := rig.request(ctl, nil)
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("control: a request under a leaf carrying max_delegation_ttl 60000 answered %d/%q (%v), want 200 — the refusal arm cannot be attributed to the zero ttl (%s)", st, code, err, refCaveatMint10))
	}
	d, err := types.CapabilityTokenDataFromEntity(tok)
	if err != nil {
		return FailCheck("decode the control token: " + err.Error())
	}
	if d.ExpiresAt == nil || *d.ExpiresAt > d.CreatedAt+ttl {
		return FailCheck(fmt.Sprintf("control: the token's expires_at is %v with created_at %d, want no later than created_at + %d", d.ExpiresAt, d.CreatedAt, ttl))
	}

	link := caveatLink(&types.DelegationCaveats{MaxDelegationTTL: &zero})
	link.expiresAt = &day
	ch, err := rig.chain(link)
	if err != nil {
		return FailCheck("mint the leaf: " + err.Error())
	}
	reader := rig.f.recordWriter()
	before, _, err := reader.TreeListing(rig.ctx, fIssuedPrefix)
	if err != nil {
		return FailCheck("the issuance records cannot be listed, so \"no token minted\" is not measured: " + err.Error())
	}
	st, code, _, _, err = rig.request(ch, nil)
	if err != nil {
		return FailCheck("send: " + err.Error())
	}
	after, _, err := reader.TreeListing(rig.ctx, fIssuedPrefix)
	if err != nil {
		return FailCheck("the issuance records cannot be listed after the request: " + err.Error())
	}
	if st != 403 || code != "capability_expired" {
		return FailCheck(fmt.Sprintf("a request under a leaf carrying max_delegation_ttl 0 answered %d/%q, want 403/\"capability_expired\": the clamp leaves the token no lifetime, and rule 2 refuses it (%s)", st, code, refCaveatMint10))
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			return FailCheck(fmt.Sprintf("the refused request left an issuance record %s: a refused mint stores nothing (%s)", k, refCaveatMint10))
		}
	}
	return PassCheck("under max_delegation_ttl 0: 403 capability_expired, no issuance record; control (60000): 200, expires_at within created_at + 60000")
}

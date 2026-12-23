package validate

import (
	"fmt"
	"math"
	"time"

	"go.entitychurch.org/entity-core-go/core/types"
)

// A max_delegation_ttl past the representable range admits (keystone F372,
// K-21g-1; arch ruled admit, -21-h §3). §5.6 rule 3: a created_at + ttl term
// that is not representable is dropped, never saturated, and "contributes no
// ceiling". So the ttl test has nothing to refuse, and a request under such a
// leaf is admitted exactly as under a large representable one. Raising a
// ceiling never refuses what a lower one admits.
const (
	rowCaveatMintTTLOverflow = "caveat_mint_request_under_a_ttl_past_the_range_admits"
	refCaveatMintTTLOverflow = "ENTITY-CORE-PROTOCOL 0.8.4.18 §5.6 rule 3 (a term that is not representable is dropped, never saturated, and contributes no ceiling) and §5.7 mint_caveats (\"the ttl test passes by construction\"), as ruled for the text after the cut (keystone F372) — a request with ttl_ms 3600000 under a leaf carrying {max_delegation_ttl: 18446744073709551615} and expiring a day out answers 200, its token expiring exactly created_at + 3600000 and carrying no delegation_caveats. Control: the same request under {max_delegation_ttl: 1000000000000} answers the same"
)

func probeCaveatMintTTLOverflow(rig *caveatRig) CheckOutcome {
	day := uint64(time.Now().UnixMilli()) + 86_400_000
	hour := uint64(3_600_000)
	for _, ttl := range []uint64{1_000_000_000_000, math.MaxUint64} {
		ttl := ttl
		link := caveatLink(&types.DelegationCaveats{MaxDelegationTTL: &ttl})
		link.expiresAt = &day
		ch, err := rig.chain(link)
		if err != nil {
			return FailCheck("mint the leaf: " + err.Error())
		}
		st, code, tok, _, err := rig.request(ch, &hour)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("a request with ttl_ms %d under {max_delegation_ttl: %d} answered %d/%q (%v), want 200: a ttl past the range contributes no ceiling, and a higher ceiling never refuses what a lower one admits (%s)", hour, ttl, st, code, err, refCaveatMintTTLOverflow))
		}
		d, err := types.CapabilityTokenDataFromEntity(tok)
		if err != nil {
			return FailCheck("decode the token: " + err.Error())
		}
		if d.ExpiresAt == nil || *d.ExpiresAt != d.CreatedAt+hour {
			return FailCheck(fmt.Sprintf("under {max_delegation_ttl: %d} the token's expires_at is %v with created_at %d, want exactly created_at + %d", ttl, d.ExpiresAt, d.CreatedAt, hour))
		}
		if d.DelegationCaveats != nil {
			return FailCheck(fmt.Sprintf("under {max_delegation_ttl: %d} the token carries delegation_caveats %+v, want none", ttl, d.DelegationCaveats))
		}
	}
	return PassCheck("under max_delegation_ttl 2^64 − 1: 200, expires_at exactly created_at + 3600000, no caveat carried; control under 10^12: the same")
}

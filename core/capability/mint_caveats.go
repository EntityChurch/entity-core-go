package capability

import (
	"errors"
	"fmt"
	"math"

	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// MintCarry is what core -N rule 4 gives a mint at a caller's request
// (ENTITY-CORE-PROTOCOL §6.2 *Mints at a caller's request*, rule 4; §5.7
// `mint_caveats`, -N DRAFT 1): the max_delegation_depth the minted authority
// carries (nil: none in force), and the least max_delegation_ttl in force
// (nil: none), which clamps the minted lifetime and is not carried.
type MintCarry struct {
	Depth *uint64
	TTL   *uint64
}

// Caveats is the delegation_caveats a minted token carries: the depth that
// remains, and nothing else (-N §9 item 4: the ttl is a clamp, not a carry).
// Nil when no depth is in force, so a chain with no caveats mints none.
func (c MintCarry) Caveats() *types.DelegationCaveats {
	if c.Depth == nil {
		return nil
	}
	d := *c.Depth
	return &types.DelegationCaveats{MaxDelegationDepth: &d}
}

// ClampExpiry is rule 4's time half: expires_at no later than createdAt plus
// the least max_delegation_ttl in force (MIN_DEFINED with exp). The peer
// clamps; it never refuses on the ttl (-N §2 item 5). It binds what is held
// — a token, a handler's grant, a controller cap — never a policy entry,
// which no one holds (-N Am. 1 §10.3).
func (c MintCarry) ClampExpiry(createdAt uint64, exp *uint64) *uint64 {
	// A bound that overflows drops out, as §6.2 step 4's terms do
	// (clampMintExpiry): it bounds nothing a uint64 can hold (-N Am. 1
	// §10.3, R-A5).
	if c.TTL == nil || *c.TTL > math.MaxUint64-createdAt {
		return exp
	}
	bound := createdAt + *c.TTL
	if exp == nil || bound < *exp {
		return &bound
	}
	return exp
}

// ClampLifetime is ClampExpiry for a relative lifetime (the handshake's).
func (c MintCarry) ClampLifetime(lifetime *uint64) *uint64 {
	if c.TTL == nil {
		return lifetime
	}
	if lifetime == nil || *c.TTL < *lifetime {
		t := *c.TTL
		return &t
	}
	return lifetime
}

// ErrMintCaveatDenied is rule 4's refusal: a delegation caveat of the
// presented chain forbids the mint. Wire: 403 capability_denied (§5.2a).
var ErrMintCaveatDenied = fmt.Errorf("%w: a delegation caveat of the presented chain forbids the mint (§6.2 Mints at a caller's request, rule 4)", ecerrors.ErrCapabilityDenied)

// MintCaveats is §5.7 `mint_caveats(chain, created_at)` (core -N DRAFT 1 N1).
// chain is the presented capability's, [leaf, ..., root] (§5.5); for a
// handler's own mint, its grant followed by the chain the grant's
// minted_under names (ChainOf), so the mint stands one hop below the grant;
// for a token minted under a policy entry, the chain the entry's
// minted_under names, so the token stands where the entry stands. A hop is
// a holder (-N Am. 1 §10.2), and a mint at a caller's request stands under
// the caller's leaf whichever handler makes it (§10.5). The minted authority
// is read as a child of the chain's first link: each link
// chain[j] is its parent at depth j, the convention §5.5 calls
// check_delegation_caveats with. It returns ErrMintCaveatDenied where a link
// denies (with what it computed, for a caller that clamps rather than
// refuses), else what the minted authority carries.
//
// THE DEPTH ARITHMETIC LIVES HERE, and only here: the minted authority is
// j + 1 hops below chain[j], so it carries min over j of
// (max_delegation_depth_j − (j + 1)) — the draft's text (§5.7 mint_caveats;
// §9 item 1, modeled exact by formalization against D_j − j and
// D_j − (j + 2)). It is computed only after every link has admitted the
// child (-N Am. 4 13.2), so no term is negative: a link at which one would
// be has denied (j >= D_j). A denying chain carries depth 0 (§10.4: one with
// no hops left gives 0, and one that denies outright cannot yield more), so
// a caller that does not refuse never mints a depth read off a chain that
// denied.
//
// The caller decides the empty-grants exemption: a mint whose grants are
// empty is never refused for a caveat (-N rule 4, N-e).
func MintCaveats(chain []types.CapabilityTokenData, createdAt uint64) (MintCarry, error) {
	var carry MintCarry
	for _, link := range chain {
		c := link.DelegationCaveats
		if c == nil || c.Unread != "" {
			continue // a value not understood denies below
		}
		if c.MaxDelegationTTL != nil {
			if t := *c.MaxDelegationTTL; carry.TTL == nil || t < *carry.TTL {
				carry.TTL = &t
			}
		}
	}
	// The ttl bound alone: the mint's own expires_at is no later (§6.2).
	child := types.CapabilityTokenData{CreatedAt: createdAt}
	if carry.TTL != nil {
		exp := satAdd(createdAt, *carry.TTL)
		child.ExpiresAt = &exp
	}
	for j, link := range chain {
		if err := checkDelegationCaveats(link, child, j, true); err != nil {
			// The ttl is returned with the refusal, for a caller that does
			// not refuse (the handshake, -N §4.4): it still clamps by it.
			zero := uint64(0)
			carry.Depth = &zero
			return carry, fmt.Errorf("%w: link %d: %v", ErrMintCaveatDenied, j, err)
		}
	}
	// Admitted: j + 1 <= max_delegation_depth_j wherever it is present.
	for j, link := range chain {
		c := link.DelegationCaveats
		if c == nil || c.MaxDelegationDepth == nil {
			continue
		}
		left := *c.MaxDelegationDepth - (uint64(j) + 1)
		if carry.Depth == nil || left < *carry.Depth {
			carry.Depth = &left
		}
	}
	return carry, nil
}

// ChainOf is -N rule 4's chain_of(presented): the presented capability's
// chain, [leaf, ..., root] (§5.5), resolved through resolve; where its root
// carries minted_under (stored authority: a handler's grant, a token minted
// under a caller's), that chain follows it, so stored authority is bounded
// through the chain its minted_under names, which the minting peer keeps
// (§6.2 rule 3). A link that does not resolve or decode is an error: the
// caller refuses, never mints unbounded.
func ChainOf(presented entity.Entity, resolve EntityResolver) ([]types.CapabilityTokenData, error) {
	var out []types.CapabilityTokenData
	seen := map[hash.Hash]bool{}
	current := presented
	for {
		links, err := CollectAuthorityChain(current, resolve)
		if err != nil {
			return nil, err
		}
		for _, l := range links {
			if seen[l.ContentHash] {
				return nil, fmt.Errorf("%w: minted_under cycles at %s", ecerrors.ErrCapabilityDenied, l.ContentHash)
			}
			seen[l.ContentHash] = true
			d, err := DecodeCapability(l)
			if err != nil {
				return nil, err
			}
			out = append(out, d)
		}
		if len(out) > maxChainDepth {
			return nil, fmt.Errorf("%w: depth exceeded %d", ecerrors.ErrChainTooDeep, maxChainDepth)
		}
		root := out[len(out)-1]
		if root.MintedUnder == nil {
			return out, nil
		}
		next, ok := resolve(*root.MintedUnder)
		if !ok {
			return nil, ecerrors.ErrChainUnreachable
		}
		current = next
	}
}

// MintCaveatsFor is MintCaveats over ChainOf(presented). A chain that does
// not resolve is refused as the rule refuses (ErrMintCaveatDenied), so a
// caller maps one error to 403 capability_denied.
func MintCaveatsFor(presented entity.Entity, resolve EntityResolver, createdAt uint64) (MintCarry, error) {
	chain, err := ChainOf(presented, resolve)
	if err != nil {
		return MintCarry{}, fmt.Errorf("%w: the presented chain does not resolve: %v", ErrMintCaveatDenied, err)
	}
	return MintCaveats(chain, createdAt)
}

// IsMintCaveatDenied reports a rule-4 refusal.
func IsMintCaveatDenied(err error) bool { return errors.Is(err, ErrMintCaveatDenied) }

func satAdd(a, b uint64) uint64 {
	if b > math.MaxUint64-a {
		return math.MaxUint64
	}
	return a + b
}

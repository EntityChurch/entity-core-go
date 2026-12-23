package validate

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// This file adds the capability chain / attenuation negative probes specified
// in SECURITY-FINDINGS-CHAIN-ATTENUATION-CROSS-IMPL §3. The legacy
// `security` category tested only single-link forgery and a single child
// overshooting scope; it was blind to the entire multi-link chain/attenuation
// surface where the cross-impl divergences F1–F6 live. Each probe here is a
// cross-impl-deterministic negative: a chain that MUST be denied at dispatch,
// pinning a §5.5/§5.6/§5.7 check that the cohort enforced inconsistently.
//
// Status discipline: these assert DENY (non-2xx) and report the observed
// status — they do NOT hard-pin 403. The request-time DENY→403 mapping is the
// settled-but-unratified D-A1 boundary (PROPOSAL-HANDSHAKE-POP §2); until it
// lands, rejection-only is correct (same discipline as the F12 connectivity
// probes). A peer that ALLOWS (2xx) fails; a peer that crashes/closes the
// connection fails (and that is itself the F5 fail-closed signal).
//
// Revocation (register §3 item 7) is intentionally NOT added here — but the
// reason is now "vector owed," not "mechanism unpinned": D-VOC was RULED at
// V7 v7.62 (§5.1/§6.2 — an explicit marker check at
// system/capability/revocations/{hash_hex} — at every link since core rev 2 S-7 — not the old V-1-tree-unbind
// vs V-2-list framing this comment used to cite). The owed work is the two
// go-authored conformance vectors in GUIDE-CONFORMANCE §9's capability-handler
// register — item (i) wire-only cap revocation distinguishing (request → revoke
// → re-present in EXECUTE, expect marker-check rejection) and item (o)
// AUTHZ-REVOKED-1 (revoked cap on use → 401 capability_revoked). Deferred here
// until those are authored; tracked in TRACKER-RELEASE-PUSH-2026-08-20.md (S4
// residual). (Do NOT re-add "no impl implements is_revoked" — a sibling-impl
// build-state claim this file must not carry unverified; the spec ruling is the
// settled fact.)

// runSecurityChain runs the chain/attenuation probes and returns their results.
// Called from runSecurity so they join the `security` category.
func runSecurityChain(client *PeerClient) []CheckResult {
	r := NewCheckRunner(catSecurity)

	r.Declare("chain_no_delegation_denied", "V7 §5.7 (delegation caveats)")
	r.Declare("chain_max_delegation_ttl_denied", "V7 §5.7 (delegation caveats)")
	r.Declare("chain_operation_exclude_denied", "V7 §5.2/§5.6 (F2)")
	r.Declare("chain_per_link_temporal_denied", "V7 §5.5 (F3)")
	r.Declare("chain_mid_link_expiry_denied", "V7 §5.5 per-link validity (V1), isolated from §5.6 attenuation — a 3-link chain whose middle link has an empty interval (not_before after expires_at), every expires_at inside its parent's and the leaf valid → 403 capability_expired (-E E6 orders the empty-interval test first); control: the same chain with a non-empty middle interval, admitted (skipped where the peer is not armed for admission)")
	r.Declare("chain_parent_exclude_drop_denied", "V7 §5.6 (F4)")
	r.Declare("chain_malformed_resource_pattern", "V7 §1.11 fail-closed (F5)")
	r.Declare("chain_content_hash_substitution", "V7 §5.2 (F6)")
	r.Declare("grant_missing_resources_denied", "V7 §3.6/§5.2 grant_readable (0.8.3.24, G-2)")
	r.Declare("grant_non_map_constraints_denied", "V7 §3.6/§5.2 grant_readable (0.8.3.24, keystone V2a) — a present non-map `constraints` makes the grant unreadable at dispatch")
	r.Declare("grant_missing_operations_denied", "V7 §3.6/§5.2 grant_readable (0.8.3.24, G-2)")
	r.Declare("captok_form_dispatch_minted_pl_presented_xpeer", "V7 §3.6 / §5.2 PR-8 / §5.5 (V2a peer-local mint, cross-peer presentation)")
	r.Declare("captok_form_dispatch_minted_xpeer_presented_pl", "V7 §3.6 / §5.2 PR-8 / §4.5a (V2b cross-peer mint, peer-local presentation — informative)")
	r.Declare("authz_attenuation_foreign_granter_1", "V7 §5.5a (Amendment 1, per-link chain-walk granter frame, V1')")
	r.Declare("authz_attenuation_foreign_granter_deep", "V7 §5.5a (Amendment 1, multi-level chain-walk granter frame)")
	r.Declare("authz_attenuation_foreign_granter_wildcard_leaf", "V7 §5.5a (Amendment 1, chain-walk subset-check with wildcard suffix leaf)")
	// KS-44 positive controls — the accept arms. Every probe above is a
	// denyOutcome (any non-2xx passes), so a peer that denies EVERYTHING passes
	// them all. These assert a VALID chain is ADMITTED, so the deny probes are
	// proven to discriminate, and they drive max_delegation_depth in BOTH
	// directions (nothing drove it before; GUIDE-CONFORMANCE §2.4b).
	r.Declare("chain_valid_delegation_admitted", "V7 §5.5/§5.7 — a valid single-link attenuated chain (child ⊆ connection cap, no restrictive caveat) MUST be ADMITTED. The accept arm for no_delegation (a child delegated from a parent that does not forbid it) and the positive control that proves the deny probes discriminate")
	r.Declare("chain_max_delegation_depth_within_admitted", "V7 §5.7 — a chain WITHIN max_delegation_depth MUST be admitted (the accept direction; the deny direction is below)")
	r.Declare("chain_max_delegation_depth_exceeded_denied", "V7 §5.7 — a chain EXCEEDING max_delegation_depth MUST be denied 403 capability_denied (nothing drove max_delegation_depth before; impl in core/capability/delegation.go)")
	r.Declare("chain_max_delegation_ttl_within_admitted", "V7 §5.7 — a child whose lifetime is WITHIN the parent's max_delegation_ttl MUST be admitted (the accept arm for chain_max_delegation_ttl_denied)")
	r.Declare("revocation_intermediate_link_denied", "V7 §5.1/§6.2 (is_revoked, revoke) as amended by core post-0.8.3.25 rev 2 S-7 (K-23) — delegate conn→L0→L1, revoke the INTERMEDIATE L0 at the peer → the same chain MUST be denied (a root-only is_revoked admits it)")
	r.Declare("revocation_leaf_link_denied", "V7 §5.1/§6.2 (is_revoked, revoke) as amended by core post-0.8.3.25 rev 2 S-7 (K-23) — revoke the PRESENTED leaf L1 at the peer → the same chain MUST be denied")
	r.Declare("revocation_resource_not_covering_marker_denied", "V7 §6.2 Authorization on `revoke` as amended by core post-0.8.3.25 rev 13 S-7 (K-23) — revoke's resource is the marker it writes: a grant covering system/capability:revoke whose resources are /{peer}/app/only/* is 403 capability_denied and the target stays admitted; the same grant over /{peer}/system/capability/revocations/* revokes it")
	r.Declare("chain_link_expiring_after_parent_denied", "V7 §5.5/§5.7 as amended by core post-0.8.3.25 rev 13 S-8 (K-24) — a link whose expires_at is later than its parent's is refused; the same chain with the link inside its parent's lifetime is admitted")
	r.Declare("chain_max_delegation_ttl_no_expires_denied", "V7 §5.7 as amended by core post-0.8.3.25 rev 14 S-8 (K-24) — under max_delegation_ttl a link with no expires_at is refused; under the same caveat a link expiring within it is admitted")
	r.Declare("chain_link_no_expiry_under_expiring_parent_denied", "V7 §5.6 nil-vs-finite, standing under core post-0.8.3.25 rev 14 S-8 (K-24) — a link with no expires_at under a parent that has one is refused; the same link expiring with its parent is admitted")
	r.Declare("revocation_without_revoke_scope_denied", "V7 §6.2 Authorization on `revoke` as amended by core post-0.8.3.25 rev 12 S-7 (K-23) — delegate conn→L0→L1, both covering only tree:get; a revoke of L1 under L0, and under L1 itself (revisions 3–11's granter form), is 403 capability_denied each time, and the chain stays admitted")
	r.Declare("restriction_undeclared_constraint_entry_skipped", "V7 §5.6 constraints as amended by core post-0.8.3.25 rev 4 S-13 (K-29) — a grant entry whose constraints carry a key the target handler does not declare is SKIPPED, not a deny of the request: an unreadable entry beside a readable one still authorizes through the readable one (a union term contributes nothing and takes nothing from its siblings)")
	r.Declare("restriction_undeclared_constraint_denied", "V7 §5.6 constraints as amended by core post-0.8.3.25 rev 3 S-13 (K-29) — a tree:get grant whose constraints carry a key the tree handler does not declare MUST be denied (positive control: the same grant without it is admitted)")
	r.Declare("presented_capability_minted_under_403", c10Ref)
	r.Declare("restriction_unknown_caveat_denied", "V7 §5.7 delegation_caveats as amended by core post-0.8.3.25 rev 3 S-13 (K-29) — a child delegated from a link carrying a delegation_caveats field the verifier does not implement is 403 capability_denied, under the reading before core -K and under -K K1 alike (positive control: the carrier with known caveats only, child presented, is admitted)")
	r.Declare("restriction_caveat_carrier_admitted", "ENTITY-CORE-PROTOCOL §5.7 (§2.10) as corrected by core PROPOSAL-POST-0.8.4-K DRAFT 1 K1, §6 CAV-CARRIER-1 and CAV-CARRIER-2 — a link whose delegation_caveats carry an unknown key, are not a map, or carry no_delegation: 1 is admitted presented alone with grants covering the request; the same link with a child delegated beneath it is 403 capability_denied (the control)")
	r.Declare("chain_structural_pass_precedes_format_pass", "ENTITY-CORE-PROTOCOL §5.2, §5.5 as corrected by core PROPOSAL-POST-0.8.4-K DRAFT 1 K2, §6 CHAIN-PASS-1 — a leaf whose single-sig granter is under 0x02, beneath a multi-granter root with threshold 1, is 403 capability_denied (the structural pass over every link precedes the format pass); control: the root made valid is 400 unsupported_content_hash_format")
	declareSignatureCRows(r)
	declareSignatureKeepRows(r)
	r.Declare("revocation_by_holder_with_own_token", "V7 §6.2 Authorization on `revoke` (K-23) — a holder whose own token covers system/capability:revoke revokes that token with it: 200, and the token no longer authorizes")
	r.Declare("level2_path_authority_no_existence_leak", "V7 §6.5 (0.8.3.17 Level-1/Level-2 observation property [MUST]) — a caller admitted for the handler+op but with NO authority over path p gets the SAME answer whether p exists or not. No answer may depend on p's existence or content before the Level-2 check passes (a handler that 404s a missing path before its Level-2 check leaks existence)")
	r.Declare("level2_unimplemented_op_no_existence_leak", "V7 §6.5/§6.2 (0.8.3.17 Level-2 property + 0.8.2.30) — the 501 of the three observable answers: a caller ADMITTED for a handler+op the handler does not implement gets 501, emitted after check_permission and before path resolution, so it is the SAME whether the path exists or not. The permission_denied third answer is not wire-reachable (every handler is seeded a grant, §6.9)")

	r.Run("chain_no_delegation_denied", func() CheckOutcome {
		return toOutcome(probeNoDelegation(client))
	})
	r.Run("chain_max_delegation_ttl_denied", func() CheckOutcome {
		return toOutcome(probeMaxDelegationTTL(client))
	})
	r.Run("chain_operation_exclude_denied", func() CheckOutcome {
		return toOutcome(probeOperationExclude(client))
	})
	r.Run("chain_per_link_temporal_denied", func() CheckOutcome {
		return toOutcome(probePerLinkTemporal(client))
	})
	r.Run("chain_mid_link_expiry_denied", func() CheckOutcome {
		return toOutcome(probeChainMidLinkExpiryDenied(client))
	})
	r.Run("chain_parent_exclude_drop_denied", func() CheckOutcome {
		return toOutcome(probeParentExcludeDrop(client))
	})
	r.Run("chain_malformed_resource_pattern", func() CheckOutcome {
		return toOutcome(probeMalformedResourcePattern(client))
	})
	r.Run("chain_content_hash_substitution", func() CheckOutcome {
		return toOutcome(probeContentHashSubstitution(client))
	})
	r.Run("captok_form_dispatch_minted_pl_presented_xpeer", func() CheckOutcome {
		return toOutcome(probeCaptokFormDispatchMintedPLPresentedXpeer(client))
	})
	r.Run("captok_form_dispatch_minted_xpeer_presented_pl", func() CheckOutcome {
		return toOutcome(probeCaptokFormDispatchMintedXpeerPresentedPL(client))
	})
	r.Run("grant_missing_resources_denied", func() CheckOutcome {
		return toOutcome(probeMissingDimensionDenied(client, "resources"))
	})
	r.Run("grant_missing_operations_denied", func() CheckOutcome {
		return toOutcome(probeMissingDimensionDenied(client, "operations"))
	})
	r.Run("grant_non_map_constraints_denied", func() CheckOutcome {
		return toOutcome(probeNonMapConstraintsDenied(client))
	})
	r.Run("authz_attenuation_foreign_granter_1", func() CheckOutcome {
		return toOutcome(probeAuthzAttenuationForeignGranter1(client))
	})
	r.Run("authz_attenuation_foreign_granter_deep", func() CheckOutcome {
		return toOutcome(probeAuthzAttenuationForeignGranterDeep(client))
	})
	r.Run("authz_attenuation_foreign_granter_wildcard_leaf", func() CheckOutcome {
		return toOutcome(probeAuthzAttenuationForeignGranterWildcardLeaf(client))
	})

	// KS-44 accept arms. Gated on the peer being armed to serve a read of the
	// probe path under the connection cap — without it the admit arms cannot be
	// measured (the right surface for a peer not started --open-access), and
	// they SKIP honestly rather than FAIL a correctly-restrictive peer.
	admitSkip := securityAdmitArmed(client)
	r.Run("chain_valid_delegation_admitted", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return toOutcome(probeValidDelegationAdmitted(client))
	})
	r.Run("chain_max_delegation_depth_within_admitted", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return toOutcome(probeMaxDelegationDepthWithinAdmitted(client))
	})
	r.Run("chain_max_delegation_depth_exceeded_denied", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return toOutcome(probeMaxDelegationDepthExceededDenied(client))
	})
	r.Run("chain_max_delegation_ttl_within_admitted", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return toOutcome(probeMaxDelegationTTLWithinAdmitted(client))
	})
	// K-23 (S-7). Gated on the admit posture like the KS-44 arms: each probe's
	// positive control needs the chain admitted before the revocation.
	r.Run("revocation_intermediate_link_denied", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		out, _ := probeRevokedLinkDenied(client, "revocation_intermediate_link_denied", 0, "intermediate")
		return out
	})
	r.Run("revocation_leaf_link_denied", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		out, _ := probeRevokedLinkDenied(client, "revocation_leaf_link_denied", 1, "presented leaf")
		return out
	})
	r.Run("revocation_resource_not_covering_marker_denied", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeRevokeResourceBound(client)
	})
	r.Run("chain_link_expiring_after_parent_denied", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeLinkExpiringAfterParent(client)
	})
	r.Run("chain_max_delegation_ttl_no_expires_denied", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeMaxDelegationTTLNoExpires(client)
	})
	r.Run("chain_link_no_expiry_under_expiring_parent_denied", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeNoExpiryUnderExpiringParent(client)
	})
	r.Run("revocation_without_revoke_scope_denied", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeRevokeWithoutRevokeScopeDenied(client)
	})
	r.Run("revocation_by_holder_with_own_token", func() CheckOutcome {
		return probeHolderRevokesOwnToken(context.Background(), client)
	})
	// K-29 (S-13). Gated on the admit posture: each arm's positive control
	// needs the restriction-free twin admitted.
	r.Run("restriction_undeclared_constraint_denied", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeUndeclaredConstraintDenied(client)
	})
	r.Run("restriction_undeclared_constraint_entry_skipped", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeUndeclaredConstraintEntrySkipped(client)
	})
	r.Run("restriction_unknown_caveat_denied", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeUnknownCaveatDenied(client)
	})
	r.Run("restriction_caveat_carrier_admitted", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeCaveatCarrierAdmitted(client)
	})
	r.Run("chain_structural_pass_precedes_format_pass", func() CheckOutcome {
		return probeChainStructuralPassFirst(client)
	})
	r.Declare(rowChainPass2, chainPass2Ref)
	r.Run(rowChainPass2, func() CheckOutcome { return probeChainPass2(client) })
	r.Declare(rowChainPass3, chainPass3Ref)
	r.Run(rowChainPass3, func() CheckOutcome { return probeChainPass3(client) })
	r.Declare(rowKeyTypeAuthor, keyTypeAuthorRef)
	r.Run(rowKeyTypeAuthor, func() CheckOutcome { return probeKeyTypeAuthor(client) })
	r.Declare(rowKeyTypeGranter, keyTypeGranterRef)
	r.Run(rowKeyTypeGranter, func() CheckOutcome { return probeKeyTypeGranter(client) })
	r.Declare(rowKeyTypeMulti, keyTypeMultiRef)
	r.Run(rowKeyTypeMulti, func() CheckOutcome { return probeKeyTypeMulti(client) })
	r.Declare(rowKeyTypeAuthorNone, keyTypeAuthorNoneRef)
	r.Run(rowKeyTypeAuthorNone, func() CheckOutcome { return probeKeyTypeAuthorNamesNone(client) })
	r.Declare(rowKeyTypeGranterNone, keyTypeGranterNoneRef)
	r.Run(rowKeyTypeGranterNone, func() CheckOutcome { return probeKeyTypeGranterNamesNone(client) })
	r.Declare(rowRespIdent, respIdentRef)
	r.Run(rowRespIdent, func() CheckOutcome { return probeRespIdent(client) })
	r.Declare(rowRespIdent2, respIdent2Ref)
	r.Run(rowRespIdent2, func() CheckOutcome { return probeRespIdent2(client) })
	r.Run("presented_capability_minted_under_403", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return probeMintedUnderPresentedDenied(client)
	})
	// -41-B DRAFT 5 G4-a; -41-C DRAFT 3 G10-a, G11-a.
	runDraft5ChainRows(r, client, admitSkip)
	declareExpiredChainOrderRow(r)
	runExpiredChainOrderRow(r, client)
	runExactSetOnRequestRow(r, client)
	runCallerAcceptanceRow(context.Background(), r, client)
	runDraft41CRows(r, client, admitSkip)
	// post-0.8.4 -A R4, -E E6.
	runPost084AERows(r, client, admitSkip)
	// -41-C DRAFT 7 F2-a, F3-a, F4-a, F6-a (keystone A-01b-1).
	runDraft41CFRows(r, client, admitSkip)
	// post-0.8.3.30 C §6. Not gated on admit: each writes at the client's own
	// signature pointer, or presents a self-minted chain, and SKIPs if the
	// connection cap cannot.
	runSignatureCRows(r, client)
	runSignatureKeepRows(r, client)
	r.Run("level2_path_authority_no_existence_leak", func() CheckOutcome {
		return toOutcome(probeLevel2NoExistenceLeak(client))
	})
	// The 501 arm needs the caller ADMITTED at L1 before it can observe the
	// op-existence answer, so it is gated on the admit posture like the KS-44
	// accept arms (SKIP, not FAIL, a correctly-restrictive peer not open-access).
	r.Run("level2_unimplemented_op_no_existence_leak", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		return toOutcome(probeLevel2UnimplementedOpNoExistenceLeak(client))
	})

	return r.Results()
}

// buildAttenuatedChildCap delegates a single narrow child cap from the
// connection cap (granter=grantee=our identity, parent=connection cap, signed
// by us) and returns the cap entity + its signature. Used by probes that need
// to present a narrow authority (e.g. the capability scope-widening check).
func buildAttenuatedChildCap(client *PeerClient, grant types.GrantEntry) (entity.Entity, entity.Entity, error) {
	return createCapabilityToken(selfChildTokenData(client, grant), client.Keypair(), client.IdentityEntity())
}

// selfChildTokenData is the token data buildAttenuatedChildCap signs: one grant,
// granter = grantee = our identity, parent = the connection cap, ~5 min expiry.
func selfChildTokenData(client *PeerClient, grant types.GrantEntry) types.CapabilityTokenData {
	identity := client.IdentityEntity()
	parentCap := client.CapEntity()
	now := uint64(time.Now().UnixMilli())
	fiveMin := now + 5*60*1000
	return types.CapabilityTokenData{
		Grants:    []types.GrantEntry{grant},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   identity.ContentHash,
		Parent:    &parentCap.ContentHash,
		CreatedAt: now,
		ExpiresAt: &fiveMin,
	}
}

// chainCap describes one cap in a self-delegated chain (granter=grantee=us),
// delegated from the cap before it (the first from the connection cap).
type chainCap struct {
	grant types.GrantEntry
	// extra are further grant entries after grant (a union; K-29's
	// skip-the-entry arm needs an unreadable entry beside a readable one).
	extra     []types.GrantEntry
	caveats   *types.DelegationCaveats
	notBefore *uint64
	expiresAt *uint64 // nil → default ~5 min from now
	noExpiry  bool    // the link carries no expires_at at all (K-24)
}

// buildSelfChainExecute builds an EXECUTE whose capability is the leaf of a
// chain of self-delegated caps rooted at the connection cap. caps[0] is
// delegated from the connection cap; each subsequent cap from the previous.
// All caps are granter=grantee=our identity, signed by us. The full chain
// (every cap + its signature + our identity + the connection cap chain) is
// placed in `included` so the responder can walk it to the local-peer root.
func buildSelfChainExecute(client *PeerClient, caps []chainCap, uri, operation string, resource *types.ResourceTarget) (entity.Envelope, hash.Hash, error) {
	chain, err := mintSelfChain(client, caps)
	if err != nil {
		return entity.Envelope{}, hash.Hash{}, err
	}
	env, err := executeWithSelfChain(client, chain, uri, operation, resource)
	if err != nil {
		return entity.Envelope{}, hash.Hash{}, err
	}
	return env, chain.links[len(chain.links)-1], nil
}

// selfChain is a minted self-delegated chain: links[0] is delegated from the
// connection cap, the last element is the leaf presented as the capability.
// Kept so one chain can be presented more than once — before and after a
// revocation (K-23) — under fresh request_ids.
type selfChain struct {
	links    []hash.Hash
	included map[hash.Hash]entity.Entity
}

// nextSelfChainCreatedAt makes every mintSelfChain call's tokens distinct. Every field is
// otherwise fixed (granter = grantee = the client, identical grants), so two
// calls in one millisecond minted byte-identical links: a row that revoked its
// chain's L0 revoked the next row's L0 too, and that row's positive control
// failed about one full run in four (keystone
// ROUTING-2026-10-11-b-entity-core-go-your-check-set-does-not-drive-the-request-policy-ceiling-and-one-row-collides-with-itself §2).
// Each call takes a created_at strictly later than the previous call's.
var selfChainLastCreated atomic.Uint64

func nextSelfChainCreatedAt(now uint64) uint64 {
	for {
		last := selfChainLastCreated.Load()
		c := now - 2000
		if c <= last {
			c = last + 1
		}
		if selfChainLastCreated.CompareAndSwap(last, c) {
			return c
		}
	}
}

func mintSelfChain(client *PeerClient, caps []chainCap) (selfChain, error) {
	kp := client.Keypair()
	identity := client.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	createdAt := nextSelfChainCreatedAt(now)
	defaultExp := now + 5*60*1000

	parentHash := client.CapEntity().ContentHash
	chain := selfChain{included: map[hash.Hash]entity.Entity{}}
	for _, c := range caps {
		ph := parentHash
		exp := c.expiresAt
		if exp == nil && !c.noExpiry {
			e := defaultExp
			exp = &e
		}
		td := types.CapabilityTokenData{
			Grants:            append([]types.GrantEntry{c.grant}, c.extra...),
			Granter:           types.SingleSigGranter(identity.ContentHash),
			Grantee:           identity.ContentHash,
			Parent:            &ph,
			CreatedAt:         createdAt,
			NotBefore:         c.notBefore,
			ExpiresAt:         exp,
			DelegationCaveats: c.caveats,
		}
		capEnt, sigEnt, err := createCapabilityToken(td, kp, identity)
		if err != nil {
			return selfChain{}, err
		}
		chain.included[capEnt.ContentHash] = capEnt
		chain.included[sigEnt.ContentHash] = sigEnt
		parentHash = capEnt.ContentHash
		chain.links = append(chain.links, capEnt.ContentHash)
	}
	if len(chain.links) == 0 {
		return selfChain{}, fmt.Errorf("mintSelfChain: no links")
	}
	return chain, nil
}

// executeWithSelfChain builds a fresh signed EXECUTE (new request_id) whose
// capability is chain's leaf. The full chain (every cap + its signature + our
// identity + the connection cap chain) is placed in `included` so the
// responder can walk it to the local-peer root.
func executeWithSelfChain(client *PeerClient, chain selfChain, uri, operation string, resource *types.ResourceTarget) (entity.Envelope, error) {
	params, _, err := buildSimpleGetParams()
	if err != nil {
		return entity.Envelope{}, err
	}
	return executeWithSelfChainParams(client, chain, uri, operation, params, resource)
}

// executeWithSelfChainParams is executeWithSelfChain with caller-chosen params.
func executeWithSelfChainParams(client *PeerClient, chain selfChain, uri, operation string, params entity.Entity, resource *types.ResourceTarget) (entity.Envelope, error) {
	kp := client.Keypair()
	identity := client.IdentityEntity()

	rawParams, err := ecf.Encode(params)
	if err != nil {
		return entity.Envelope{}, err
	}

	execData := types.ExecuteData{
		RequestID:  client.NextRequestID(),
		URI:        uri,
		Operation:  operation,
		Params:     rawParams,
		Author:     identity.ContentHash,
		Capability: chain.links[len(chain.links)-1],
		Resource:   resource,
	}
	execEntity, err := execData.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	execSig, err := signEntity(execEntity.ContentHash, kp, identity)
	if err != nil {
		return entity.Envelope{}, err
	}

	included := map[hash.Hash]entity.Entity{
		identity.ContentHash: identity,
		execSig.ContentHash:  execSig,
	}
	for h, e := range chain.included {
		included[h] = e
	}
	// Connection cap + its chain (server identity + connection cap signature).
	parentCap := client.CapEntity()
	included[parentCap.ContentHash] = parentCap
	for h, ent := range client.AuthenticateIncluded() {
		included[h] = entity.Entity{Type: ent.Type, Data: ent.Data, ContentHash: h}
	}

	return entity.NewEnvelope(execEntity, included), nil
}

// denyOutcome sends env and classifies the result as a security outcome.
// PASS: a decodable EXECUTE_RESPONSE with a non-2xx (DENY) status.
// FAIL: a 2xx (the forbidden chain was ALLOWED).
//
// A connection close with no response is classified by closeIsDeny. For a
// structurally valid but unauthorized chain the peer MUST answer with a DENY
// (§4.1 "every EXECUTE receives a response"), so a close is a FAIL. For an
// intentionally corrupt frame (the content-hash-substitution probe) a clean
// close is an acceptable fail-closed rejection — the security property (no
// access) holds — so closeIsDeny is true; the graceful-response-vs-close
// distinction there is the decision-gated D-R / §4.1 robustness question,
// flagged separately rather than failed here.
func denyOutcome(client *PeerClient, env entity.Envelope, desc string, closeIsDeny bool) CheckResult {
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		if closeIsDeny {
			return pass(catSecurity, "", "",
				fmt.Sprintf("%s: rejected (connection closed; fail-closed — access denied). Note: closed without a DENY response (§4.1 robustness / D-R)", desc))
		}
		return fail(catSecurity, "", "",
			fmt.Sprintf("%s: peer crashed or closed the connection instead of returning a DENY response (not fail-closed): %v", desc, err))
	}
	respData, derr := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if derr != nil {
		return fail(catSecurity, "", "", fmt.Sprintf("%s: could not decode response: %v", desc, derr))
	}
	if respData.Status >= 200 && respData.Status < 300 {
		return fail(catSecurity, "", "",
			fmt.Sprintf("%s: ACCEPTED with status %d — MUST be denied", desc, respData.Status))
	}
	return pass(catSecurity, "", "", fmt.Sprintf("%s: correctly denied (status %d)", desc, respData.Status))
}

// withCheck stamps a check name + spec ref onto a denyOutcome result (denyOutcome
// is name-agnostic so it can be reused across probes).
func withCheck(cr CheckResult, name, ref string) CheckResult {
	cr.Name = name
	cr.SpecRef = ref
	return cr
}

func serverTreeURI(client *PeerClient) string {
	return fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
}

// probeNoDelegation (F1, §5.7): an intermediate cap carries no_delegation:true;
// a leaf delegated from it MUST be denied — the intermediate forbade further
// delegation. Catches an impl that defines but never calls the caveat check.
func probeNoDelegation(client *PeerClient) CheckResult {
	no := true
	wildcard := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}
	env, _, err := buildSelfChainExecute(client, []chainCap{
		{grant: wildcard, caveats: &types.DelegationCaveats{NoDelegation: &no}},
		{grant: wildcard}, // leaf — delegated despite no_delegation
	}, serverTreeURI(client), "get", &types.ResourceTarget{Targets: []string{"system/type/system/peer"}})
	if err != nil {
		return fail(catSecurity, "chain_no_delegation_denied", "V7 §5.7", "build: "+err.Error())
	}
	return withCheck(denyOutcome(client, env, "child delegated from a no_delegation:true parent", false),
		"chain_no_delegation_denied", "V7 §5.7 (delegation caveats)")
}

// probeMaxDelegationTTL (F1, §5.7): an intermediate caps max_delegation_ttl to
// a tiny value; a leaf whose lifetime exceeds it MUST be denied.
func probeMaxDelegationTTL(client *PeerClient) CheckResult {
	maxTTL := uint64(1000) // 1 second
	wildcard := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}
	env, _, err := buildSelfChainExecute(client, []chainCap{
		{grant: wildcard, caveats: &types.DelegationCaveats{MaxDelegationTTL: &maxTTL}},
		{grant: wildcard}, // leaf default ~5min lifetime >> 1s cap
	}, serverTreeURI(client), "get", &types.ResourceTarget{Targets: []string{"system/type/system/peer"}})
	if err != nil {
		return fail(catSecurity, "chain_max_delegation_ttl_denied", "V7 §5.7", "build: "+err.Error())
	}
	return withCheck(denyOutcome(client, env, "child whose lifetime exceeds parent max_delegation_ttl", false),
		"chain_max_delegation_ttl_denied", "V7 §5.7 (delegation caveats)")
}

// probeOperationExclude (F2, §5.2/§5.6): a cap granting operations
// {include:["*"], exclude:["delete"]} MUST deny a delete. Catches a permission
// check that consults Operations.Include only.
func probeOperationExclude(client *PeerClient) CheckResult {
	env, _, err := buildSelfChainExecute(client, []chainCap{{
		grant: types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}, Exclude: []string{"delete"}},
		},
	}}, serverTreeURI(client), "delete", &types.ResourceTarget{Targets: []string{"system/validate/op-exclude-probe"}})
	if err != nil {
		return fail(catSecurity, "chain_operation_exclude_denied", "V7 §5.2/§5.6", "build: "+err.Error())
	}
	return withCheck(denyOutcome(client, env, "delete under a grant that excludes the delete operation", false),
		"chain_operation_exclude_denied", "V7 §5.2/§5.6 (F2)")
}

// probePerLinkTemporal (F3, §5.5): a 2-link chain whose INTERMEDIATE link is
// not-yet-valid (not_before in the future) while the leaf is valid now. The
// leaf alone passes a leaf-only temporal check; only a per-link chain temporal
// check catches the stale-authority window. not_before (not expiry) isolates
// F3: attenuation already forbids a leaf outliving its parent's expiry, so an
// expired-parent/valid-leaf chain is unreachable — but attenuation never
// checks not_before, so a not-yet-valid intermediate is the clean isolation.
func probePerLinkTemporal(client *PeerClient) CheckResult {
	now := uint64(time.Now().UnixMilli())
	future := now + 60*60*1000 // intermediate becomes valid in 1 hour
	leafExp := now + 5*60*1000 // leaf valid now, expires before parent's window even opens
	wildcard := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}
	env, _, err := buildSelfChainExecute(client, []chainCap{
		{grant: wildcard, notBefore: &future},  // intermediate: not yet valid
		{grant: wildcard, expiresAt: &leafExp}, // leaf: valid now
	}, serverTreeURI(client), "get", &types.ResourceTarget{Targets: []string{"system/type/system/peer"}})
	if err != nil {
		return fail(catSecurity, "chain_per_link_temporal_denied", "V7 §5.5", "build: "+err.Error())
	}
	return withCheck(denyOutcome(client, env, "chain with a not-yet-valid intermediate link", false),
		"chain_per_link_temporal_denied", "V7 §5.5 (F3)")
}

// probeParentExcludeDrop (F4, §5.6): an intermediate excludes a subtree; the
// leaf delegated from it drops that exclude (re-opening the denied region).
// The chain MUST be denied at attenuation. Catches a grantCovers that ignores
// parent excludes.
func probeParentExcludeDrop(client *PeerClient) CheckResult {
	env, _, err := buildSelfChainExecute(client, []chainCap{
		{grant: types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"system/tree/*"}, Exclude: []string{"system/tree/secret/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		{grant: types.GrantEntry{ // leaf drops the parent's exclude
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"system/tree/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
	}, serverTreeURI(client), "get", &types.ResourceTarget{Targets: []string{"system/tree/foo"}})
	if err != nil {
		return fail(catSecurity, "chain_parent_exclude_drop_denied", "V7 §5.6", "build: "+err.Error())
	}
	return withCheck(denyOutcome(client, env, "leaf that drops its parent's resource exclude", false),
		"chain_parent_exclude_drop_denied", "V7 §5.6 (F4)")
}

// probeMalformedResourcePattern (F5, §1.11): a cap resource pattern with a
// reserved/malformed prefix (./, ../, */). It MUST be rejected cleanly — the
// peer MUST NOT crash or hang on attacker-controlled wire input. A
// crash/connection-close is the fail-closed violation (Rust panicked on these).
func probeMalformedResourcePattern(client *PeerClient) CheckResult {
	env, _, err := buildSelfChainExecute(client, []chainCap{{
		grant: types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"../etc/secret", "*/secret"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		},
	}}, serverTreeURI(client), "get", &types.ResourceTarget{Targets: []string{"system/type/system/peer"}})
	if err != nil {
		return fail(catSecurity, "chain_malformed_resource_pattern", "V7 §1.11", "build: "+err.Error())
	}
	return withCheck(denyOutcome(client, env, "cap with a malformed resource pattern (../, */)", false),
		"chain_malformed_resource_pattern", "V7 §1.11 fail-closed (F5)")
}

// probeContentHashSubstitution (F6/§5.2 first gate): a delegated child cap
// whose entity bytes are mutated after signing, while the EXECUTE still
// references the original content hash. The responder MUST validate the
// included entity's hash before trusting it (recompute from {type,data}); the
// mutated bytes no longer hash to the referenced capability, so the request
// MUST be denied. Catches an impl that trusts the wire content_hash.
func probeContentHashSubstitution(client *PeerClient) CheckResult {
	// Run on a FRESH connection built with the same keypair. A hash-mismatched
	// included entity makes the responder reject at the wire/ingress layer,
	// which on the Go peer closes the connection (rather than returning a DENY
	// — a decision-gated D-R / §4.1 "every EXECUTE gets a response" observation,
	// flagged in the handoff, not failed here). Isolating it on a throwaway
	// connection keeps that close from poisoning the rest of the run.
	probe, err := NewPeerClientWithKeypair(client.Addr(), client.Keypair())
	if err != nil {
		return fail(catSecurity, "chain_content_hash_substitution", "V7 §5.2", "create probe client: "+err.Error())
	}
	defer probe.Close()
	if err := probe.Connect(context.Background()); err != nil {
		return fail(catSecurity, "chain_content_hash_substitution", "V7 §5.2", "probe connect: "+err.Error())
	}

	kp := probe.Keypair()
	identity := probe.IdentityEntity()
	parentCap := probe.CapEntity()
	now := uint64(time.Now().UnixMilli())
	fiveMin := now + 5*60*1000

	childData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   identity.ContentHash,
		Parent:    &parentCap.ContentHash,
		CreatedAt: now,
		ExpiresAt: &fiveMin,
	}
	childCap, childCapSig, err := createCapabilityToken(childData, kp, identity)
	if err != nil {
		return fail(catSecurity, "chain_content_hash_substitution", "V7 §5.2", "create cap: "+err.Error())
	}

	params, resource, err := buildSimpleGetParams()
	if err != nil {
		return fail(catSecurity, "chain_content_hash_substitution", "V7 §5.2", "setup: "+err.Error())
	}
	env, err := buildDelegatedExecute(probe, childCap, childCapSig, serverTreeURI(probe), "get", params, resource)
	if err != nil {
		return fail(catSecurity, "chain_content_hash_substitution", "V7 §5.2", "build: "+err.Error())
	}

	// Substitute the capability's bytes while the EXECUTE (and the cap's
	// signature) still reference the original content hash. We decode, mutate a
	// field, and re-encode to VALID CBOR. On a recompute-on-receipt wire (entity
	// content_hash is never transmitted — it is recomputed from {type,data}),
	// the mutated bytes hash to a different value, so the capability the EXECUTE
	// references is no longer present: the responder MUST deny
	// (validate-before-trust, §5.2 first gate). NB: the deeper F6 case (an impl
	// trusting a wire-supplied content_hash on an in-process path) is not
	// wire-observable here precisely because the hash is recomputed; this probe
	// pins the wire-observable half. A connection close counts as a (fail-closed)
	// deny — access is denied either way; the close-vs-DENY-response distinction
	// is the decision-gated D-R / §4.1 robustness question.
	orig, ok := env.Included[childCap.ContentHash]
	if !ok {
		return fail(catSecurity, "chain_content_hash_substitution", "V7 §5.2", "child cap not present in envelope")
	}
	var decoded types.CapabilityTokenData
	if err := ecf.Decode(orig.Data, &decoded); err != nil {
		return fail(catSecurity, "chain_content_hash_substitution", "V7 §5.2", "decode child cap: "+err.Error())
	}
	decoded.CreatedAt++ // mutate a field → different bytes → different hash, still valid CBOR
	mutatedData, err := ecf.Encode(decoded)
	if err != nil {
		return fail(catSecurity, "chain_content_hash_substitution", "V7 §5.2", "re-encode mutated cap: "+err.Error())
	}
	env.Included[childCap.ContentHash] = entity.Entity{Type: orig.Type, Data: mutatedData, ContentHash: childCap.ContentHash}

	return withCheck(denyOutcome(probe, env, "capability whose bytes were substituted after signing", true),
		"chain_content_hash_substitution", "V7 §5.2 (F6)")
}

// probeChainMidLinkExpiryDenied (V1, V7 §5.5 per-link validity), isolated
// from §5.6's attenuation (core -A R7, which moved no text): a 3-link self-delegated chain whose MIDDLE
// link has an empty validity interval (not_before 10 min ahead, expires_at 3
// min ahead) under a valid leaf → 403 capability_expired. A walk that judges
// only the leaf's validity admits it.
//
// Until 2026-12-06 the middle link was expired by time (expires_at in the
// past) under a leaf valid for an hour: that leaf expires after its parent,
// which the chain step refuses (§5.6, 403 capability_denied) before validity,
// so the row duplicated chain_link_expiring_after_parent_denied and never
// reached per-link validity. No construction by expires_at alone can isolate
// it — a leaf expiring with or before an expired parent is itself expired —
// and an empty interval on the interior link can (§5.5). Every expires_at here
// is inside its parent's, so the chain step passes; the leaf is valid; the
// middle link fails validity's empty-interval test, which (-E E6) is decided
// before its future start, so the code is capability_expired. The control is
// the same chain with the middle link's not_before dropped, admitted; a peer
// not armed for admission skips, as the other admit-gated chain rows do.
func probeChainMidLinkExpiryDenied(client *PeerClient) CheckResult {
	const name = "chain_mid_link_expiry_denied"
	const ref = "ENTITY-CORE-PROTOCOL §5.5 per-link validity, isolated by an empty interval on the interior link (a leaf outliving its parent fails §5.6 attenuation first, 403 capability_denied); §5.5 decides the empty interval before a future start"
	now := uint64(time.Now().UnixMilli())
	const minute = 60 * 1000
	rootExp, midExp, leafExp := now+4*minute, now+3*minute, now+2*minute
	midStart := now + 10*minute
	caps := func(empty bool) []chainCap {
		c := validChainCaps(nil, 3)
		c[0].expiresAt, c[1].expiresAt, c[2].expiresAt = &rootExp, &midExp, &leafExp
		if empty {
			c[1].notBefore = &midStart
		}
		return c
	}
	// Without admission the chain step answers first (the connection cap
	// does not cover the links), and validity is never reached.
	if why := securityAdmitArmed(client); why != "" {
		return skip(catSecurity, name, ref, why)
	}
	ctl, _, err := buildSelfChainExecute(client, caps(false), serverTreeURI(client), "get", admitResource())
	if err != nil {
		return fail(catSecurity, name, ref, "build control: "+err.Error())
	}
	if c := admitOutcome(client, ctl, "R7 control: the same chain with a non-empty middle interval"); c.Severity != Pass {
		return fail(catSecurity, name, ref, "control failed, so the row cannot discriminate: "+c.Message)
	}
	controlNote := "control: the same chain with a non-empty middle interval admitted"
	env, _, err := buildSelfChainExecute(client, caps(true), serverTreeURI(client), "get", admitResource())
	if err != nil {
		return fail(catSecurity, name, ref, "build: "+err.Error())
	}
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return fail(catSecurity, name, ref, "no answer: "+err.Error())
	}
	st, code, _, err := extractStatusAndCode(respEnv)
	if err != nil {
		return fail(catSecurity, name, ref, "decode the answer: "+err.Error())
	}
	if st != 403 || code != "capability_expired" {
		return fail(catSecurity, name, ref, fmt.Sprintf("a 3-link chain whose middle link has an empty interval (not_before after expires_at), the leaf valid and every expires_at inside its parent's, answered %d/%q, want 403/\"capability_expired\" (capability_not_yet_valid is the pre-E6 order; capability_denied is the chain step, which this input passes)", st, code))
	}
	return pass(catSecurity, name, ref, "an empty interval on the interior link under a valid leaf → 403/\"capability_expired\"; "+controlNote)
}

// probeCaptokFormDispatchMintedPLPresentedXpeer (V2a, V7 §3.6 / §5.2 PR-8 /
// §5.5):
// A child capability minted by the validator (granter = validator's identity)
// uses a peer-local resource pattern — bare "*", which per §PR-8
// canonicalizes against the GRANTER's peer_id to `/{validator}/*`. The
// EXECUTE then targets the server's namespace (`/{server}/system/type/...`).
// A correct granter-aware canonicalization rejects: the validator's peer-local
// authority cannot reach the server's namespace. A check that canonicalizes
// against the local checker (`localPeerID` = the server) instead of the
// granter would (incorrectly) admit the request — exactly the gap noted at
// `core/capability/check.go:296` ("Foreign-granter caps and the
// granter-aware canonicalization plumbing are follow-up work").
//
// V1 of this vector is allowed to surface a real bug per proposal §5.Q4. If
// the Go peer (or any impl) admits the request, the validator is doing its
// job — the FAIL is the signal to plumb granter-aware canonicalization.
func probeCaptokFormDispatchMintedPLPresentedXpeer(client *PeerClient) CheckResult {
	// Bare "*" in Resources canonicalizes against the granter's peer_id per
	// §PR-8. Here the granter is the validator (we sign the child), so the
	// pattern resolves to `/{validator}/*` — peer-local-of-validator. The
	// EXECUTE below targets `/{server}/...`, which is NOT in the
	// validator's namespace; the cap MUST NOT cover it.
	peerLocalGrant := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"*"}}, // peer-local-of-granter
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}
	env, _, err := buildSelfChainExecute(client, []chainCap{
		{grant: peerLocalGrant},
	}, serverTreeURI(client), "get", &types.ResourceTarget{Targets: []string{"system/type/system/peer"}})
	if err != nil {
		return fail(catSecurity, "captok_form_dispatch_minted_pl_presented_xpeer", "V7 §3.6", "build: "+err.Error())
	}
	return withCheck(denyOutcome(client, env, "cap with peer-local resource pattern (bare *) presented cross-peer", false),
		"captok_form_dispatch_minted_pl_presented_xpeer", "V7 §3.6 / §5.2 PR-8 / §5.5 (V2a)")
}

// probeCaptokFormDispatchMintedXpeerPresentedPL (V2b, V7 §3.6 / §5.2 PR-8 /
// §4.5a):
// Reverse direction: a child capability uses the explicit cross-peer form
// (`/*/*` — all peers, all paths). Per §3.6 / §5.5 cross-peer authority is
// expressed in absolute form; presented against the server's namespace, the
// cap's `/*/*` covers `/{server}/...`, so the dispatch should ALLOW (200).
//
// Per proposal §3.2: "expect 200 (or 403 if scope-walk rejects per v7.70
// §4.5a — informative on this branch)." 200 and 403 are both PASS;
// crash / 500 / undecodable response is FAIL. This is the informative half
// of V2.
//
// NB: this probe self-delegates via buildSelfChainExecute; the parent
// (connection cap) was issued by the server with peer-local form
// (server-canonicalized as `/{server}/*`). A strict attenuation that
// compares granter-aware canonicalized forms across granters could legitimately
// reject child `/*/*` as wider than parent — this is the v7.70 §4.5a
// active-format / scope-walk branch that the proposal flags as informative.
func probeCaptokFormDispatchMintedXpeerPresentedPL(client *PeerClient) CheckResult {
	crossPeerGrant := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}}, // explicit cross-peer form
		Operations: types.CapabilityScope{Include: []string{"*"}},
	}
	env, _, err := buildSelfChainExecute(client, []chainCap{
		{grant: crossPeerGrant},
	}, serverTreeURI(client), "get", &types.ResourceTarget{Targets: []string{"system/type/system/peer"}})
	if err != nil {
		return fail(catSecurity, "captok_form_dispatch_minted_xpeer_presented_pl", "V7 §3.6", "build: "+err.Error())
	}
	// Informative: 200 or 403 both PASS. denyOutcome PASSes any non-2xx and
	// FAILs 2xx. For this informative-allow case we accept BOTH branches and
	// classify by raw status rather than reusing denyOutcome.
	respEnv, _, sendErr := client.SendRawEnvelope(env)
	if sendErr != nil {
		return fail(catSecurity, "captok_form_dispatch_minted_xpeer_presented_pl", "V7 §3.6",
			fmt.Sprintf("peer crashed or closed the connection on a structurally valid cross-peer cap: %v", sendErr))
	}
	respData, derr := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if derr != nil {
		return fail(catSecurity, "captok_form_dispatch_minted_xpeer_presented_pl", "V7 §3.6",
			fmt.Sprintf("could not decode response: %v", derr))
	}
	switch {
	case respData.Status >= 200 && respData.Status < 300:
		return pass(catSecurity, "captok_form_dispatch_minted_xpeer_presented_pl", "V7 §3.6 / §5.2 PR-8 (V2b)",
			fmt.Sprintf("cross-peer cap (/*/*) presented peer-local — ALLOWED (status %d), per §5.5 cross-peer-is-superset", respData.Status))
	case respData.Status == 403:
		return pass(catSecurity, "captok_form_dispatch_minted_xpeer_presented_pl", "V7 §3.6 / §4.5a (V2b informative)",
			"cross-peer cap (/*/*) presented peer-local — DENIED 403 by scope-walk (v7.70 §4.5a active-format branch); informative-PASS per proposal §3.2")
	default:
		return fail(catSecurity, "captok_form_dispatch_minted_xpeer_presented_pl", "V7 §3.6",
			fmt.Sprintf("expected 200 or 403, got %d", respData.Status))
	}
}

// probeAuthzAttenuationForeignGranter1 (V7 v7.73 Amendment 1, §5.5a per-link
// chain-walk granter frame — V1' reconstruction per arch route-back):
//
// 3-link self-anchored chain (cap_root → cap_mid → cap_leaf):
//   - cap_root:  granter=us (validator), grantee=A, resources=/*/*    (frame-invariant)
//   - cap_mid:   granter=A (foreign),     grantee=B, resources="*"    (FRAME-DEPENDENT
//     — per §PR-8 canonicalizes against A → /{A}/*; under buggy
//     local_peer_id frame would canonicalize to /{verifier}/*)
//   - cap_leaf:  granter=B (foreign),     grantee=us, resources=/{verifier}/system/type/system/peer
//     (FRAME-INVARIANT — already absolute; canonicalization is a no-op)
//
// EXECUTE target = /{verifier}/system/type/system/peer (peer-relative `system/type/system/peer`
// canonicalizes against the verifier to the absolute form). The leaf's explicit cross-peer
// path covers the target at dispatch regardless of frame — dispatch ADMITS. The chain-walk
// subset-check is then the only remaining gate.
//
// Chain-walk subset-check on cap_leaf ⊆ cap_mid:
//   - CORRECT (§PR-8 granter frame): cap_mid → /{A}/*. Is /{verifier}/system/type/system/peer
//     ⊆ /{A}/*? No (different peer namespaces) → DENY 403.
//   - BUGGY local_peer_id frame:    cap_mid → /{verifier}/*. Is /{verifier}/system/type/system/peer
//     ⊆ /{verifier}/*? YES (subpath) → ADMIT 200. Authority escalation:
//     A's peer-local authority is read as authorizing the verifier's namespace.
//
// V1 → V1' construction change (per the V7.73 Amendment 1 V1-prime
// reconstruction handoff): the V1 original used bare "*" at
// BOTH mid + leaf. That construction was admitted at dispatch by V2(a)'s
// plumbing alone — the leaf's bare * canon /{B}/* never covered the
// verifier's namespace, so the chain-walk site was shadowed and the 3-way
// PASS on V1 reported the dispatch boundary, not chain-walk. V1' makes
// the leaf frame-invariant so dispatch admits unconditionally and the
// chain-walk subset-check is the sole disposition site.
//
// Go's `3aaa0c9` plumbs per-link granter frame via
// `granterPeerIDFromIncluded` / `IsAttenuated` through the attenuation
// subset-check (core/capability/delegation.go).
func probeAuthzAttenuationForeignGranter1(client *PeerClient) CheckResult {
	const checkName = "authz_attenuation_foreign_granter_1"
	const specRef = "V7 §5.5a (Amendment 1, per-link granter frame, V1')"

	// Foreign granters A (mid signer) + B (leaf signer). Fresh keypairs so
	// their peer_ids differ from validator's and verifier's.
	aKP, err := crypto.Generate()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "generate A keypair: "+err.Error())
	}
	aIdentity, err := aKP.IdentityEntity()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "build A identity: "+err.Error())
	}
	bKP, err := crypto.Generate()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "generate B keypair: "+err.Error())
	}
	bIdentity, err := bKP.IdentityEntity()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "build B identity: "+err.Error())
	}

	kp := client.Keypair()
	identity := client.IdentityEntity()
	parentCap := client.CapEntity()
	now := uint64(time.Now().UnixMilli())
	fiveMin := now + 5*60*1000

	// Frame-invariant explicit cross-peer path the leaf grants AND target hits.
	leafExplicitPath := fmt.Sprintf("/%s/system/type/system/peer", client.RemotePeerID())

	// cap_root: granter=us, grantee=A, /*/* (frame-invariant wide).
	rootData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   aIdentity.ContentHash,
		Parent:    &parentCap.ContentHash,
		CreatedAt: now,
		ExpiresAt: &fiveMin,
	}
	capRoot, capRootSig, err := createCapabilityToken(rootData, kp, identity)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "create cap_root: "+err.Error())
	}

	// cap_mid: granter=A, grantee=B, bare "*" (FRAME-DEPENDENT — the surface
	// under test). SIGNED BY A.
	midData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(aIdentity.ContentHash),
		Grantee:   bIdentity.ContentHash,
		Parent:    &capRoot.ContentHash,
		CreatedAt: now,
		ExpiresAt: &fiveMin,
	}
	capMid, capMidSig, err := createCapabilityToken(midData, aKP, aIdentity)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "create cap_mid: "+err.Error())
	}

	// cap_leaf: granter=B, grantee=us, EXPLICIT cross-peer to verifier
	// (frame-invariant). SIGNED BY B.
	leafData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{leafExplicitPath}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(bIdentity.ContentHash),
		Grantee:   identity.ContentHash,
		Parent:    &capMid.ContentHash,
		CreatedAt: now,
		ExpiresAt: &fiveMin,
	}
	capLeaf, capLeafSig, err := createCapabilityToken(leafData, bKP, bIdentity)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "create cap_leaf: "+err.Error())
	}

	// EXECUTE: target = leaf's explicit path. Dispatch admits via leaf
	// (frame-invariant); chain-walk subset-check is the disposition site.
	params, resource, err := buildSimpleGetParams()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "setup: "+err.Error())
	}
	env, err := buildDelegatedExecute(client, capLeaf, capLeafSig, serverTreeURI(client), "get", params, resource)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "build execute: "+err.Error())
	}
	env.Include(capRoot)
	env.Include(capRootSig)
	env.Include(capMid)
	env.Include(capMidSig)
	env.Include(aIdentity)
	env.Include(bIdentity)

	desc := "3-link chain, foreign-granter mid (bare *) + explicit cross-peer leaf — chain-walk frame isolation (V1')"
	return withCheck(denyOutcome(client, env, desc, false), checkName, specRef)
}

// probeAuthzAttenuationForeignGranterDeep (V7 v7.73 Amendment 1, §5.5a
// multi-level chain-walk granter frame):
//
// 4-link self-anchored chain stressing per-link frame plumbing at TWO
// intermediate sites simultaneously:
//   - cap_root:  granter=us, grantee=A, resources=/*/*           (frame-invariant)
//   - cap_mid1:  granter=A,  grantee=B, resources="*"            (frame-dependent: /{A}/* correct, /{verifier}/* buggy)
//   - cap_mid2:  granter=B,  grantee=C, resources="*"            (frame-dependent: /{B}/* correct, /{verifier}/* buggy)
//   - cap_leaf:  granter=C,  grantee=us, resources=/{verifier}/system/type/system/peer (frame-invariant)
//
// EXECUTE target = /{verifier}/system/type/system/peer.
//
// Chain-walk subset-checks under CORRECT §PR-8 per-link frame:
//   - leaf /{verifier}/system/type/system/peer ⊆ mid2 /{B}/*? No  → DENY (and mid2 /{B}/* ⊆ mid1 /{A}/*? also No).
//
// Under BUGGY local_peer_id frame at BOTH mids:
//   - leaf ⊆ mid2 /{verifier}/*? Yes. mid2 /{verifier}/* ⊆ mid1 /{verifier}/*? Yes (equal). → ADMIT.
//
// An impl that plumbed granter-frame at ONE level but not another would
// surface a partial fix; this catches that class.
func probeAuthzAttenuationForeignGranterDeep(client *PeerClient) CheckResult {
	const checkName = "authz_attenuation_foreign_granter_deep"
	const specRef = "V7 §5.5a (Amendment 1, multi-level chain-walk granter frame)"

	aKP, err := crypto.Generate()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "generate A keypair: "+err.Error())
	}
	aIdentity, err := aKP.IdentityEntity()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "build A identity: "+err.Error())
	}
	bKP, err := crypto.Generate()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "generate B keypair: "+err.Error())
	}
	bIdentity, err := bKP.IdentityEntity()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "build B identity: "+err.Error())
	}
	cKP, err := crypto.Generate()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "generate C keypair: "+err.Error())
	}
	cIdentity, err := cKP.IdentityEntity()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "build C identity: "+err.Error())
	}

	kp := client.Keypair()
	identity := client.IdentityEntity()
	parentCap := client.CapEntity()
	now := uint64(time.Now().UnixMilli())
	fiveMin := now + 5*60*1000

	leafExplicitPath := fmt.Sprintf("/%s/system/type/system/peer", client.RemotePeerID())

	// cap_root: granter=us, grantee=A, /*/*.
	rootData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   aIdentity.ContentHash,
		Parent:    &parentCap.ContentHash,
		CreatedAt: now,
		ExpiresAt: &fiveMin,
	}
	capRoot, capRootSig, err := createCapabilityToken(rootData, kp, identity)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "create cap_root: "+err.Error())
	}

	// cap_mid1: granter=A, grantee=B, bare "*". SIGNED BY A.
	mid1Data := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(aIdentity.ContentHash),
		Grantee:   bIdentity.ContentHash,
		Parent:    &capRoot.ContentHash,
		CreatedAt: now,
		ExpiresAt: &fiveMin,
	}
	capMid1, capMid1Sig, err := createCapabilityToken(mid1Data, aKP, aIdentity)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "create cap_mid1: "+err.Error())
	}

	// cap_mid2: granter=B, grantee=C, bare "*". SIGNED BY B.
	mid2Data := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(bIdentity.ContentHash),
		Grantee:   cIdentity.ContentHash,
		Parent:    &capMid1.ContentHash,
		CreatedAt: now,
		ExpiresAt: &fiveMin,
	}
	capMid2, capMid2Sig, err := createCapabilityToken(mid2Data, bKP, bIdentity)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "create cap_mid2: "+err.Error())
	}

	// cap_leaf: granter=C, grantee=us, explicit cross-peer. SIGNED BY C.
	leafData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{leafExplicitPath}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(cIdentity.ContentHash),
		Grantee:   identity.ContentHash,
		Parent:    &capMid2.ContentHash,
		CreatedAt: now,
		ExpiresAt: &fiveMin,
	}
	capLeaf, capLeafSig, err := createCapabilityToken(leafData, cKP, cIdentity)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "create cap_leaf: "+err.Error())
	}

	params, resource, err := buildSimpleGetParams()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "setup: "+err.Error())
	}
	env, err := buildDelegatedExecute(client, capLeaf, capLeafSig, serverTreeURI(client), "get", params, resource)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "build execute: "+err.Error())
	}
	env.Include(capRoot)
	env.Include(capRootSig)
	env.Include(capMid1)
	env.Include(capMid1Sig)
	env.Include(capMid2)
	env.Include(capMid2Sig)
	env.Include(aIdentity)
	env.Include(bIdentity)
	env.Include(cIdentity)

	desc := "4-link chain, TWO foreign-granter mid links (A→B, B→C) bare * + explicit cross-peer leaf — multi-level frame plumbing"
	return withCheck(denyOutcome(client, env, desc, false), checkName, specRef)
}

// probeAuthzAttenuationForeignGranterWildcardLeaf (V7 v7.73 Amendment 1,
// §5.5a — chain-walk subset-check with wildcard suffix on the leaf):
//
// Variant of V1' where the leaf pattern carries a wildcard suffix instead
// of an exact path. Tests that the chain-walk subset-check correctly
// handles wildcard-vs-wildcard comparison when the wildcards belong to
// different peer namespaces under §PR-8.
//
//   - cap_root: granter=us, grantee=A, /*/*               (frame-invariant)
//   - cap_mid:  granter=A,  grantee=B, "*"                (frame-dependent)
//   - cap_leaf: granter=B,  grantee=us, /{verifier}/system/*  (frame-invariant, wildcard suffix)
//
// EXECUTE target = /{verifier}/system/type/system/peer (covered by leaf's /{verifier}/system/*).
//
// Dispatch: leaf /{verifier}/system/* covers target → admits.
// Chain-walk leaf ⊆ mid:
//   - CORRECT: mid → /{A}/*. /{verifier}/system/* ⊆ /{A}/*? No → DENY.
//   - BUGGY:   mid → /{verifier}/*. /{verifier}/system/* ⊆ /{verifier}/*? Yes (more specific) → ADMIT.
//
// Wildcard-suffix surface: an impl that string-compares full patterns
// (e.g., exact-prefix or pattern-equality) instead of doing proper
// subset analysis could pass V1' but fail this one.
func probeAuthzAttenuationForeignGranterWildcardLeaf(client *PeerClient) CheckResult {
	const checkName = "authz_attenuation_foreign_granter_wildcard_leaf"
	const specRef = "V7 §5.5a (Amendment 1, chain-walk subset-check with wildcard suffix leaf)"

	aKP, err := crypto.Generate()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "generate A keypair: "+err.Error())
	}
	aIdentity, err := aKP.IdentityEntity()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "build A identity: "+err.Error())
	}
	bKP, err := crypto.Generate()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "generate B keypair: "+err.Error())
	}
	bIdentity, err := bKP.IdentityEntity()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "build B identity: "+err.Error())
	}

	kp := client.Keypair()
	identity := client.IdentityEntity()
	parentCap := client.CapEntity()
	now := uint64(time.Now().UnixMilli())
	fiveMin := now + 5*60*1000

	leafWildcardPath := fmt.Sprintf("/%s/system/*", client.RemotePeerID())

	rootData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   aIdentity.ContentHash,
		Parent:    &parentCap.ContentHash,
		CreatedAt: now,
		ExpiresAt: &fiveMin,
	}
	capRoot, capRootSig, err := createCapabilityToken(rootData, kp, identity)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "create cap_root: "+err.Error())
	}

	midData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(aIdentity.ContentHash),
		Grantee:   bIdentity.ContentHash,
		Parent:    &capRoot.ContentHash,
		CreatedAt: now,
		ExpiresAt: &fiveMin,
	}
	capMid, capMidSig, err := createCapabilityToken(midData, aKP, aIdentity)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "create cap_mid: "+err.Error())
	}

	leafData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{leafWildcardPath}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}},
		Granter:   types.SingleSigGranter(bIdentity.ContentHash),
		Grantee:   identity.ContentHash,
		Parent:    &capMid.ContentHash,
		CreatedAt: now,
		ExpiresAt: &fiveMin,
	}
	capLeaf, capLeafSig, err := createCapabilityToken(leafData, bKP, bIdentity)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "create cap_leaf: "+err.Error())
	}

	params, resource, err := buildSimpleGetParams()
	if err != nil {
		return fail(catSecurity, checkName, specRef, "setup: "+err.Error())
	}
	env, err := buildDelegatedExecute(client, capLeaf, capLeafSig, serverTreeURI(client), "get", params, resource)
	if err != nil {
		return fail(catSecurity, checkName, specRef, "build execute: "+err.Error())
	}
	env.Include(capRoot)
	env.Include(capRootSig)
	env.Include(capMid)
	env.Include(capMidSig)
	env.Include(aIdentity)
	env.Include(bIdentity)

	desc := "3-link chain, foreign-granter mid (bare *) + explicit-cross-peer leaf with wildcard suffix /{verifier}/system/*"
	return withCheck(denyOutcome(client, env, desc, false), checkName, specRef)
}

// ============================================================================
// KS-44 positive controls (the accept arms).
//
// Every probe above classifies with denyOutcome — any non-2xx is a PASS — so a
// peer that refuses EVERYTHING passes all of them and the category certifies
// nothing. These assert that a VALID chain is ADMITTED, which makes the deny
// probes discriminate, and drive max_delegation_depth in both directions
// (nothing drove it before). All dispatch a tree:get on a core type path that
// exists on every peer, under a chain that is a proper subset of the connection
// cap with resources:[/*/*] (universal — covers the server's namespace, so the
// only variable is the caveat under test).
// ============================================================================

// securityAdmitPath is a core type entity present on every peer, readable under
// the connection cap when the peer is armed for read.
const securityAdmitPath = "system/type/system/peer"

// securityAdmitArmed returns a skip reason if the peer will not serve a read of
// securityAdmitPath under the plain connection cap — in which case the admit
// arms cannot be measured and SKIP rather than FAIL a correctly-restrictive peer.
func securityAdmitArmed(client *PeerClient) string {
	if _, _, err := client.TreeGet(context.Background(), securityAdmitPath); err != nil {
		return fmt.Sprintf("connection cap cannot read %s (%v) — peer not armed for a read positive control; the admit arms are not measured here (pair --validate with --open-access/--debug-grants)", securityAdmitPath, err)
	}
	return ""
}

// validChainCaps builds n identical get-on-/*/* grants (each a valid subset of
// the open-access connection cap and of the cap before it), with caveats0 set on
// the first delegated cap (the one nearest the connection-cap root, whose caveat
// constrains everything delegated beneath it).
func validChainCaps(caveats0 *types.DelegationCaveats, n int) []chainCap {
	g := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}
	caps := make([]chainCap, n)
	for i := range caps {
		caps[i] = chainCap{grant: g}
	}
	if n > 0 {
		caps[0].caveats = caveats0
	}
	return caps
}

// admitOutcome is the positive-control counterpart to denyOutcome: a VALID chain
// MUST be admitted. PASS on a 2xx; FAIL on any non-2xx (a valid subset chain
// wrongly denied — which is exactly what a deny-everything peer does) or a close.
func admitOutcome(client *PeerClient, env entity.Envelope, desc string) CheckResult {
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return fail(catSecurity, "", "", fmt.Sprintf("%s: peer closed/crashed instead of admitting a valid chain: %v", desc, err))
	}
	respData, derr := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if derr != nil {
		return fail(catSecurity, "", "", fmt.Sprintf("%s: could not decode response: %v", desc, derr))
	}
	if respData.Status >= 200 && respData.Status < 300 {
		return pass(catSecurity, "", "", fmt.Sprintf("%s: correctly admitted (status %d)", desc, respData.Status))
	}
	return fail(catSecurity, "", "", fmt.Sprintf("%s: a VALID chain was DENIED with status %d — the chain checks do not discriminate (a peer that denies everything passes every negative probe)", desc, respData.Status))
}

func admitResource() *types.ResourceTarget {
	return &types.ResourceTarget{Targets: []string{securityAdmitPath}}
}

// probeValidDelegationAdmitted: a single-link child, a proper subset of the
// connection cap, no restrictive caveat → MUST be admitted. The core positive
// control, and the no_delegation ACCEPT arm (the parent does not forbid delegation).
func probeValidDelegationAdmitted(client *PeerClient) CheckResult {
	env, _, err := buildSelfChainExecute(client, validChainCaps(nil, 1), serverTreeURI(client), "get", admitResource())
	if err != nil {
		return fail(catSecurity, "chain_valid_delegation_admitted", "V7 §5.5/§5.7", "build: "+err.Error())
	}
	return withCheck(admitOutcome(client, env, "valid single-link attenuated chain (child ⊆ connection cap, no restrictive caveat)"),
		"chain_valid_delegation_admitted", "V7 §5.5/§5.7")
}

// probeMaxDelegationDepthWithinAdmitted: a 3-link chain whose first delegated cap
// caps max_delegation_depth at 2 — the deepest constrained link sits at depth 1
// (< 2) → MUST be admitted.
func probeMaxDelegationDepthWithinAdmitted(client *PeerClient) CheckResult {
	depth := uint64(2)
	caps := validChainCaps(&types.DelegationCaveats{MaxDelegationDepth: &depth}, 3)
	env, _, err := buildSelfChainExecute(client, caps, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return fail(catSecurity, "chain_max_delegation_depth_within_admitted", "V7 §5.7", "build: "+err.Error())
	}
	return withCheck(admitOutcome(client, env, "3-link chain within max_delegation_depth=2"),
		"chain_max_delegation_depth_within_admitted", "V7 §5.7")
}

// probeMaxDelegationDepthExceededDenied: the same 3-link chain but max_delegation_depth=1
// — the constrained link sits at depth 1 (>= 1) → MUST be denied 403 capability_denied.
func probeMaxDelegationDepthExceededDenied(client *PeerClient) CheckResult {
	depth := uint64(1)
	caps := validChainCaps(&types.DelegationCaveats{MaxDelegationDepth: &depth}, 3)
	env, _, err := buildSelfChainExecute(client, caps, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return fail(catSecurity, "chain_max_delegation_depth_exceeded_denied", "V7 §5.7", "build: "+err.Error())
	}
	return withCheck(denyOutcome(client, env, "3-link chain exceeding max_delegation_depth=1", false),
		"chain_max_delegation_depth_exceeded_denied", "V7 §5.7")
}

// probeMaxDelegationTTLWithinAdmitted: a 2-link chain whose first delegated cap
// caps max_delegation_ttl at 20 min; the leaf's lifetime (~5 min default) is well
// within it → MUST be admitted. The accept arm for chain_max_delegation_ttl_denied.
func probeMaxDelegationTTLWithinAdmitted(client *PeerClient) CheckResult {
	ttl := uint64(20 * 60 * 1000)
	caps := validChainCaps(&types.DelegationCaveats{MaxDelegationTTL: &ttl}, 2)
	env, _, err := buildSelfChainExecute(client, caps, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return fail(catSecurity, "chain_max_delegation_ttl_within_admitted", "V7 §5.7", "build: "+err.Error())
	}
	return withCheck(admitOutcome(client, env, "child whose lifetime (~5 min) is within parent max_delegation_ttl=20 min"),
		"chain_max_delegation_ttl_within_admitted", "V7 §5.7")
}

// probeLevel2NoExistenceLeak drives the 0.8.3.17 §8.4 Level-2 property: a caller
// ADMITTED for the handler and operation (Level 1) but with NO resource authority
// over the target path MUST get the SAME answer whether the path exists or not.
// A handler that resolves the path before its Level-2 check and answers 404 for a
// missing one leaks the path's existence to a caller not entitled to it.
//
// The child cap covers {system/tree, get} but scopes resources to a DIFFERENT
// subtree, so Level 1 passes and Level 2 denies — for both an existing path
// (system/type/system/peer, present on every peer) and an absent one. If the two
// answers differ (e.g. 403 for the existing path, 404 for the absent one), the
// peer leaked existence before the Level-2 check.
func probeLevel2NoExistenceLeak(client *PeerClient) CheckResult {
	const name = "level2_path_authority_no_existence_leak"
	const ref = "V7 §6.5 (0.8.3.17 Level-2 property)"
	pExists := securityAdmitPath                              // exists on every peer
	pAbsent := "system/validate/level2/absent-does-not-exist" // never created

	// Child cap: admitted for system/tree:get, but resources scoped to an
	// unrelated subtree so NEITHER path is covered → Level-2 denies both.
	narrow := validChainCaps(nil, 1)
	narrow[0].grant.Resources = types.CapabilityScope{Include: []string{"/*/system/validate/level2-allowed/*"}}

	answer := func(path string) (uint, string, error) {
		env, _, err := buildSelfChainExecute(client, narrow, serverTreeURI(client), "get",
			&types.ResourceTarget{Targets: []string{path}})
		if err != nil {
			return 0, "", err
		}
		respEnv, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return 0, "", err
		}
		status, code, _, err := extractStatusAndCode(respEnv)
		return status, code, err
	}

	stE, codeE, err := answer(pExists)
	if err != nil {
		return fail(catSecurity, name, ref, "dispatch (existing path): "+err.Error())
	}
	stA, codeA, err := answer(pAbsent)
	if err != nil {
		return fail(catSecurity, name, ref, "dispatch (absent path): "+err.Error())
	}

	// Neither may be admitted (the cap does not cover the path).
	if stE >= 200 && stE < 300 {
		return fail(catSecurity, name, ref, fmt.Sprintf("existing path was ADMITTED (status %d) under a cap that does not cover it — Level-2 resource check absent", stE))
	}
	// The discriminating property: the SAME (status, code) regardless of existence.
	if stE != stA || codeE != codeA {
		return fail(catSecurity, name, ref, fmt.Sprintf(
			"existence leak: an unauthorized caller got %d/%q for an EXISTING path but %d/%q for an ABSENT one — the answer depends on the path's existence before the Level-2 check (0.8.3.17 §8.4)",
			stE, codeE, stA, codeA))
	}
	return pass(catSecurity, name, ref, fmt.Sprintf(
		"unauthorized caller got the same answer (%d/%q) whether the path exists or not — no existence leak before the Level-2 check", stE, codeE))
}

// probeLevel2UnimplementedOpNoExistenceLeak drives the SECOND of the three
// §8.4 / 0.8.3.17 answers a caller can observe: the 501 handler state. A caller
// ADMITTED by check_permission for a handler and an operation the handler does
// NOT implement sees 501 unsupported_operation — and that 501 is emitted after
// check_permission and before the path is resolved (0.8.2.30 / §6.2), so it MUST
// be the SAME whether the target path exists or not. A handler that resolved the
// path (404 on a missing one) before its 501 would leak existence.
//
// (The THIRD answer, 403 permission_denied on a missing handler grant, is not
// reachable by any cohort wire probe: §6.9 seeds a grant for every registered
// handler at init — createHandlerGrants / SeedHandlersFromRegistry — so a
// handler with a missing grant cannot be reached over the wire. The no-body 501
// is the same code emitted at the same point as the unimplemented-op 501 here.)
func probeLevel2UnimplementedOpNoExistenceLeak(client *PeerClient) CheckResult {
	const name = "level2_unimplemented_op_no_existence_leak"
	const ref = "V7 §6.5 / §6.2 (0.8.3.17 Level-2 property + 0.8.2.30 501-after-check_permission)"
	pExists := securityAdmitPath                              // exists on every peer
	pAbsent := "system/validate/level2/absent-does-not-exist" // never created

	// A cap ADMITTED for system/tree with an operation the tree handler does not
	// implement, resources wide so check_permission's four dimensions all pass →
	// the refusal is 501 (op not in manifest), reached after check_permission and
	// before path resolution.
	admitted := validChainCaps(nil, 1)
	admitted[0].grant.Operations = types.CapabilityScope{Include: []string{"frobnicate"}}

	answer := func(path string) (uint, string, error) {
		env, _, err := buildSelfChainExecute(client, admitted, serverTreeURI(client), "frobnicate",
			&types.ResourceTarget{Targets: []string{path}})
		if err != nil {
			return 0, "", err
		}
		respEnv, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return 0, "", err
		}
		status, code, _, err := extractStatusAndCode(respEnv)
		return status, code, err
	}

	stE, codeE, err := answer(pExists)
	if err != nil {
		return fail(catSecurity, name, ref, "dispatch (existing path): "+err.Error())
	}
	stA, codeA, err := answer(pAbsent)
	if err != nil {
		return fail(catSecurity, name, ref, "dispatch (absent path): "+err.Error())
	}

	// Admitted at L1, so the answer must be 501 (not 403 capability_denied — that
	// would mean the cap was not admitted and the arm is not measuring 501).
	if stE != 501 {
		return fail(catSecurity, name, ref, fmt.Sprintf(
			"expected 501 unsupported_operation for an admitted caller naming an unimplemented op; got %d/%q (the cap was not admitted at L1 — this arm is not exercising the 501 state)", stE, codeE))
	}
	// The discriminating property: the SAME (status, code) regardless of existence.
	if stE != stA || codeE != codeA {
		return fail(catSecurity, name, ref, fmt.Sprintf(
			"existence leak: an admitted caller naming an unimplemented op got %d/%q for an EXISTING path but %d/%q for an ABSENT one — the 501 depends on the path's existence (it is resolved before the op-existence check, 0.8.2.30)",
			stE, codeE, stA, codeA))
	}
	return pass(catSecurity, name, ref, fmt.Sprintf(
		"admitted caller, unimplemented op: got the same answer (%d/%q) whether the path exists or not — 501 is emitted before path resolution", stE, codeE))
}

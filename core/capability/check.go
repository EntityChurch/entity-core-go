package capability

import (
	"github.com/fxamacker/cbor/v2"

	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ResolveGranterPeerID resolves the peer ID whose namespace bare wildcards
// in this cap's resource patterns canonicalize against, per V7 §5.5 /
// PROPOSAL-SYSTEM-PEER-RENAME-AND-SUBSTRATE-CLEANUP §PR-8.
//
// The earlier implementation returned localPeerID unconditionally, justified
// by the VerifyChain Site 3 invariant that "every validated chain's ROOT
// granter is the local peer." That invariant is true for the root but not
// for intermediate / leaf links — a re-attenuated child cap's granter is
// the peer that DID the delegation, not the root granter. Under §PR-8 each
// cap's resource patterns canonicalize against ITS OWN granter's
// namespace, so a leaf cap signed by foreign peer V with a bare-wildcard
// resource canonicalizes to `/{V}/*`, NOT `/{localPeerID}/*`. The earlier
// fallback admitted requests it shouldn't have — surfaced by the v7.73
// V2(a) `captok_form_dispatch_minted_pl_presented_xpeer` vector as a 3-way
// substrate FAIL across Go / Rust / Py.
//
// Resolution algorithm (mirrors verifyRootGranter):
//   - Single-sig: look up the granter content hash in the store, decode as
//     PeerData, derive peer_id from (key_type, public_key) per v7.65 §1.5.
//   - Multi-sig: no single namespace anchor; per M3 multi-sig caps are
//     root-only and the chain's root granter is the local peer by Site 3,
//     so localPeerID is the correct anchor. Falls back accordingly.
//
// Returns an error when single-sig resolution fails (hash zero, entity not
// in store, decode failure, unknown key_type). Callers map the error to
// 403 `capability_denied` per V7 §3.3 — same surface as other authz-class
// rejections.
//
// Pre-condition for single-sig: the granter's identity entity must be
// resolvable through cs. Under core rev 7 R-1 an inbound EXECUTE's `included`
// is request-scoped, not persisted, so pass the request's view (the
// HandlerContext's Store, the dispatcher's reqStore), never the durable store:
// through the durable store a carried granter does not resolve. A caller MUST
// refuse on the error and never substitute the local peer — that frames a
// foreign bare `*` as this peer's namespace (hygiene
// TestNoGranterFrameFallsBackToLocal).
func ResolveGranterPeerID(granter types.Granter, cs store.ContentStore, localPeerID crypto.PeerID) (crypto.PeerID, error) {
	// Multi-sig: per M3 multi-sig caps are root-only; Site 3 anchors the
	// chain root's namespace at the local peer; localPeerID is correct.
	if granter.IsMulti() {
		return localPeerID, nil
	}
	granterHash, _ := granter.SingleHash()
	// Zero granter: not a real production cap shape (production caps always
	// carry a granter populated and validated upstream). Some in-process
	// test contexts build caps without a granter to exercise pure scope
	// logic. Fall back to localPeerID so those tests continue to gate on
	// the scope check itself, not on a missing-granter resolver error.
	if granterHash.IsZero() {
		return localPeerID, nil
	}
	granterEnt, ok := cs.Get(granterHash)
	if !ok {
		return "", fmt.Errorf("granter identity %s not in content store", granterHash)
	}
	return peerIDFromPeerEntity(granterEnt)
}

// peerIDFromPeerEntity derives a peer_id from a system/peer entity by
// reading (key_type, public_key) and applying v7.65 §1.5 canonical-form
// derivation. Shared between ResolveGranterPeerID (store-backed) and
// granterPeerIDFromIncluded (envelope-backed) — both arrive at the same
// shape after their respective lookup step.
func peerIDFromPeerEntity(ent entity.Entity) (crypto.PeerID, error) {
	if ent.Type != types.TypePeer {
		return "", fmt.Errorf("granter entity is %q, expected %q", ent.Type, types.TypePeer)
	}
	idData, err := types.PeerDataFromEntity(ent)
	if err != nil {
		return "", fmt.Errorf("decode granter peer data: %w", err)
	}
	ktByte, ktOK := idData.KeyTypeByte()
	if !ktOK {
		return "", fmt.Errorf("granter key_type %q not supported", idData.KeyType)
	}
	pid, err := crypto.PeerIDFromPublicKey(idData.PublicKey, ktByte)
	if err != nil {
		return "", fmt.Errorf("derive granter peer_id: %w", err)
	}
	return pid, nil
}

// CheckPermission performs the 4-dimensional capability check:
// handlers, operations, resources, and peers.
//
// granterPeerID is the peer whose namespace bare wildcards in this cap's
// resource patterns canonicalize against (per PR-8 / V7 §5.5). Resolve via
// ResolveGranterPeerID before calling.
func CheckPermission(execute types.ExecuteData, cap types.CapabilityTokenData, handlerPattern string, localPeerID, granterPeerID crypto.PeerID) bool {
	_, ok := FindMatchingGrant(execute, cap, handlerPattern, localPeerID, granterPeerID)
	return ok
}

// CheckPermissionRelaxPeers is CheckPermission with Dimension 4 (peers)
// optionally exempted. It exists for ONE caller — the §6.8 / 0.8.2.19 (E1)
// outbound sub-dispatch gate: the executing handler's grant decides
// Dimensions 1-3 (operations, handlers, resources) unconditionally, and a
// valid credential minted BY the target peer relaxes Dimension 4 — and only
// Dimension 4 — to the peers that credential covers. When relaxPeers is true
// the peers dimension is treated as satisfied for the target under test; the
// other three dimensions are checked exactly as CheckPermission does.
//
// This is NOT a general-purpose skip: the relaxation is sound only when the
// caller has independently verified a target-minted credential that authorizes
// reaching the target (see core/protocol.presentedAuthorizes). With relaxPeers
// false it is identical to CheckPermission.
func CheckPermissionRelaxPeers(execute types.ExecuteData, cap types.CapabilityTokenData, handlerPattern string, localPeerID, granterPeerID crypto.PeerID, relaxPeers bool) bool {
	_, ok := findMatchingGrant(execute, cap, handlerPattern, localPeerID, granterPeerID, relaxPeers, nil)
	return ok
}

// CheckPermissionForHandler is CheckPermission where the target handler is
// known: §5.6's skip of an entry whose `constraints` the handler does not
// declare applies (FindMatchingGrantForHandler). constraintKeys nil or empty
// = the handler declares none, which is the answer for a handler this peer
// does not hold (-41-C F8: a restriction not understood fails closed, §2.10).
func CheckPermissionForHandler(execute types.ExecuteData, cap types.CapabilityTokenData, handlerPattern string, localPeerID, granterPeerID crypto.PeerID, constraintKeys []string) bool {
	_, ok := FindMatchingGrantForHandler(execute, cap, handlerPattern, localPeerID, granterPeerID, constraintKeys)
	return ok
}

// CheckPermissionRelaxPeersForHandler is CheckPermissionRelaxPeers with §5.6's
// skip for the target handler's declared constraint keys (-41-C F8). On an
// outbound sub-dispatch the target handler is on another peer, declares
// nothing here, and a constrained entry is unreadable: the pre-flight fails
// closed and the target still judges the constraint at its own dispatch.
func CheckPermissionRelaxPeersForHandler(execute types.ExecuteData, cap types.CapabilityTokenData, handlerPattern string, localPeerID, granterPeerID crypto.PeerID, relaxPeers bool, constraintKeys []string) bool {
	declared := constraintKeys
	if declared == nil {
		declared = []string{}
	}
	_, ok := findMatchingGrant(execute, cap, handlerPattern, localPeerID, granterPeerID, relaxPeers, &declared)
	return ok
}

// FindMatchingGrant performs the 4-dimensional capability check and returns
// the first matching grant entry. Handlers that need to inspect the grant's
// constraints field (e.g., the query handler) use this instead of CheckPermission.
//
// granterPeerID applies to peer-relative cap resource patterns (PR-8).
func FindMatchingGrant(execute types.ExecuteData, cap types.CapabilityTokenData, handlerPattern string, localPeerID, granterPeerID crypto.PeerID) (types.GrantEntry, bool) {
	return findMatchingGrant(execute, cap, handlerPattern, localPeerID, granterPeerID, false, nil)
}

// FindMatchingGrantForHandler is check_permission at dispatch, where the
// target handler is known: FindMatchingGrant plus core rev 4 S-13's
// readability rule for `constraints`. constraintKeys is the target handler's
// declared `constraint_keys` (§3.6 system/handler; nil or empty = declares
// none). An entry carrying a key the handler does not declare is unreadable
// for that handler and is SKIPPED — the next entry may still authorize, as for
// an entry that fails grant_readable (0.8.3.24). A grant entry is a union
// term: one that cannot be enforced contributes nothing and takes nothing from
// its siblings. No entry authorizing → false (403 capability_denied).
func FindMatchingGrantForHandler(execute types.ExecuteData, cap types.CapabilityTokenData, handlerPattern string, localPeerID, granterPeerID crypto.PeerID, constraintKeys []string) (types.GrantEntry, bool) {
	declared := constraintKeys
	if declared == nil {
		declared = []string{}
	}
	return findMatchingGrant(execute, cap, handlerPattern, localPeerID, granterPeerID, false, &declared)
}

// ScopeMatchingGrantForHandler is FindMatchingGrantForHandler without the
// leaf's temporal validity: S-5's scope step alone (core rev 7 G-1 — chain →
// scope → validity → revocation, each its own step). The caller applies
// ChainValidity after it, so an expired capability presented outside its
// scope is capability_denied, and one inside it capability_expired.
//
// valueOK is the target handler's ConstraintValueUnderstood (nil when it
// declares no structured value).
func ScopeMatchingGrantForHandler(execute types.ExecuteData, cap types.CapabilityTokenData, handlerPattern string, localPeerID, granterPeerID crypto.PeerID, constraintKeys []string, valueOK func(string, cbor.RawMessage) bool) (types.GrantEntry, bool) {
	declared := constraintKeys
	if declared == nil {
		declared = []string{}
	}
	return scopeMatchingGrant(execute, cap, handlerPattern, localPeerID, granterPeerID, false, &declared, valueOK)
}

// findMatchingGrant is the shared 4-dimensional check body. relaxPeers exempts
// Dimension 4 for the E1 outbound gate (see CheckPermissionRelaxPeers); every
// other caller passes false, which is the full four-dimension check.
// declaredConstraints non-nil applies S-13's per-entry readability rule against
// the target handler's declared constraint keys; nil leaves constraints to the
// caller (a gate that interprets them itself, or no target handler).
func findMatchingGrant(execute types.ExecuteData, cap types.CapabilityTokenData, handlerPattern string, localPeerID, granterPeerID crypto.PeerID, relaxPeers bool, declaredConstraints *[]string) (types.GrantEntry, bool) {
	// Temporal validity: core rev 3 S-8's one predicate.
	if CapabilityValidNow(cap) != Valid {
		return types.GrantEntry{}, false
	}
	return scopeMatchingGrant(execute, cap, handlerPattern, localPeerID, granterPeerID, relaxPeers, declaredConstraints)
}

func scopeMatchingGrant(execute types.ExecuteData, cap types.CapabilityTokenData, handlerPattern string, localPeerID, granterPeerID crypto.PeerID, relaxPeers bool, declaredConstraints *[]string, valueOK ...func(string, cbor.RawMessage) bool) (types.GrantEntry, bool) {
	var ok func(string, cbor.RawMessage) bool
	if len(valueOK) > 0 {
		ok = valueOK[0]
	}
	passes := entryPasses(execute, handlerPattern, localPeerID, granterPeerID, relaxPeers, declaredConstraints, ok)
	for _, grant := range cap.Grants {
		if passes(grant) {
			return grant, true
		}
	}
	return types.GrantEntry{}, false
}

// ScopePassingGrantsForHandler is ScopeMatchingGrantForHandler returning
// EVERY entry that passes, in the capability's order, rather than the first
// (core §5.2 as post-0.8.4 -P DRAFT 3 amends it). An entry *passes* the
// check; whether it *admits* the access is the handler's to judge from its
// terms (AuthorizingEntry). Empty = check_permission refuses. Like
// ScopeMatchingGrantForHandler it is the scope step alone: the caller applies
// validity after it.
func ScopePassingGrantsForHandler(execute types.ExecuteData, cap types.CapabilityTokenData, handlerPattern string, localPeerID, granterPeerID crypto.PeerID, constraintKeys []string, valueOK func(string, cbor.RawMessage) bool) []types.GrantEntry {
	declared := constraintKeys
	if declared == nil {
		declared = []string{}
	}
	passes := entryPasses(execute, handlerPattern, localPeerID, granterPeerID, false, &declared, valueOK)
	var out []types.GrantEntry
	for _, grant := range cap.Grants {
		if passes(grant) {
			out = append(out, grant)
		}
	}
	return out
}

// entryPasses is the shared per-entry body of check_permission's loop: every
// test an entry must pass for the request, and nothing the handler
// interprets (allowances, constraint values beyond readability). One body, so
// "the first that passes" and "every one that passes" cannot drift.
func entryPasses(execute types.ExecuteData, handlerPattern string, localPeerID, granterPeerID crypto.PeerID, relaxPeers bool, declaredConstraints *[]string, valueOK func(string, cbor.RawMessage) bool) func(types.GrantEntry) bool {

	// §5.2 extract_peer: the peer under test for the peers dimension is
	// read from the request URI, not the local peer. Wire dispatch
	// (check_permission) populates execute.uri; the compute grant-probe
	// form (check_grant_covers, EXTENSION-COMPUTE §3.3) leaves it empty and
	// passes the target as handlerPattern — use whichever the caller set.
	targetLocator := execute.URI
	if targetLocator == "" {
		targetLocator = handlerPattern
	}
	targetPeer := extractPeer(targetLocator, localPeerID)

	return func(grant types.GrantEntry) bool {
		// §5.2 grant_readable (0.8.3.24), before any dimension. Dimension 3 is
		// consulted only when the request carries a resource, so a grant missing
		// `resources` authorized every resource-less EXECUTE here until this gate
		// (keystone G-2, measured in go). It also carries the peers readability
		// rule (0.8.3.21), and applies under relaxPeers too.
		if !GrantReadable(grant) {
			return false
		}
		// Core rev 4 S-13: a `constraints` key the target handler does not
		// declare makes this entry unreadable for that handler — skipped, never
		// a deny of the whole request, and never ignored (ignoring widens).
		if declaredConstraints != nil && UndeclaredConstraintKey(grant.Constraints, *declaredConstraints) != "" {
			return false
		}
		// Core rev 6 S-13: a declared key whose structured value carries a
		// field the handler does not understand makes the entry unreadable
		// too — the handler applies that rule, since only it knows the shape.
		if valueOK != nil && !UnderstoodConstraintValues(grant.Constraints, valueOK) {
			return false
		}

		// Dimension 1: Operations (include AND exclude — F2 / §5.2 / §5.6).
		if !operationsAllow(grant.Operations, execute.Operation) {
			return false
		}

		// Dimension 2: Handlers.
		if !scopeContains(handlerPattern, grant.Handlers, localPeerID) {
			return false
		}

		// Dimension 3: Resources (when specified on execute).
		if execute.Resource != nil {
			if !CheckResourceScope(execute.Resource, grant.Resources, localPeerID, granterPeerID) {
				return false
			}
		}

		// Dimension 4: Peers (§5.2). An absent peers field defaults to
		// {include:[local_peer_id]} and is STILL checked — it authorizes the
		// local namespace only, it does not skip the peer dimension. The peer
		// tested is the request's target peer (extract_peer above), so a
		// local-scoped grant cannot authorize a foreign namespace.
		//
		// relaxPeers (0.8.2.19 E1) exempts this dimension for the target under
		// test, when a valid target-minted credential has been verified to
		// authorize reaching the target. It relaxes ONLY Dimension 4 — the
		// three dimensions above still gate.
		if !relaxPeers {
			peersScope := types.CapabilityScope{Include: []string{string(localPeerID)}}
			if grant.Peers != nil {
				peersScope = *grant.Peers
			}
			// 0.8.3.21 (§3.6 rule 2, check_permission): §1.5 admits one form per
			// key_type, so equal identities are equal strings. The grant's peers
			// scope is already readable (GrantReadable above, 0.8.3.24). A target
			// that is not a canonical peer-id satisfies no grant: on §1.4's
			// internal-dispatch class the target comes from a URI a handler built,
			// which nothing received and nothing validated.
			if !crypto.IsCanonicalPeerID(targetPeer) {
				return false
			}
			if !MatchesPeerScope(string(targetPeer), peersScope, localPeerID) {
				return false
			}
		}

		return true
	}
}

// EffectiveTargets is the §5.2 named function (0.8.2.20): the targets a request
// ACTUALLY names, after the caller's own exclusions, one entry per surviving
// target. THE AUTHORIZER AND EVERY HANDLER MUST DERIVE THEIR SUBJECT FROM THIS
// ONE FUNCTION.
//
// It is a function rather than a rule restated in prose because the defect it
// closes (F68) is two layers computing the same set independently and drifting:
// CheckResourceScope skipped caller-excluded targets while every handler indexed
// resource.Targets[0], and WHICH targets differed was the caller's to choose —
// name the path you want, put the same path in exclude, clear the resource
// dimension vacuously, and be acted upon. A third statement of the rule would
// drift the same way; a function has one definition.
//
// Parameters are deliberately only values a handler already holds (ctx.Resource,
// ctx.LocalPeerID) — no grant, no capability, no dispatch state — so a handler
// specified in another document can call it. An absent resource yields the empty
// list: "absent" and "present but fully self-excluded" are the same answer to
// the same question (§3.3 gives them the same code, path_required).
//
// A caller-excluded target is redundant but valid and NOT a subject; the skip is
// correct and retained — demanding grant coverage for a path nobody requested
// would refuse legitimate traffic. The defect was never the skip; it was that
// only one layer performed it. Go did not honor caller excludes at all before
// 0.8.2.20; this makes both layers honor them together, so the exclude feature
// cannot arrive later without the skip (which would be the F68 bypass).
//
// The skip decision is made on CANONICAL forms (§5.4 matcher) so the authorizer
// and every handler agree on WHICH targets survive; the RAW survivor is returned
// so a handler retains its existing path semantics (LocationIndex.Get,
// QualifyPath) — canonicalizing the return would double-qualify a bare target
// through the non-idempotent QualifyPath. The subject a handler acts on is
// therefore raw effective[0], whose canonical form is a member of the canonical
// effective set, so `subject ⊆ effective_targets` holds and F68 is closed at
// both layers from one survivor set. A malformed/reserved target is NOT covered
// by any exclude (§5.4), so it stays in the list and is refused by
// CheckResourceScope's fail-closed validation.
func EffectiveTargets(resource *types.ResourceTarget, localPeerID crypto.PeerID) []string {
	if resource == nil {
		return nil
	}
	// An unmatchable caller exclude covers every target, so the set is empty:
	// §3.3's narrowed-to-empty (§5.2 effective_targets, 0.8.3.29 F156). It is
	// FIRST because IsCoveredBy cannot see it — MatchesPattern is false on an
	// unmatchable pattern — so without this arm the exclude is ignored and the
	// operation is wider than the request. An inbound request never reaches
	// here with one (§6.5 admission refuses it); in-process sub-dispatch can.
	for _, e := range resource.Exclude {
		if CanonicalizesToNeverMatch(e, localPeerID) {
			return []string{}
		}
	}
	out := make([]string, 0, len(resource.Targets))
	for _, target := range resource.Targets {
		// Caller excludes are request-path fields: both target and exclude
		// canonicalize against localPeerID (granterPeerID == localPeerID here).
		ct := Canonicalize(target, localPeerID)
		if IsCoveredBy(ct, resource.Exclude, localPeerID, localPeerID) {
			continue
		}
		out = append(out, target)
	}
	return out
}

// validConcreteTarget reports whether a canonicalized concrete (non-pattern)
// resource target is a usable absolute path. A reserved-prefix ("./", "../"),
// bare-peer-wildcard ("*/") or otherwise non-absolute target is malformed;
// check_resource_scope MUST fail closed on it (G6 / §5.2, 0.8.2.20) rather than
// let a broad grant include (e.g. "*", which MatchesPattern admits for any
// string) match a path that is not a path.
//
// G6 is *"if validate_absolute_path(ct) is error: return false"* — so this
// consumes store.ValidateAbsolutePath, the full §5.4 validate_absolute_path
// (leading slash, no empty segment, control-char-free, AND a peer-id first
// segment). A chars-only check dropped the peer-id clause, which is not
// equivalent in practice: a target like "/short/x" is absolute and star-free
// (so NOT NEVER_MATCH), yet against a peer-wildcard grant ("/*/*") the matcher
// strips the first segment whatever it is and the remainder matches — covering
// a target rooted at a peer that cannot exist. Found cohort-wide (rust + py
// both routed the identical drop, 2026-09-11).
func validConcreteTarget(ct string) bool {
	return store.ValidateAbsolutePath(ct) == nil
}

// CheckResourceScope checks that every EFFECTIVE resource target (§5.2, caller
// excludes removed) is covered by the grant's resource scope (included and not
// excluded). Targets canonicalize against localPeerID (request-path semantics,
// V7 §5.4); patterns canonicalize against granterPeerID (cap-resource
// semantics, V7 §5.5 / PR-8). Behaviour is unchanged from 0.8.2.19 except that
// the effective set is now NAMED rather than computed inline, and that a
// malformed concrete target fails closed instead of proceeding on a discarded
// verdict (G6, 0.8.2.20).
func CheckResourceScope(resource *types.ResourceTarget, grantResources types.CapabilityScope, localPeerID, granterPeerID crypto.PeerID) bool {
	var callerExclude []string
	if resource != nil {
		callerExclude = resource.Exclude
	}
	for _, target := range EffectiveTargets(resource, localPeerID) {
		// Validate concrete path targets at the protocol boundary; pattern
		// targets go through pattern matching, not tree access. Validate on the
		// canonical form (the survivor is returned raw).
		ct := Canonicalize(target, localPeerID)
		if !IsPattern(ct) && !validConcreteTarget(ct) {
			return false
		}

		// Target must be covered by the grant include, for both target shapes.
		if !IsCoveredBy(target, grantResources.Include, localPeerID, granterPeerID) {
			return false
		}

		if IsPattern(ct) {
			// PATTERN target (§5.2 pattern arm). A concrete-style exclude test is
			// WRONG here: MatchesPattern("/{p}/data/*", "/{p}/data/secret") is a
			// literal inequality, so the target pattern re-spells straight past a
			// concrete grant exclude and is allowed where §5.2 denies (G-4, both
			// siblings routed 2026-09-11). The rule: for every grant exclude that
			// OVERLAPS this target, the caller must carry a corresponding exclude
			// that covers it — otherwise the effective target spans paths the grant
			// forbids. Grant patterns canonicalize against the granter (PR-8); the
			// caller exclude is a request-path field (localPeerID).
			//
			// The sentinel arm is FIRST and is a control-flow obligation, not a
			// line (§5.4 consumer table, 0.8.2.22): an unmatchable grant exclude
			// (§5.4 NEVER_MATCH — a `*/`, `./`, `../`-leading pattern) MUST deny
			// before the overlap test, because PatternsOverlap CONTINUEs on such a
			// pattern (it overlaps nothing), which would skip the deny. The concrete
			// arm below carries the same rule via isExcluded; this arm had it "one
			// line too late" — the coverage test at IsCoveredBy is correct in
			// isolation and was unreachable. (J1, arch ROUTING-2026-09-13-d. The
			// H1 validity gate refuses such a cap at mint, but a received cap that
			// was not minted locally reaches evaluation, so the deny must also live
			// here, per the same "a control must fail closed on its own input"
			// discipline the H1 exclude-matrix ratchet is built on.)
			for _, ge := range grantResources.Exclude {
				cge := Canonicalize(ge, granterPeerID)
				if IsUnmatchablePattern(cge) {
					return false
				}
				if !PatternsOverlap(ct, cge) {
					continue
				}
				if !IsCoveredBy(cge, callerExclude, localPeerID, localPeerID) {
					return false
				}
			}
		} else {
			// CONCRETE target: must not be in any grant exclude, with the H1
			// unmatchable-excludes-everything arm (isExcluded carries it).
			if isExcluded(target, grantResources.Exclude, localPeerID, granterPeerID) {
				return false
			}
		}
	}
	return true
}

// IsCoveredBy checks if a target path is covered by any cap pattern in the
// set. The target uses request-path canonicalization (localPeerID); patterns
// use cap-resource canonicalization (granterPeerID) per PR-8.
func IsCoveredBy(target string, patternSet []string, localPeerID, granterPeerID crypto.PeerID) bool {
	canonTarget := Canonicalize(target, localPeerID)
	for _, p := range patternSet {
		canonP := Canonicalize(p, granterPeerID)
		if MatchesPattern(canonTarget, canonP) {
			return true
		}
	}
	return false
}

// NoPeer is §5.2 extract_peer's NO_PEER (post-0.8.3.30 D): the target of a
// locator that dispatch_path refuses. It is not a peer-id, so it satisfies no
// grant (§3.6, crypto.IsCanonicalPeerID) and is never the local peer.
const NoPeer crypto.PeerID = ""

// DispatchPath is §1.4 dispatch_path: normalize, canonicalize against the
// local peer, then validate_absolute_path, whose verdict is consumed. A
// peer-relative locator is qualified with localPeerID. An `entity://X/…` whose
// X is not a peer_id, a reserved or unmatchable form, and any path that breaks
// §1.4's rules are refused (callers answer 400 invalid_path).
func DispatchPath(locator string, localPeerID crypto.PeerID) (string, error) {
	c := Canonicalize(locator, localPeerID)
	if IsUnmatchablePattern(c) {
		return "", fmt.Errorf("dispatch_path: %q canonicalizes to NEVER_MATCH (§5.4)", locator)
	}
	if err := store.ValidateAbsolutePath(c); err != nil {
		return "", fmt.Errorf("dispatch_path: %q: %w", locator, err)
	}
	return c, nil
}

// extractPeer is §5.2 extract_peer (post-0.8.3.30 D): the first segment of
// the locator's dispatch_path. One parser, so the peer a check tests and the
// peer dispatch routes to cannot disagree. A peer-relative locator, a bare
// handler pattern included, targets the local peer because canonicalization
// qualifies it. A locator dispatch_path refuses targets NoPeer: it is never
// read as the local peer, which an unscoped grant would cover (F195).
func extractPeer(locator string, localPeerID crypto.PeerID) crypto.PeerID {
	c, err := DispatchPath(locator, localPeerID)
	if err != nil {
		return NoPeer
	}
	first := c[1:]
	if idx := strings.IndexByte(first, '/'); idx >= 0 {
		first = first[:idx]
	}
	return crypto.PeerID(first)
}

// ExtractPeer is the exported §5.2 extract_peer, for the one caller outside
// this package: the §1.4 inbound-dispatch routing gate in core/protocol
// (handleExecute). The gate and the §5.2 peers dimension (Dimension 4) MUST
// read the target peer of a locator through ONE implementation — a routing
// concept split across two implementations is a DAG fork nobody sees until a
// peer does — so both go through extractPeer here.
func ExtractPeer(locator string, localPeerID crypto.PeerID) crypto.PeerID {
	return extractPeer(locator, localPeerID)
}

// ExtractPeerStrict returns the target peer id of a locator ONLY when the
// locator actually carries a peer segment (an absolute `/{peer}/...` or an
// `entity://{peer}/...` URI) that dispatch_path accepts; it returns ("", false)
// for a bare handler path like "system/network" and for a refused locator.
// Unlike ExtractPeer it never substitutes the local peer — the caller wants
// "which foreign machine", not "default to me". It is extractPeer on the
// absolute form, so the two cannot diverge on what a peer segment is.
//
// Used by the chain-error `lost` marker binders to fill §3.10.6 TargetPeerID:
// a marker for a dispatch aimed at `entity://{peer}/...` records that peer, and
// a marker for a bare-path failure records nothing (the field stays absent, and
// a consumer says "unknown" rather than inventing a peer).
func ExtractPeerStrict(locator string) (crypto.PeerID, bool) {
	if !strings.HasPrefix(entity.NormalizePath(locator), "/") {
		return "", false
	}
	// An absolute path canonicalizes without consulting the local peer.
	p := extractPeer(locator, NoPeer)
	return p, p != NoPeer
}

// idScopeMatches implements the §5.2 id-scope pattern grammar — the id-scope
// arm of both scope_value_matches (matches_scope) and pattern_covers
// (scope_subset). A literal identifier match with exactly two wildcard forms:
// bare "*" matches any value, and a trailing "/*" matches by literal
// segment-prefix (strip only the "*", keep the "/", then HasPrefix — so
// "compute/*" covers "compute/apply"). It applies NONE of the §5.4 path
// transforms (no canonicalize, no "/*/" interior peer-wildcard, no leading-"/"
// universal reading, no peer-relative qualification). `operations` and `peers`
// are id-scope dimensions; `handlers` and `resources` are path-scope and MUST
// go through MatchesPattern instead. Interchanging the two is the F40
// conformance defect (§5.2 "Scope types" / "id-scope pattern grammar",
// pseudocode pinned 0.8.2.16) — a path dimension matched literally, or an id
// dimension canonicalized, produces a real ALLOW bug and diverges across a
// peer boundary. Called `(pattern, value)`; for the subset (pattern_covers)
// form the arguments are `(outer, inner)` — the same three lines.
func idScopeMatches(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "/*") {
		return strings.HasPrefix(value, pattern[:len(pattern)-1]) // strip "*", keep "/"
	}
	return value == pattern
}

// matchesIDScope reports whether value is admitted by an id-scope dimension:
// matched by some include pattern AND not matched by any exclude pattern
// (§5.2 matches_scope, id-scope arm). This is the single shared matcher for
// the `operations` and `peers` dimensions — CheckPermission (operationsAllow /
// MatchesPeerScope) and the delegation subset check (idScopeSubset) both run
// through idScopeMatches so the two paths cannot silently diverge on a
// hash-/authz-determining rule.
func matchesIDScope(value string, scope types.CapabilityScope) bool {
	included := false
	for _, p := range scope.Include {
		if idScopeMatches(p, value) {
			included = true
			break
		}
	}
	if !included {
		return false
	}
	for _, p := range scope.Exclude {
		if idScopeMatches(p, value) {
			return false
		}
	}
	return true
}

// MatchesPeerScope reports whether a peer-id is covered by a peers id-scope
// (§5.2 / §3.6) under 0.8.3.21 byte equality: matched by some include value and
// by no exclude value, where a value matches iff it is "*" or the exact same
// string. There is no "self" alias (R11), no comparison-time canonicalization,
// and no public-key lookup — §1.5 admits one form per key_type, so equal
// identities are equal strings.
//
// The two §3.6 readability gates — a grant whose peers scope holds a value that
// is neither "*" nor a canonical peer-id satisfies no dispatch, and a comparand
// that is not a canonical peer-id satisfies no grant — are the caller's
// (PeersScopeReadable and crypto.IsCanonicalPeerID, applied before this matcher;
// see findMatchingGrant). This function assumes a readable scope and a canonical
// comparand and does only the literal include/exclude test. localPeerID is
// retained only for signature stability with the path-scope matchers.
func MatchesPeerScope(peerID string, scope types.CapabilityScope, localPeerID crypto.PeerID) bool {
	return matchesPeerScope(peerID, scope)
}

// GrantReadable is §5.2 grant_readable (ENTITY-CORE-PROTOCOL 0.8.3.24): a grant
// the verifier cannot read satisfies nothing, whichever dimension and whichever
// position carries the defect, and a missing required dimension is not skipped.
// Every algorithm that decides authority from a grant opens its grant loop with
// it — findMatchingGrant (check_permission, check_grant_covers),
// CheckPathPermission (check_path_permission, and so every listing) and
// grantCovers (grant_subset, per grant pair). The shape half is recorded at
// decode (types.GrantEntry.ShapeReadable); the peers half is PeersScopeReadable
// on a present peers scope. An absent peers takes its default, which is
// readable by construction.
func GrantReadable(g types.GrantEntry) bool {
	if !g.ShapeReadable() {
		return false
	}
	return g.Peers == nil || PeersScopeReadable(*g.Peers)
}

// PeersScopeReadable implements §3.6's peers_scope_readable (0.8.3.21): every
// include and exclude value is "*" or a canonical peer-id. A grant whose peers
// scope fails this satisfies no dispatch — WHICHEVER position the unreadable
// value sits in: an unreadable exclude must not carve out nothing, and an
// unreadable include must not grant. A received capability is signed and its
// bytes are not repaired, so the verdict is "this grant authorizes nothing", not
// "drop the offending entry". One disposition serves both positions and fails
// closed in both.
//
// Since 0.8.3.24 it is the peers clause of GrantReadable and is not called on
// its own at a grant loop.
func PeersScopeReadable(scope types.CapabilityScope) bool {
	for _, p := range scope.Include {
		if p != "*" && !crypto.IsCanonicalPeerID(crypto.PeerID(p)) {
			return false
		}
	}
	for _, p := range scope.Exclude {
		if p != "*" && !crypto.IsCanonicalPeerID(crypto.PeerID(p)) {
			return false
		}
	}
	return true
}

// matchesPeerScope implements the §5.2 peers id-scope check under 0.8.3.21 byte
// equality: matched by some include AND not matched by any exclude, where a
// value matches the comparand iff it is "*" or the exact same string. The scope
// is assumed readable (PeersScopeReadable) and the comparand canonical
// (crypto.IsCanonicalPeerID) — the caller gates both before calling.
func matchesPeerScope(comparand string, scope types.CapabilityScope) bool {
	included := false
	for _, p := range scope.Include {
		if p == "*" || p == comparand {
			included = true
			break
		}
	}
	if !included {
		return false
	}
	for _, p := range scope.Exclude {
		if p == "*" || p == comparand {
			return false
		}
	}
	return true
}

// IsPattern returns true if the string contains wildcard characters.
func IsPattern(s string) bool {
	return strings.Contains(s, "*")
}

// PatternsOverlap checks if two patterns could match any common path.
//
// The ERROR DIRECTION is part of the contract (core -M DRAFT 2 §4): a wrong
// true refuses more than it must; a wrong false is an authorization hole,
// because CheckResourceScope's pattern arm continues past a grant exclude
// this function calls disjoint. It may answer true more often than §5.2,
// never false.
func PatternsOverlap(a, b string) bool {
	if a == "*" || b == "*" {
		return true
	}
	if !IsPattern(a) && !IsPattern(b) {
		return a == b
	}
	if !IsPattern(a) {
		return MatchesPattern(a, b)
	}
	if !IsPattern(b) {
		return MatchesPattern(b, a)
	}
	// The peer wildcard (-M): "/*/rest" matches any peer's subtree (§5.4), so
	// when either operand carries it, compare what follows the first segment
	// of both — the step MatchesPattern takes. Compared as characters,
	// "/*/secret/*" and "/{P}/secret/*" share no prefix, and the exclude was
	// skipped.
	if strings.HasPrefix(a, "/*/") || strings.HasPrefix(b, "/*/") {
		return PatternsOverlap(afterPeer(a), afterPeer(b))
	}
	// Both are subtree patterns — check if prefixes overlap.
	aPrefix := strings.TrimSuffix(a, "/*")
	bPrefix := strings.TrimSuffix(b, "/*")
	return strings.HasPrefix(aPrefix, bPrefix) || strings.HasPrefix(bPrefix, aPrefix)
}

// afterPeer is -M's after_peer: p without its first segment, "/{seg}/rest"
// -> "rest". A path of one segment has nothing after it: "". Bare "*" is
// unchanged. "/*" is one segment and a pattern — every path of every peer —
// so what follows its peer is every path: "*" (-M §8 Amendment 1; as "" it
// overlapped nothing and "/*" was admitted over a "/*/secret/*" exclude).
func afterPeer(p string) string {
	if p == "*" || p == "/*" {
		return "*"
	}
	if len(p) == 0 {
		return ""
	}
	i := strings.Index(p[1:], "/")
	if i < 0 {
		return ""
	}
	return p[i+2:]
}

// CheckPathPermission performs the Level 2 path-level access check.
// It checks whether the capability grants the specified operation on the
// specific path being accessed, filtered by handler scope.
//
// The request path canonicalizes against localPeerID (V7 §5.4); cap
// resource patterns canonicalize against granterPeerID (V7 §5.5 / PR-8).
// Resolve granter via ResolveGranterPeerID before calling.
//
// declared is the constraint_keys the handler named by handlerPattern declares
// (§3.7); none given means it declares none. A grant entry carrying a
// `constraints` key the handler does not declare is unreadable for it and is
// skipped (§5.6, as -41-C F8 carries it into check_path_permission): every
// listing reaches this through check_caller_path, so without the skip a
// constrained entry contributed the paths its constraint was meant to narrow.
func CheckPathPermission(operation, path string, cap types.CapabilityTokenData, handlerPattern string, localPeerID, granterPeerID crypto.PeerID, declared ...string) bool {
	// Temporal validity: core rev 3 S-8's one predicate.
	if CapabilityValidNow(cap) != Valid {
		return false
	}

	canonicalPath := Canonicalize(path, localPeerID)

	for _, grant := range cap.Grants {
		// §6.3 opens with §5.2 grant_readable (0.8.3.24); listings inherit it.
		if !GrantReadable(grant) {
			continue
		}
		// §5.6 / -41-C F8: an entry the target handler cannot enforce is
		// unreadable for it, here as at dispatch.
		if UndeclaredConstraintKey(grant.Constraints, declared) != "" {
			continue
		}
		if !operationsAllow(grant.Operations, operation) {
			continue
		}

		// Check handler scope (include AND exclude — §5.2 matches_scope, path-scope
		// arm). scopeContains is the shared handlers matcher, so this §6.3 check and
		// the dispatch check honor a handler exclude identically. Reading only
		// Handlers.Include here was a fail-open: a grant excluding a handler still
		// authorized it at the path level (G-3, both siblings routed 2026-09-11).
		if !scopeContains(handlerPattern, grant.Handlers, localPeerID) {
			continue
		}

		// core -G G1: `peers`, in the same grant. A path check touches THIS
		// peer's tree, so the peer under test is localPeerID on every dispatch
		// class (a path under a foreign peer-id prefix is local namespace,
		// §6.3 *Peers vs resources*). Absent is the default, not a skip
		// (§3.6); §6.8's relaxation of Dimension 4 is outbound-only and never
		// reaches here. Before, a grant scoped to another peer authorized this
		// peer's paths beside a sibling grant that passed dispatch: listed,
		// extracted and merged into, while a get naming the path was refused.
		peersScope := types.CapabilityScope{Include: []string{string(localPeerID)}}
		if grant.Peers != nil {
			peersScope = *grant.Peers
		}
		if !matchesPeerScope(string(localPeerID), peersScope) {
			continue
		}

		// Check resource matches.
		resourceMatched := false
		for _, resource := range grant.Resources.Include {
			canonicalResource := Canonicalize(resource, granterPeerID)
			if MatchesPattern(canonicalPath, canonicalResource) {
				resourceMatched = true
				break
			}
		}
		if !resourceMatched {
			continue
		}

		// Check excludes. The subject PATH is usually concrete (a get/put on a
		// specific path), but EXTENSION-SUBSCRIPTION §2.3 routes a PATTERN subject
		// here (a subscription target like `data/*`). The two need different exclude
		// semantics, exactly as check_resource_scope's concrete/pattern split does:
		//
		//   - CONCRETE subject: an UNMATCHABLE grant exclude excludes EVERYTHING
		//     (H1, 0.8.2.21 — fail closed; a misspelled "*/secret" carves out
		//     nothing and the grant is silently wider than written), and a concrete
		//     exclude that matches the path excludes it. §6.3 is the SOLE resource
		//     enforcement when the dispatch resource dimension is absent (G-1).
		//   - PATTERN subject: the concrete exact test is a literal inequality, so a
		//     pattern re-spells straight past a concrete grant exclude — the G-4
		//     bypass one handler over (py routed 2026-09-12: an include_payload
		//     subscription on `data/*` under a grant excluding `data/secret` shipped
		//     the excluded body forever). There is no caller-exclude at this call
		//     site, so ANY grant exclude that OVERLAPS the pattern subject forbids it
		//     (the §5.2 pattern arm reduced to zero caller coverage). NEVER_MATCH is
		//     not special-cased in this arm (per §5.2 — it cannot overlap a real
		//     pattern and is caught by the FirstUnmatchableScopePattern validity gate
		//     at mint), matching check_resource_scope's pattern arm exactly.
		excluded := false
		if IsPattern(canonicalPath) {
			// J3 (§5.2, 0.8.2.22): the sentinel rule applies to the pattern
			// subject arm too — an unmatchable grant exclude denies BEFORE the
			// overlap test (PatternsOverlap CONTINUEs on it), matching
			// check_resource_scope's pattern arm (J1) fixed the same round. A
			// received cap not minted locally reaches evaluation, so the deny
			// must live here, not only at the mint-time validity gate.
			for _, excl := range grant.Resources.Exclude {
				cexcl := Canonicalize(excl, granterPeerID)
				if IsUnmatchablePattern(cexcl) {
					excluded = true
					break
				}
				if PatternsOverlap(canonicalPath, cexcl) {
					excluded = true
					break
				}
			}
		} else {
			for _, excl := range grant.Resources.Exclude {
				canonicalExclude := Canonicalize(excl, granterPeerID)
				if IsUnmatchablePattern(canonicalExclude) {
					excluded = true
					break
				}
				if MatchesPattern(canonicalPath, canonicalExclude) {
					excluded = true
					break
				}
			}
		}
		if !excluded {
			return true
		}
	}
	return false
}

// ServeBound computes §6.8 row 1's ceiling — the serve bound, how far a caller
// may DIRECT this handler (ENTITY-CORE-PROTOCOL §6.3 `serve_bound`, 0.8.3.2). It
// is the manifest's `max_scope` grants when declared (§3.7), even [], otherwise the
// handler's own grant. It is NEVER absent: a bound is not an authority — it is
// only ever intersected with a principal's capability (CheckCallerPath), so it is
// not signed and confers nothing.
//
// The returned value carries only the grants that matter for the ceiling check;
// the `max_scope` form has no temporal bounds (a declared ceiling never expires),
// and the own-grant form inherits the handler grant's (which has no TTL — see
// createHandlerGrants). Callers pass this to CheckCallerPath as the ceiling.
//
// The bound is never nil. CheckCallerPathBounded reads a nil bound as "none
// populated" (a hand-built test context) and applies no ceiling, so an empty
// own grant — which decodes with nil grants — must come back as an empty,
// non-nil bound that admits nothing (rev 14 §5: "Such a handler's serve
// bound admits nothing"). Until rev 14 every built-in had the default
// self-grant and the nil case was unreachable in production.
func ServeBound(maxScope []types.GrantEntry, handlerGrant types.CapabilityTokenData) types.CapabilityTokenData {
	// -41-A Z6: a declared max_scope is the bound whatever it holds; a
	// present [] is a ceiling that admits nothing, never "undeclared". Only an
	// absent (nil) max_scope falls back to the own grant.
	if maxScope != nil {
		return types.CapabilityTokenData{Grants: maxScope}
	}
	if handlerGrant.Grants == nil {
		handlerGrant.Grants = []types.GrantEntry{}
	}
	return handlerGrant
}

// CheckCallerPath implements §6.8 row 1 (ENTITY-CORE-PROTOCOL §6.3
// `check_caller_path`, 0.8.3.1): an access that serves a live caller's request —
// a path the caller named, or one derived WITHIN that request (a listing entry,
// an extract/snapshot binding, a merge expansion, a subscription payload) — is
// authorized by BOTH the principal's capability AND the handler's serve bound.
// BOTH MUST pass.
//
// `principal` is the live caller's verified capability, or a standing capability
// a principal armed (an installation grant, a continuation's dispatch_capability)
// — NEVER a propagated caller capability substituted for the handler's own
// authority (that is the §6.8 row-2 confused-deputy substitution, which this
// function is the dual of). `ceiling` is ServeBound(...) for the executing
// handler.
//
// Both checks use the SAME handlerPattern — the one that OWNS the operation, not
// the handler running the check (the §6.3 frame rule, 4081). The principal's cap
// resources canonicalize against principalGranterPeerID (resolve via
// ResolveGranterPeerID); the ceiling is the handler's own declared reach, so its
// resources canonicalize against localPeerID.
//
// declared is the constraint_keys of the handler handlerPattern names
// (CheckPathPermission); none given means it declares none.
func CheckCallerPath(operation, path string, principal, ceiling types.CapabilityTokenData, handlerPattern string, localPeerID, principalGranterPeerID crypto.PeerID, declared ...string) bool {
	// First: the principal must itself cover the path. A principal that covers
	// nothing is denied even under an all-permitting ceiling (RZ-1: the ceiling
	// is not an authority).
	if !CheckPathPermission(operation, path, principal, handlerPattern, localPeerID, principalGranterPeerID, declared...) {
		return false
	}
	// Second: the ceiling must also cover it. A caller-serving reach beyond the
	// handler's serve bound is denied even when the principal's capability is
	// wider — the handler cannot be directed past its own declared reach.
	return CheckPathPermission(operation, path, ceiling, handlerPattern, localPeerID, localPeerID, declared...)
}

// CheckCallerPathBounded is CheckCallerPath with the serve bound supplied as a raw
// grant slice (ctx.serve_bound) and a resolved principal granter — the form the
// per-handler row-1 call sites use, which resolve the caller cap's granter for
// cross-peer resource canonicalization. A nil serveBound means "no ceiling known
// here" (the caller check stands alone), matching HandlerContext population in
// manually-built test contexts; an EMPTY (non-nil) serveBound is a real empty
// ceiling and denies. In production the Dispatcher always populates the bound.
func CheckCallerPathBounded(operation, path string, principal types.CapabilityTokenData, serveBound []types.GrantEntry, handlerPattern string, localPeerID, principalGranterPeerID crypto.PeerID, declared ...string) bool {
	if serveBound == nil {
		return CheckPathPermission(operation, path, principal, handlerPattern, localPeerID, principalGranterPeerID, declared...)
	}
	return CheckCallerPath(operation, path, principal, types.CapabilityTokenData{Grants: serveBound}, handlerPattern, localPeerID, principalGranterPeerID, declared...)
}

// MatchesPattern checks if a path matches a resource pattern.
// Both path and pattern should be absolute (canonicalized) for top-level
// resource-pattern calls. The pattern == "*" universal case handles two
// scenarios:
//
//   - Recursive sub-pattern after peer-wildcard stripping ("/*/* " → "*"
//     for the within-peer remainder).
//   - Handlers / Operations dimensions, where bare "*" legitimately means
//     "any handler" / "any operation" (not a peer-namespace concept).
//
// Resource-pattern callers MUST Canonicalize before invoking MatchesPattern
// per §PR-8 (V7 §5.5) — bare "*" in a cap RESOURCE is peer-local, never
// universal. Cross-peer authority requires "/*/*" or named-peer absolute
// form.
func MatchesPattern(path, pattern string) bool {
	// Universal match (recursive sub-pattern case; top-level "*" canonicalizes
	// to /{local}/* before reaching the matcher for resource patterns).
	if pattern == "*" {
		return true
	}

	// Peer wildcard: /*/rest — match any peer's subtree.
	if strings.HasPrefix(pattern, "/*/") {
		remainder := pattern[3:] // strip "/*/"
		// path is /{peer_id}/rest — extract rest after peer segment.
		if len(path) < 2 || path[0] != '/' {
			return false
		}
		rest := path[1:] // strip leading /
		idx := strings.Index(rest, "/")
		if idx < 0 {
			return false
		}
		pathRest := rest[idx+1:]
		return MatchesPattern(pathRest, remainder)
	}

	// Subtree match: pattern/* — canonical §5.4 is `prefix = pattern without
	// trailing "*"; return path starts with prefix`. The trailing "/" is part of
	// the prefix, so `a/b/*` matches `a/b/` and everything under it but NOT the
	// bare `a/b` — there is no bare-prefix self-match. A grant on
	// `/{peer}/system/capability/*` therefore does not reach `/{peer}/system/
	// capability` itself; that would be an authorization widening in the
	// permissive direction, and rust/py both refuse it (ROUTING-2026-08-18-o §4).
	if strings.HasSuffix(pattern, "/*") {
		prefix := pattern[:len(pattern)-1] // pattern without trailing "*" (keeps the /)
		return strings.HasPrefix(path, prefix)
	}

	// Exact match.
	return path == pattern
}

// Canonicalize resolves a path to absolute form per V7 §5.4 (request paths)
// and §5.5 (capability resource patterns; PROPOSAL-SYSTEM-PEER-RENAME-AND-
// SUBSTRATE-CLEANUP §PR-8 / V-1).
//
// Peer-relative paths and bare wildcards resolve to a peer-scoped namespace:
//   - Bare "*" → "/{peerID}/*" (peer-local wildcard, NOT universal cross-peer)
//   - "path"   → "/{peerID}/path"
//
// Already-absolute paths (leading "/") pass through. Entity URIs convert to
// absolute paths. Cross-peer authority MUST be expressed in absolute form
// (e.g., "/*/*" for all-peers-all-paths; "/{specific_peer}/path" for named).
//
// Per §PR-8 the peerID for cap RESOURCE patterns is normatively the
// granter's peer_id. For self-issued caps (granter == local checker), the
// local peer ID is correct; the current implementation uses localPeerID
// throughout, which matches the self-issued case. Foreign-granter caps
// (granter ≠ local) and the granter-aware canonicalization plumbing are
// follow-up work — see Wave 1 ARCH-FEEDBACK notes.
func Canonicalize(path string, localPeerID crypto.PeerID) string {
	// R1: reserved prefixes — pass through unchanged.
	if strings.HasPrefix(path, "./") || strings.HasPrefix(path, "../") {
		return path
	}
	// R2: reject ambiguous bare peer wildcard — must use /*/rest.
	if strings.HasPrefix(path, "*/") {
		return path
	}
	// Full entity URI → absolute path: canonicalize's first step is §1.4's
	// normalize (post-0.8.3.29 D-15). It is the identity on every input not
	// starting with entity://. Until 2026-10-19 this went through ParseURI and
	// sent entity:///x (no peer) to the peer-relative arm below, as
	// /{local}/entity:///x; normalize gives //x, which admission refuses.
	path = entity.NormalizePath(path)
	// Already absolute — pass through.
	if strings.HasPrefix(path, "/") {
		return path
	}
	// Bare wildcard is peer-relative → local peer, all paths.
	if path == "*" {
		return "/" + string(localPeerID) + "/*"
	}
	// Peer-relative → absolute.
	return "/" + string(localPeerID) + "/" + path
}

// scopeContains reports whether a value is admitted by a path-scope dimension:
// matched by some include pattern AND not matched by any exclude (§5.2
// matches_scope, path-scope arm). It is the shared matcher for the handlers
// dimension — the dispatch check (findMatchingGrant Dimension 2) and the
// §6.3 handler-level check (CheckPathPermission) both go through it, so the two
// paths cannot silently diverge on whether a handler exclude is honored.
//
// The include-then-exclude shape mirrors matchesIDScope. The exclude arm carries
// the H1 (0.8.2.21) reading: an UNMATCHABLE exclude excludes EVERYTHING (fail
// closed). Without it a granter's misspelled handler exclude ("*/x") carves out
// nothing and the grant is silently wider than written.
//
// `handlers` is path-scope (§3.6), so both operands canonicalize against
// localPeerID before matching (§5.2 scope_value_matches' path-scope arm). Until
// 2026-10-05 go matched them RAW: a bare-`*` handler grant covered a
// foreign-rooted handler value ("/{P2}/system/tree") that the text's `*` — the
// local namespace only — does not, and `system/tree` vs `/{local}/system/tree`
// were two handlers. Arch ruled raw matching non-conformant
// (PROPOSAL-POST-0.8.3.24 §3). IsUnmatchablePattern is peer-independent and
// Canonicalize passes the unmatchable forms through unchanged.
func scopeContains(value string, scope types.CapabilityScope, localPeerID crypto.PeerID) bool {
	value = Canonicalize(value, localPeerID)
	matched := false
	for _, pattern := range scope.Include {
		if MatchesPattern(value, Canonicalize(pattern, localPeerID)) {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	for _, pattern := range scope.Exclude {
		if IsUnmatchablePattern(pattern) {
			return false
		}
		if MatchesPattern(value, Canonicalize(pattern, localPeerID)) {
			return false
		}
	}
	return true
}

// IsUnmatchablePattern reports whether a canonicalized pattern is unmatchable
// by construction — the §5.4 forms the spec canonicalizes to NEVER_MATCH:
// a reserved-prefix ("./", "../") or bare-peer-wildcard ("*/") leading pattern.
// go has no NEVER_MATCH sentinel; Canonicalize passes these through unchanged
// and MatchesPattern returns false for them, which is fail-CLOSED in an include
// (covers nothing) but fail-OPEN in an exclude (carves out nothing → a grant
// wider than its author wrote). This predicate is how the exclude-evaluation
// and capability-validity layers detect the unmatchable case (§5.2/§5.4 H1,
// 0.8.2.21). The check is peer-independent: Canonicalize leaves these three
// prefixes unchanged and maps every other input to a "/"-leading path, so the
// verdict does not depend on which peer id is used to canonicalize.
func IsUnmatchablePattern(pattern string) bool {
	return strings.HasPrefix(pattern, "./") ||
		strings.HasPrefix(pattern, "../") ||
		strings.HasPrefix(pattern, "*/")
}

// NeverMatch is §5.4's NEVER_MATCH spelled as a value. go's Canonicalize does
// not return it — it passes the unmatchable forms through unchanged, and
// IsUnmatchablePattern detects them — but a caller can write it, and the spec
// reads that as the sentinel.
const NeverMatch = "/never-match"

// CanonicalizesToNeverMatch reports whether p canonicalizes to §5.4's
// NEVER_MATCH: one of the unmatchable forms, or the sentinel written out.
func CanonicalizesToNeverMatch(p string, localPeerID crypto.PeerID) bool {
	c := Canonicalize(p, localPeerID)
	return IsUnmatchablePattern(c) || c == NeverMatch
}

// FirstUnmatchableScopePattern returns the first PATH-SCOPE include/exclude
// pattern across all grants that is unmatchable (§5.4 NEVER_MATCH), or "" if
// every pattern is matchable. A capability carrying one is INVALID [MUST]
// (§5.2/§5.4 H1, 0.8.2.21): unmatchable in an include grants nothing, in an
// exclude carves out nothing (fail-open), and two conformant peers must not
// disagree on the same bytes — so it is refused at mint/delegate (400
// invalid_path, §6.2) and treated as invalid at verify (§5.5). The two readings
// diverge across a peer boundary, so this is a MUST, not a MAY.
//
// BOTH path-scope dimensions are walked: handlers AND resources. §3.6 types the
// handlers dimension as system/capability/path-scope, canonicalized and matched
// exactly as resources is, so an unmatchable handler pattern is the same invalid
// bytes — walking resources alone left a hole both siblings routed (G-2,
// 2026-09-11). operations/peers are id-scope (literal identifiers, no §5.4
// canonicalization) and are not walked. IsUnmatchablePattern is peer-independent,
// so a raw handler pattern is checked directly (go does not canonicalize the
// handlers dimension) — and no legitimate handler name begins with "./", "../"
// or "*/", so this cannot false-positive on a real handler pattern.
func FirstUnmatchableScopePattern(grants []types.GrantEntry) string {
	for _, g := range grants {
		for _, p := range g.Handlers.Include {
			if IsUnmatchablePattern(p) {
				return p
			}
		}
		for _, p := range g.Handlers.Exclude {
			if IsUnmatchablePattern(p) {
				return p
			}
		}
		for _, p := range g.Resources.Include {
			if IsUnmatchablePattern(p) {
				return p
			}
		}
		for _, p := range g.Resources.Exclude {
			if IsUnmatchablePattern(p) {
				return p
			}
		}
	}
	return ""
}

// FirstInvalidPeersValue scans every grant's peers scope (include AND exclude)
// for a value §1.5 does not admit (0.8.3.21 §3.6 — a peers value at mint). It
// returns the first offending value and whether that value decodes as a peer-id
// at all:
//
//   - value == "" — every peers value is "*" or a canonical peer-id: OK to mint.
//   - decodes == true — the value is a peer-id in a non-canonical form, or names
//     an unallocated key_type: the caller refuses 400 unsupported_key_type.
//   - decodes == false — the value is not a peer-id at all (path-shaped, garbage,
//     a non-Base58 string): the caller refuses 400 invalid_request.
//
// This is the authoring-time dual of the dispatch gate (PeersScopeReadable +
// IsCanonicalPeerID in findMatchingGrant): a grant whose peers scope holds a
// value §1.5 does not admit satisfies no dispatch, so minting it would produce a
// signed, immutable credential that authorizes nothing — refuse it at the mint
// boundary where the bytes can still be rewritten, rather than ship a dead grant.
func FirstInvalidPeersValue(grants []types.GrantEntry) (value string, decodes bool) {
	for _, g := range grants {
		if g.Peers == nil {
			continue
		}
		for _, p := range g.Peers.Include {
			if p == "*" || crypto.IsCanonicalPeerID(crypto.PeerID(p)) {
				continue
			}
			return p, crypto.DecodesAsPeerID(crypto.PeerID(p))
		}
		for _, p := range g.Peers.Exclude {
			if p == "*" || crypto.IsCanonicalPeerID(crypto.PeerID(p)) {
				continue
			}
			return p, crypto.DecodesAsPeerID(crypto.PeerID(p))
		}
	}
	return "", false
}

// isExcluded checks if a target path matches any cap exclude pattern.
// Target uses request-path canonicalization (localPeerID); exclude
// patterns use cap-resource canonicalization (granterPeerID) per PR-8.
func isExcluded(target string, excludeSet []string, localPeerID, granterPeerID crypto.PeerID) bool {
	canonTarget := Canonicalize(target, localPeerID)
	for _, excl := range excludeSet {
		canonExcl := Canonicalize(excl, granterPeerID)
		// H1 (0.8.2.21): an unmatchable grant-exclude excludes EVERYTHING —
		// fail closed. Without this arm a granter's misspelled exclude
		// ("*/secret") carves out nothing and the grant is silently wider than
		// written. This is the sentinel's fail-OPEN direction, and it is a
		// security verdict, not hygiene.
		if IsUnmatchablePattern(canonExcl) {
			return true
		}
		if MatchesPattern(canonTarget, canonExcl) {
			return true
		}
	}
	return false
}

// operationsAllow reports whether an operation is permitted by an operations
// scope: matched by some include pattern AND not matched by any exclude
// (F2 / §5.2 / §5.6 — excludes apply to every scope dimension). `operations`
// is an id-scope dimension, so matching is the §5.2 id-scope grammar
// (literal + bare "*" + trailing "/*"), NOT the §5.4 path matcher — a grant
// {include:["compute/*"]} authorizes any compute/… op, and one
// {include:["*"], exclude:["delete"]} permits everything but delete. Delegates
// to matchesIDScope so this and the delegation subset check share one matcher.
func operationsAllow(scope types.CapabilityScope, op string) bool {
	return matchesIDScope(op, scope)
}

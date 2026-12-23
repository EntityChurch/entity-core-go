package validate

// Conformance profile (V7 v7.72 §9.0).
//
// `core` runs the core-profile category set (CoreProfileCategoryCount; never
// hand-count it); extension-only
// categories skip with diagnostic. The two profiles are publication
// contracts: `core` scores against the type floor (§9.5), the
// CORE-TREE-* vector set (§9.5a), and the core handler set; `full`
// keeps the historical behavior (every category, every type, every op).
//
// See PROPOSAL-V7-V7.72-CORE-CONFORMANCE-PROFILE-AND-TYPE-FLOOR.md +
// Amendment 1 for the spec contract; see the IMPL-TEAM-ALIGNMENT-V7.72-CORE-
// PROFILE cohort handoff.

const (
	ProfileCore = "core"
	ProfileFull = "full"
)

// coreProfileCategories is the set of categories the oracle runs under
// `--profile core`, per V7 v7.72 §9.0. Other categories are extension-
// only and skip with a profile-keyed diagnostic. Universal address space
// added per arch's "the keystone missed this one" note (§4.1 of v7.72).
//
// Source of truth is V7 §9.0 (prose enumeration after "Oracle-side
// contract."). The drift gate at profile_v9_drift_test.go re-parses the
// spec and fails if this map and §9.0 disagree — per §10.3 of
// PROPOSAL-V7-V7.74-CORE-EXTENSIBILITY-BOUNDARY. Update both in lockstep
// when the spec adds or removes a core-profile category.
var coreProfileCategories = map[string]bool{
	catConnectivity:          true,
	catEncoding:              true,
	catUniversalAddressSpace: true,
	catPeerCanonicalization:  true,
	catFormatAgility:         true,
	catCryptoAgility:         true,
	catNegotiation:           true,
	catMultiSig:              true,
	catTypeSystem:            true,
	catHandlers:              true,
	catTreeOps:               true,
	catCapability:            true,
	catAuthz:                 true,
	catSecurity:              true,
	catConcurrency:           true, // v7.75 §9.0 fold (was a §10.2-style carve-out under v7.72)
	catResourceBounds:        true, // v7.75 §9.0 fold (gate-landed 3-way GREEN, §4.10(a)+(b) now §9.1 floor MUSTs)
	catSessionLayer:          true, // core post-0.8.3.25 B C-11 (ruled 2026-10-13, not yet folded): the session is core (SE-1)
}

// inCoreProfile reports whether a category runs under --profile core.
// CoreProfileCategoryCount is how many categories `--profile core` scores,
// for the flag help, so the help cannot drift from the set.
func CoreProfileCategoryCount() int { return len(coreProfileCategories) }

func inCoreProfile(cat string) bool {
	return coreProfileCategories[cat]
}

// coreTypeFloor is the Core Type Floor Manifest per ENTITY-CORE-PROTOCOL
// §9.5 — names verbatim from the spec table (54 at 0.8.4.11), plus any types
// coreTypeFloorRuledAheadOfSpec carries on a proposal §9.5 does not yet say;
// the conditional class is coreTypeFloorConditional. A peer claiming
// `--profile core` MUST publish these and SHOULD NOT publish others.
// Types outside this floor are treated as matched-if-present, not-a-
// FAIL-if-absent (same precedent shape as system/substitute/* via
// isProvisionalType).
//
// Source: §9.5, re-derived by TestCoreTypeFloorMatchesSpec (53 entries at
// v7.72; session-proof made 54 at 0.8.3.26).
var coreTypeFloor = map[string]bool{
	// Primitives (8) — V7 §2.4
	"primitive/any":    true,
	"primitive/bool":   true,
	"primitive/bytes":  true,
	"primitive/float":  true,
	"primitive/int":    true,
	"primitive/null":   true,
	"primitive/string": true,
	"primitive/uint":   true,

	// Structural roots / envelopes (5) — V7 §1.1, §3.1
	"entity":                   true,
	"core/entity":              true,
	"core/envelope":            true,
	"system/envelope":          true,
	"system/protocol/envelope": true,

	// Identity / hash / signature (4) — V7 §1.2, §1.5, §3.5
	"system/hash":      true,
	"system/peer":      true,
	"system/peer-id":   true,
	"system/signature": true,

	// Protocol surface (8) — V7 §3.1, §3.2, §3.3, §3.8
	"system/protocol/connect/authenticate":  true,
	"system/protocol/connect/hello":         true,
	"system/protocol/connect/session-proof": true,
	"system/protocol/error":                 true,
	"system/protocol/execute":               true,
	"system/protocol/execute/response":      true,
	"system/protocol/resource-target":       true,

	// Capability (12) — V7 §3.6, §6.2
	"system/capability/grant":              true,
	"system/capability/grant-entry":        true,
	"system/capability/id-scope":           true,
	"system/capability/path-scope":         true,
	"system/capability/request":            true,
	"system/capability/revocation":         true,
	"system/capability/revoke-request":     true,
	"system/capability/delegate-request":   true,
	"system/capability/delegation-caveats": true,
	"system/capability/policy-entry":       true,
	"system/capability/token":              true,
	"system/capability/multi-granter":      true,

	// Handler machinery (6) — V7 §3.7, §3.12, §6.1
	"system/handler":                  true,
	"system/handler/interface":        true,
	"system/handler/manifest":         true,
	"system/handler/operation-spec":   true,
	"system/handler/register-request": true,
	"system/handler/register-result":  true,

	// Tree (5) — V7 §3.9, §6.3
	"system/tree/get-request":   true,
	"system/tree/put-request":   true,
	"system/tree/listing":       true,
	"system/tree/listing-entry": true,
	"system/tree/path":          true,

	// Type-system bootstrap (3) — V7 §2.1, §2.2, §2.7
	"system/type":            true,
	"system/type/field-spec": true,
	"system/type/name":       true,

	// Operational (4) — V7 §1.2a, §3.11, §3.13
	"system/bounds":          true,
	"system/resource-limits": true,
	"system/delivery-spec":   true,
	"system/deletion-marker": true,
}

// coreTypeFloorRuledAheadOfSpec names the floor types coreTypeFloor carries
// on a proposal §9.5's text does not yet say, each with its proposal.
// TestCoreTypeFloorMatchesSpec fails the day §9.5 names one, so an entry here
// cannot outlive its fold.
var coreTypeFloorRuledAheadOfSpec = map[string]string{}

// inCoreTypeFloor reports whether a type name is part of the §9.5 Core Type
// Floor Manifest (with the types carried ahead of it).
func inCoreTypeFloor(name string) bool {
	return coreTypeFloor[name]
}

// coreTypeFloorConditional is §9.5's conditional class (ENTITY-CORE-PROTOCOL
// 0.8.4.11, -38-D folded): each type, with the handler whose registration
// owes it. Required at a peer that registers the handler, matched-if-present
// at one that does not, under either profile. Re-derived from §9.5 by
// TestCoreTypeFloorMatchesSpec.
var coreTypeFloorConditional = map[string]string{
	"system/type/validate-request":  "system/type",
	"system/type/validate-result":   "system/type",
	"system/type/violation":         "system/type",
	"system/signature/keep-request": "system/signature",
	"system/signature/keep-result":  "system/signature",
}

// extensionCarveOut is core §9.0's oracle-side contract for one check: a
// check that routes through an extension's handler is skipped under
// --profile core, with a diagnostic naming the extension. The trigger is
// the profile the peer claims (§9.0 *Profile-claim signaling*; here, the
// operator's --profile), never a 404 or 501 from the check's own setup: a
// not-found read as "not hosted" also passes a full peer whose extension is
// broken. Under --profile full the check runs, and a not-found is a FAIL.
// The message carries isProfileKeyedSkip's marker, so pass 1b allowlists it
// (TestExtensionCarveOutIsProfileKeyed).
// Until 2026-11-10 six core-category rows had no core outcome at all
// (keystone G-K-09a-1), and four more passed on a 404 at any peer.
func extensionCarveOut(client *PeerClient, extension string) (CheckOutcome, bool) {
	if client.Profile() != ProfileCore {
		return CheckOutcome{}, false
	}
	return SkipCheck("V7 v7.72 §9.0 carve-out: the check routes through " + extension + ", an extension's handler; skipped under --profile core (the claimed profile, never a not-found)"), true
}

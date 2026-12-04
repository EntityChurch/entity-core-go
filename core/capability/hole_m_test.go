package capability

// Teeth for -M (entity-core-protocol PROPOSAL-POST-0.8.3.33-M-A-PEER-WILDCARD-
// OVERLAPS-THE-PEER-IT-STANDS-FOR, DRAFT 1; arch ROUTING-2026-11-19-f §1).
//
// Built only under `-tags holes`. Every test here asserts the SPEC-INTENDED
// behaviour and is RED against today's PatternsOverlap, which strips a trailing
// "/*" and compares the remainders as character prefixes, so the peer wildcard
// "/*/" in the first segment is compared as the character '*' rather than read
// as "any peer" the way MatchesPattern (§5.4) reads it. The normal `go test`
// gate is unaffected.
//
// Discrimination (recorded 2026-11-20): with PatternsOverlap temporarily
// replaced by a segment-wise overlap (and, separately, by -M §4's
// after_peer form), every test in this file goes GREEN; reverted, not
// committed.

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// holeMPeer is {P} in -M's traces: the LOCAL peer (testPeerID), the realistic
// case — the excluded subtree is the serving peer's own, and the peer-relative
// spelling "secret/*" canonicalizes onto it.
func holeMPeer() string { return string(testPeerID) }

// TestHoleM_CheckResourceScope_PeerWildcardExcludeVsConcreteTarget is -M row
// M-a (Trace 1).
//
// The hole: grant resources include "/*/*", exclude "/*/secret/*"; a PATTERN
// target "/{P}/secret/*" with no caller exclude. The target is covered (the
// matcher recurses through "/*/"), and PatternsOverlap("/{P}/secret/*",
// "/*/secret/*") compares "/{P}/secret" with "/*/secret" as characters, answers
// false, and the pattern arm CONTINUES past the exclude. CheckResourceScope
// admits a target spanning exactly the subtree the grant excludes.
//
// Spec: ENTITY-CORE-PROTOCOL §5.2 check_resource_scope pattern arm ("for each
// grant exclude that overlaps this target, the caller must have a corresponding
// exclude that covers it"); §5.4 matches_pattern's peer-wildcard arm.
//
// The fix must make true: the target is refused (403 capability_denied at
// dispatch), while M-d's control "/{P}/public/*" stays admitted.
func TestHoleM_CheckResourceScope_PeerWildcardExcludeVsConcreteTarget(t *testing.T) {
	pid := testPeerID
	P := holeMPeer()
	grant := types.CapabilityScope{Include: []string{"/*/*"}, Exclude: []string{"/*/secret/*"}}

	// M-d control (holds today and must still hold after the fix).
	if !CheckResourceScope(&types.ResourceTarget{Targets: []string{"/" + P + "/public/*"}}, grant, pid, pid) {
		t.Fatal("M-d control: /{P}/public/* is outside the exclude and must be admitted")
	}

	for _, target := range []string{
		"/" + P + "/secret/*", // M-a
		"/" + P + "/*",        // a wider target spanning the excluded subtree
		"secret/*",            // peer-relative form of M-a (canonicalizes to /{local}/secret/*)
	} {
		if CheckResourceScope(&types.ResourceTarget{Targets: []string{target}}, grant, pid, pid) {
			t.Errorf("M-a: pattern target %q spans grant exclude /*/secret/* with no caller exclude, and was ADMITTED", target)
		}
	}
}

// TestHoleM_CheckResourceScope_ConcreteExcludeVsPeerWildcardTarget is -M rows
// M-b and M-c (Trace 2, the same hole reversed).
//
// The hole: grant include "/*/*", exclude "/{P}/secret/*"; pattern target
// "/*/secret/*" (every peer's secret subtree, P's included). PatternsOverlap
// compares "/*/secret" with "/{P}/secret", answers false, and the target is
// admitted over P's excluded subtree. Likewise the broadest target "/*/*".
//
// Spec: §5.2 check_resource_scope pattern arm; §5.4.
//
// The fix must make true: M-b is refused; M-c (the same target with the caller
// excluding "/{P}/secret/*" itself) stays admitted, so the fix is not
// "refuse every peer-wildcard target".
func TestHoleM_CheckResourceScope_ConcreteExcludeVsPeerWildcardTarget(t *testing.T) {
	pid := testPeerID
	P := holeMPeer()
	grant := types.CapabilityScope{Include: []string{"/*/*"}, Exclude: []string{"/" + P + "/secret/*"}}

	// M-c control.
	if !CheckResourceScope(&types.ResourceTarget{
		Targets: []string{"/*/secret/*"},
		Exclude: []string{"/" + P + "/secret/*"},
	}, grant, pid, pid) {
		t.Fatal("M-c control: the caller excludes the grant exclude, so /*/secret/* must be admitted")
	}

	for _, target := range []string{"/*/secret/*", "/*/*"} {
		if CheckResourceScope(&types.ResourceTarget{Targets: []string{target}}, grant, pid, pid) {
			t.Errorf("M-b: pattern target %q spans grant exclude /{P}/secret/* with no caller exclude, and was ADMITTED", target)
		}
	}
}

// TestHoleM_PatternsOverlap_PeerWildcard drives PatternsOverlap directly.
//
// The hole: every row below has a concrete path matching BOTH operands under
// §5.4 matches_pattern (the witness column), yet PatternsOverlap answers false
// because "/*/" is compared as characters. Rows are given in both operand
// orders, because check_resource_scope calls it (target, exclude) and the
// §6.3 pattern-subject arm (subject, exclude) — the "include vs exclude"
// position must not matter.
//
// Spec: §5.2 patterns_overlap ("True if any concrete path could match both
// patterns"); -M M1/M2 (a wrong false is an authorization hole).
//
// The fix must make true: PatternsOverlap(a, b) is true for every row, in both
// orders; the witness is asserted to match both operands so a row cannot be
// wrong by construction. Disjoint controls stay false.
func TestHoleM_PatternsOverlap_PeerWildcard(t *testing.T) {
	P := holeMPeer()
	rows := []struct {
		a, b, witness string
	}{
		{"/*/secret/*", "/" + P + "/secret/*", "/" + P + "/secret/x"}, // mid-path wildcard vs concrete segment
		{"/*/secret/*", "/" + P + "/*", "/" + P + "/secret/x"},        // exclude names a subtree of a concrete-peer pattern
		{"/*/*", "/" + P + "/secret/*", "/" + P + "/secret/x"},        // broadest peer wildcard vs concrete
		{"/*/a/*", "/" + P + "/a/b/*", "/" + P + "/a/b/c"},            // nested
		{"/*/secret", "/" + P + "/secret", "/" + P + "/secret"},       // exact remainder, both literal
		{"/*/secret/*", "/*/*", "/" + P + "/secret/x"},                // both wildcards, different depth
		{"/*/a/*", "/*/a/b/*", "/" + P + "/a/b/c"},                    // both wildcards, nested (holds today by accident of equal first segment)
		{"/*/secret/*", "/" + P + "/secret/deep/*", "/" + P + "/secret/deep/x"},
		{"/*/secret/*", "/" + string(testPeerB) + "/secret/*", "/" + string(testPeerB) + "/secret/x"}, // a foreign peer
	}
	for _, r := range rows {
		if !MatchesPattern(r.witness, r.a) || !MatchesPattern(r.witness, r.b) {
			t.Fatalf("bad row: witness %q must match both %q and %q", r.witness, r.a, r.b)
		}
		if !PatternsOverlap(r.a, r.b) {
			t.Errorf("PatternsOverlap(%q, %q) = false; witness %q matches both", r.a, r.b, r.witness)
		}
		if !PatternsOverlap(r.b, r.a) {
			t.Errorf("PatternsOverlap(%q, %q) = false; witness %q matches both", r.b, r.a, r.witness)
		}
	}

	// Disjoint controls: no concrete path matches both. Must stay false after
	// the fix (an always-true PatternsOverlap fails here).
	for _, c := range [][2]string{
		{"/*/secret/*", "/" + P + "/public/*"},
		{"/*/a/*", "/*/b/*"},
	} {
		if PatternsOverlap(c[0], c[1]) || PatternsOverlap(c[1], c[0]) {
			t.Errorf("control: PatternsOverlap(%q, %q) must be false (disjoint)", c[0], c[1])
		}
	}
}

// TestHoleM_CheckPathPermission_PatternSubject is the §6.3 pattern-subject arm,
// the route EXTENSION-SUBSCRIPTION §2.3's include_payload read check takes
// (ext/subscription/handler.go calls CheckCallerPathBounded("get", target, …),
// which is CheckPathPermission against the caller's cap and again against the
// serve bound).
//
// The hole: under a tree:get grant include "/*/*" exclude "/*/secret/*", the
// pattern subject "/{P}/secret/*" is admitted, because the arm forbids only a
// grant exclude that PatternsOverlap reports as overlapping. Reversed (exclude
// "/{P}/secret/*", subject "/*/secret/*") likewise.
//
// Spec: §6.3 "A pattern subject … is authorized exactly as §5.2 authorizes a
// pattern target, with the caller-exclude set empty. Every grant exclude that
// patterns_overlaps the subject is therefore uncovered, and the check MUST
// return DENY."
//
// The fix must make true: both subjects are denied, through CheckPathPermission
// and through CheckCallerPathBounded with the subscription handler's serve bound
// (its max_scope, tree:get on "/*/*"); the non-overlapping "/{P}/public/*"
// stays allowed.
func TestHoleM_CheckPathPermission_PatternSubject(t *testing.T) {
	pid := testPeerID
	P := holeMPeer()
	mk := func(excl string) types.CapabilityTokenData {
		return types.CapabilityTokenData{Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}, Exclude: []string{excl}},
		}}}
	}
	// The subscription handler's max_scope (ext/subscription/subscription_handler.go).
	serveBound := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
	}}

	trace1 := mk("/*/secret/*")
	if !CheckPathPermission("get", "/"+P+"/public/*", trace1, "system/tree", pid, pid) {
		t.Fatal("control: /{P}/public/* does not overlap /*/secret/* and must be allowed")
	}
	cases := []struct {
		name    string
		cap     types.CapabilityTokenData
		subject string
	}{
		{"trace1", trace1, "/" + P + "/secret/*"},
		{"trace1-peer-relative", trace1, "secret/*"},
		{"trace2", mk("/" + P + "/secret/*"), "/*/secret/*"},
	}
	for _, c := range cases {
		if CheckPathPermission("get", c.subject, c.cap, "system/tree", pid, pid) {
			t.Errorf("%s: CheckPathPermission admitted pattern subject %q over an overlapping grant exclude", c.name, c.subject)
		}
		if CheckCallerPathBounded("get", c.subject, c.cap, serveBound, "system/tree", pid, pid) {
			t.Errorf("%s: CheckCallerPathBounded (the include_payload call) admitted pattern subject %q", c.name, c.subject)
		}
	}
}

package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// These tests pin the §6.8 row-1 ceiling unit (serve_bound / check_caller_path,
// ENTITY-CORE-PROTOCOL §6.3, 0.8.3.1/.2). They are the unit-level companions to
// the caller-serving access checks (HandlerContext.CheckPathCapability and the
// per-handler row-1 sites).

// §6.3 serve_bound: the manifest's max_scope when declared, else the handler's
// own grant. A bound is not an authority — it carries no granter/signature and is
// only ever intersected with a principal's capability.
func TestServeBound_SelectsMaxScopeElseOwnGrant(t *testing.T) {
	ownGrant := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		}},
	}
	maxScope := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
		Resources:  types.CapabilityScope{Include: []string{"served/*"}},
	}}

	// Declared max_scope wins.
	bound := ServeBound(maxScope, ownGrant)
	if len(bound.Grants) != 1 || len(bound.Grants[0].Resources.Include) != 1 ||
		bound.Grants[0].Resources.Include[0] != "served/*" {
		t.Fatalf("serve_bound MUST return the declared max_scope when present; got %+v", bound.Grants)
	}

	// Absent max_scope falls back to the handler's own grant.
	boundNoMax := ServeBound(nil, ownGrant)
	if len(boundNoMax.Grants) != 1 || boundNoMax.Grants[0].Resources.Include[0] != "/*/*" {
		t.Fatalf("serve_bound MUST return the handler's own grant when max_scope is absent; got %+v", boundNoMax.Grants)
	}

	// A declared max_scope: [] is a present value (-41-A Z6): the bound is
	// empty and non-nil, so it admits nothing. Until 2026-11-30 this test
	// pinned the opposite (fall back to the own grant), which served under the
	// handler's whole grant a handler declared to serve nobody.
	boundEmptyMax := ServeBound([]types.GrantEntry{}, ownGrant)
	if boundEmptyMax.Grants == nil || len(boundEmptyMax.Grants) != 0 {
		t.Fatalf("a declared max_scope: [] MUST be an empty, non-nil bound; got %+v", boundEmptyMax.Grants)
	}
	if CheckCallerPath("get", "/"+string(testPeerID)+"/served/x", ownGrant, boundEmptyMax, "system/tree", testPeerID, testPeerID) {
		t.Fatal("a handler declared with max_scope: [] served a caller its own grant covers")
	}
}

// §6.8 row 1 / check_caller_path: BOTH the principal's capability AND the serve
// bound must cover the path. This is the discriminating test (the teeth): a
// principal that covers a path is still DENIED when the ceiling does not, and a
// ceiling that covers a path admits nothing when the principal does not.
func TestCheckCallerPath_BothMustPass(t *testing.T) {
	pid := testPeerID

	wide := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		}},
	}
	// A narrow serve bound: only system/tree:get under served/*.
	narrowCeiling := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
			Resources:  types.CapabilityScope{Include: []string{"served/*"}},
		}},
	}
	// A principal that covers only served/* (the opposite failing axis).
	narrowPrincipal := narrowCeiling

	within := "served/public/doc"  // inside the narrow ceiling
	beyond := "secret/private/doc" // outside the narrow ceiling

	// Both wide → allow (sanity control).
	if !CheckCallerPath("get", within, wide, wide, "system/tree", pid, pid) {
		t.Fatal("both principal and ceiling cover the path — MUST allow")
	}

	// Principal wide, ceiling narrow, path BEYOND the ceiling → DENY.
	// This is the ceiling's whole purpose: a caller whose capability is broader
	// than the handler's reach cannot direct the handler past that reach.
	if CheckCallerPath("get", beyond, wide, narrowCeiling, "system/tree", pid, pid) {
		t.Fatal("ceiling does not cover the path — MUST deny even though the principal's capability is wider (the §6.8 serve-bound ceiling)")
	}
	// Principal wide, ceiling narrow, path WITHIN the ceiling → allow (control:
	// the ceiling is a real narrowing, not an all-deny).
	if !CheckCallerPath("get", within, wide, narrowCeiling, "system/tree", pid, pid) {
		t.Fatal("ceiling covers the path and the principal is wider — MUST allow")
	}

	// Principal narrow, ceiling wide, path BEYOND the principal → DENY.
	// The dual: the ceiling is not an authority; a principal covering nothing is
	// denied under an all-permitting ceiling (RZ-1).
	if CheckCallerPath("get", beyond, narrowPrincipal, wide, "system/tree", pid, pid) {
		t.Fatal("principal does not cover the path — MUST deny even under an all-permitting ceiling (RZ-1: the ceiling confers nothing)")
	}
	// Principal narrow, ceiling wide, path WITHIN the principal → allow.
	if !CheckCallerPath("get", within, narrowPrincipal, wide, "system/tree", pid, pid) {
		t.Fatal("principal covers the path and the ceiling is wider — MUST allow")
	}

	// Wrong operation fails against both (operation axis flows through to each
	// CheckPathPermission).
	if CheckCallerPath("delete", within, wide, narrowCeiling, "system/tree", pid, pid) {
		t.Fatal("ceiling permits only get — delete MUST be denied")
	}
}

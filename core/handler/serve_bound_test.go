package handler

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

func wideCallerCapEntity(t *testing.T) (ctx *HandlerContext) {
	t.Helper()
	callerData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		}},
	}
	callerEnt, err := callerData.ToEntity()
	if err != nil {
		t.Fatalf("build caller cap entity: %v", err)
	}
	return &HandlerContext{
		LocalPeerID:      rsTestPeer,
		HandlerPattern:   "system/tree",
		CallerCapability: callerEnt,
	}
}

// TestCheckCallerPath_ServeBoundCeiling pins the §6.8 row-1 ceiling wiring in
// HandlerContext.CheckCallerPath (check_caller_path, ENTITY-CORE-PROTOCOL §6.3,
// 0.8.3.1/.3): a caller-serving access is authorized by the caller's capability
// AND the handler's serve bound (ctx.serve_bound). A caller whose capability is
// wider than the handler's serve bound cannot direct the handler past that reach.
func TestCheckCallerPath_ServeBoundCeiling(t *testing.T) {
	ctx := wideCallerCapEntity(t)

	// A narrow serve bound: only served/* under system/tree:get.
	ctx.ServeBound = []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
		Resources:  types.CapabilityScope{Include: []string{"served/*"}},
	}}

	// Within the serve bound → allowed (nil response).
	if resp := ctx.CheckCallerPath("get", "served/public/doc"); resp != nil {
		t.Fatalf("a path within the serve bound MUST be allowed; got status %d", resp.Status)
	}
	// Beyond the serve bound → 403, even though the caller's capability is wider.
	// This is the teeth: drop the ceiling check and this (wide) caller passes.
	if resp := ctx.CheckCallerPath("get", "secret/private/doc"); resp == nil || resp.Status != 403 {
		var got uint
		if resp != nil {
			got = resp.Status
		}
		t.Fatalf("a caller-serving reach beyond the handler's serve bound MUST be 403 (the §6.8 ceiling); got status %d", got)
	}

	// With no serve bound populated (ServeBound == nil, a manually-built context),
	// the ceiling cannot narrow and the caller check stands alone — the wide
	// caller now reaches the formerly-denied path.
	ctx.ServeBound = nil
	if resp := ctx.CheckCallerPath("get", "secret/private/doc"); resp != nil {
		t.Fatalf("with no serve bound, the caller check stands alone and a wide caller MUST be allowed; got status %d", resp.Status)
	}
}

// TestCheckPathCapability_NoCeiling pins that CheckPathCapability is the
// caller-ENTITLEMENT check and carries NO serve-bound ceiling — it MUST ignore
// ctx.ServeBound entirely. This is what the registry pin-bindings gate relies on:
// the "operation" names a capability permission the caller must hold, not a path
// the handler serves on the caller's behalf, so the handler's own narrow grant
// must not bound it (the registry never performs pin-bindings itself). RZ-B: the
// row is chosen at the call site by which method it calls.
func TestCheckPathCapability_NoCeiling(t *testing.T) {
	ctx := wideCallerCapEntity(t)

	// A narrow serve bound that does NOT cover the path/operation at all.
	ctx.ServeBound = []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/registry"}},
		Operations: types.CapabilityScope{Include: []string{"resolve"}},
		Resources:  types.CapabilityScope{Include: []string{"system/registry/*"}},
	}}

	// CheckPathCapability must ignore the ceiling: the wide caller covers it, so
	// the entitlement check passes even though the serve bound would not.
	if resp := ctx.CheckPathCapability("pin-bindings", "system/registry/config"); resp != nil {
		t.Fatalf("CheckPathCapability MUST be caller-only (no ceiling) — a wide caller MUST pass regardless of ServeBound; got status %d", resp.Status)
	}
}

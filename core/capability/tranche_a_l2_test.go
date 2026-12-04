package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestCheckPathPermission_TrancheA drives all 28 Level-2 cells of keystone's
// scope-cell census (tools/scope-cell-table.py @ b7987aa1) — the §6.3
// check_path_permission matrix the census marked uncovered (vectors column "—").
//
// Six families × operands, each in include and grant-exclude position:
//
//	L2-HAN-{IN,GX}: concrete · trailing/* · /*/interior · bare * · NEVER_MATCH
//	L2-RES-{IN,GX}: concrete · trailing/* · /*/interior · bare * · NEVER_MATCH
//	L2-OPE-{IN,GX}: literal · trailing/* · bare * · path-form string
//
// Each cell ships BOTH ARMS where meaningful — the deny the cell exists to drive,
// plus a positive control proving the operand is actually evaluated (not vacuously
// passing). Per-operand expectations are what §5.4 matches_pattern computes after
// §5.5 canonicalization (ENTITY-CORE-PROTOCOL / arch ROUTING-2026-10-02-b §2); the
// other two dimensions are held wide (`*`) so the cell's dimension decides. This
// witnesses, both arms, the matrix the 2026-10-02 S-3 audit verified by reading.
func TestCheckPathPermission_TrancheA(t *testing.T) {
	lkp, err := crypto.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	L := lkp.PeerID()
	okp, _ := crypto.Generate()
	P2 := okp.PeerID()

	wide := types.CapabilityScope{Include: []string{"*"}}
	inc := func(v ...string) types.CapabilityScope { return types.CapabilityScope{Include: v} }
	incExc := func(in, ex string) types.CapabilityScope {
		return types.CapabilityScope{Include: []string{in}, Exclude: []string{ex}}
	}
	mk := func(h, o, r types.CapabilityScope) types.CapabilityTokenData {
		return types.CapabilityTokenData{Grants: []types.GrantEntry{{Handlers: h, Operations: o, Resources: r}}}
	}
	// allow runs CheckPathPermission with local == granter == L.
	allow := func(op, path, handlerPattern string, h, o, r types.CapabilityScope) bool {
		return CheckPathPermission(op, path, mk(h, o, r), handlerPattern, L, L)
	}

	// A path under L and under another peer, for the resource cells.
	underL := "/" + string(L) + "/x"

	type cell struct {
		name    string
		op      string
		path    string
		handler string
		h, o, r types.CapabilityScope
		want    bool
	}

	// Default wide dimensions per family; each cell overrides exactly one.
	cells := []cell{
		// ---- L2-HAN-IN (handlers include); op/res wide, path under L ----
		{"L2-HAN-IN-concrete/allow", "read", underL, "system/tree", inc("system/tree"), wide, wide, true},
		{"L2-HAN-IN-concrete/deny", "read", underL, "system/content", inc("system/tree"), wide, wide, false},
		{"L2-HAN-IN-trailingS/allow", "read", underL, "system/tree", inc("system/*"), wide, wide, true},
		{"L2-HAN-IN-trailingS/deny", "read", underL, "other/x", inc("system/*"), wide, wide, false},
		{"L2-HAN-IN-Sinterior/allow", "read", underL, "/zzz/interior", inc("/*/interior"), wide, wide, true},
		{"L2-HAN-IN-Sinterior/deny", "read", underL, "system/tree", inc("/*/interior"), wide, wide, false},
		{"L2-HAN-IN-bareS/allow", "read", underL, "system/tree", inc("*"), wide, wide, true},
		{"L2-HAN-IN-bareS/allow2", "read", underL, "anything/else", inc("*"), wide, wide, true},
		{"L2-HAN-IN-NEVER_MATCH/deny", "read", underL, "system/tree", inc("*/"), wide, wide, false},

		// ---- L2-HAN-GX (handlers include=* , exclude=operand) ----
		{"L2-HAN-GX-concrete/deny", "read", underL, "system/tree", incExc("*", "system/tree"), wide, wide, false},
		{"L2-HAN-GX-concrete/allow", "read", underL, "system/content", incExc("*", "system/tree"), wide, wide, true},
		{"L2-HAN-GX-trailingS/deny", "read", underL, "system/tree", incExc("*", "system/*"), wide, wide, false},
		{"L2-HAN-GX-trailingS/allow", "read", underL, "other/x", incExc("*", "system/*"), wide, wide, true},
		{"L2-HAN-GX-Sinterior/deny", "read", underL, "/zzz/interior", incExc("*", "/*/interior"), wide, wide, false},
		{"L2-HAN-GX-Sinterior/allow", "read", underL, "system/tree", incExc("*", "/*/interior"), wide, wide, true},
		{"L2-HAN-GX-bareS/deny", "read", underL, "system/tree", incExc("*", "*"), wide, wide, false},
		{"L2-HAN-GX-NEVER_MATCH/deny", "read", underL, "system/tree", incExc("*", "*/"), wide, wide, false},

		// ---- L2-OPE-IN (operations include); han/res wide ----
		{"L2-OPE-IN-literal/allow", "get", underL, "system/tree", wide, inc("get"), wide, true},
		{"L2-OPE-IN-literal/deny", "put", underL, "system/tree", wide, inc("get"), wide, false},
		{"L2-OPE-IN-trailingS/allow", "tree/read", underL, "system/tree", wide, inc("tree/*"), wide, true},
		{"L2-OPE-IN-trailingS/deny", "get", underL, "system/tree", wide, inc("tree/*"), wide, false},
		{"L2-OPE-IN-bareS/allow", "get", underL, "system/tree", wide, inc("*"), wide, true},
		{"L2-OPE-IN-bareS/allow2", "anything", underL, "system/tree", wide, inc("*"), wide, true},
		{"L2-OPE-IN-path-formstring/allow", "/p/x", underL, "system/tree", wide, inc("/p/x"), wide, true},
		{"L2-OPE-IN-path-formstring/deny", "get", underL, "system/tree", wide, inc("/p/x"), wide, false},

		// ---- L2-OPE-GX (operations include=*, exclude=operand) ----
		{"L2-OPE-GX-literal/deny", "get", underL, "system/tree", wide, incExc("*", "get"), wide, false},
		{"L2-OPE-GX-literal/allow", "put", underL, "system/tree", wide, incExc("*", "get"), wide, true},
		{"L2-OPE-GX-trailingS/deny", "tree/read", underL, "system/tree", wide, incExc("*", "tree/*"), wide, false},
		{"L2-OPE-GX-trailingS/allow", "get", underL, "system/tree", wide, incExc("*", "tree/*"), wide, true},
		{"L2-OPE-GX-bareS/deny", "get", underL, "system/tree", wide, incExc("*", "*"), wide, false},
		{"L2-OPE-GX-path-formstring/deny", "/p/x", underL, "system/tree", wide, incExc("*", "/p/x"), wide, false},
		{"L2-OPE-GX-path-formstring/allow", "get", underL, "system/tree", wide, incExc("*", "/p/x"), wide, true},

		// ---- L2-RES-IN (resources include); han/op wide, path varies ----
		{"L2-RES-IN-concrete/allow", "read", "/" + string(L) + "/system/tree/x", "system/tree", wide, wide, inc("/" + string(L) + "/system/tree/x"), true},
		{"L2-RES-IN-concrete/deny", "read", "/" + string(L) + "/other", "system/tree", wide, wide, inc("/" + string(L) + "/system/tree/x"), false},
		{"L2-RES-IN-trailingS/allow", "read", "/" + string(L) + "/a/b", "system/tree", wide, wide, inc("/" + string(L) + "/a/*"), true},
		{"L2-RES-IN-trailingS/deny", "read", "/" + string(L) + "/c", "system/tree", wide, wide, inc("/" + string(L) + "/a/*"), false},
		{"L2-RES-IN-Sinterior/allow", "read", "/" + string(L) + "/interior", "system/tree", wide, wide, inc("/*/interior"), true},
		{"L2-RES-IN-Sinterior/deny", "read", "/" + string(L) + "/other", "system/tree", wide, wide, inc("/*/interior"), false},
		{"L2-RES-IN-bareS/allow", "read", underL, "system/tree", wide, wide, inc("*"), true},
		{"L2-RES-IN-bareS/deny", "read", "/" + string(P2) + "/x", "system/tree", wide, wide, inc("*"), false},
		{"L2-RES-IN-NEVER_MATCH/deny", "read", underL, "system/tree", wide, wide, inc("*/"), false},

		// ---- L2-RES-GX (resources include=*, exclude=operand); path varies ----
		{"L2-RES-GX-concrete/deny", "read", "/" + string(L) + "/secret", "system/tree", wide, wide, incExc("*", "/"+string(L)+"/secret"), false},
		{"L2-RES-GX-concrete/allow", "read", "/" + string(L) + "/public", "system/tree", wide, wide, incExc("*", "/"+string(L)+"/secret"), true},
		{"L2-RES-GX-trailingS/deny", "read", "/" + string(L) + "/s/x", "system/tree", wide, wide, incExc("*", "/"+string(L)+"/s/*"), false},
		{"L2-RES-GX-trailingS/allow", "read", "/" + string(L) + "/public", "system/tree", wide, wide, incExc("*", "/"+string(L)+"/s/*"), true},
		{"L2-RES-GX-Sinterior/deny", "read", "/" + string(L) + "/interior", "system/tree", wide, wide, incExc("*", "/*/interior"), false},
		{"L2-RES-GX-Sinterior/allow", "read", "/" + string(L) + "/public", "system/tree", wide, wide, incExc("*", "/*/interior"), true},
		{"L2-RES-GX-bareS/deny", "read", underL, "system/tree", wide, wide, incExc("*", "*"), false},
		{"L2-RES-GX-NEVER_MATCH/deny", "read", underL, "system/tree", wide, wide, incExc("*", "*/"), false},
	}

	for _, c := range cells {
		got := allow(c.op, c.path, c.handler, c.h, c.o, c.r)
		if got != c.want {
			t.Errorf("%s: CheckPathPermission(op=%q path=%q handler=%q) = %v, want %v",
				c.name, c.op, c.path, c.handler, got, c.want)
		}
	}
	t.Logf("Tranche A: drove %d L2 check_path_permission cell-arms across 6 families", len(cells))
}

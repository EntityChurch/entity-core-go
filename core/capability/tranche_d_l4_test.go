package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestScopeSubset_TrancheD drives every Level-4 cell of keystone's scope-cell
// census (tools/scope-cell-table.py @ 4bb5e3d0) — §5.6 scope_subset, the mint /
// delegation attenuation check — CP-16 input D.
//
// The census lists 36 L4 cells; arch's tranche plan (ROUTING-2026-09-12-d §6c)
// names "the L4 mint subset, 23 cells" without enumerating them. Rather than
// guess the 23, this drives all 36, so whichever subset was meant is covered:
//
//	L4-HAN-{INC,XIN}: concrete · trailing/* · /*/interior · bare * · NEVER_MATCH
//	L4-RES-{INC,XIN}: concrete · trailing/* · /*/interior · bare * · NEVER_MATCH
//	L4-OPE-{INC,XIN}: literal · trailing/* · bare * · path-form string
//	L4-PEE-{INC,XIN}: literal · trailing/* · bare * · path-form string
//
// INC = include-coverage (every child include covered by a parent include);
// XIN = exclude-inheritance (every parent exclude covered by a child exclude).
// Both arms per cell where the operand admits one: the subset the cell exists
// to accept and the widening it exists to refuse. Expectations are what §5.6
// pattern_covers computes in the census's "local (both sides)" frame — child
// granter == parent granter == local — with the other three dimensions held
// identical on both sides so the cell's dimension decides.
//
// Two operand families are degenerate since 0.8.3.24, and are driven as such:
//   - NEVER_MATCH (path-scope): matches_pattern is false in either operand, so
//     an unmatchable pattern covers nothing and is covered by nothing — even by
//     itself, and even by bare "*".
//   - peers trailing/* and path-form string (id-scope): scope_readable admits
//     only "*" or a canonical peer-id on peers, so a grant carrying either is
//     unreadable and grant_subset is false in both directions.
//
// Not driven here, on purpose: arms where go's raw handlers reading (scopeContains
// — "go does not canonicalize the handlers dimension") and §5.6's canonicalizing
// pattern_covers give different answers — a relative vs absolute spelling of the
// same local handler, and a foreign-peer handler pattern under bare "*". Those
// are a go reading routed to arch, not a cell result.
func TestScopeSubset_TrancheD(t *testing.T) {
	lkp, err := crypto.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	L := lkp.PeerID()
	k2, _ := crypto.Generate()
	k3, _ := crypto.Generate()
	P2, P3 := string(k2.PeerID()), string(k3.PeerID())

	wide := types.CapabilityScope{Include: []string{"*"}}
	inc := func(v ...string) types.CapabilityScope { return types.CapabilityScope{Include: v} }
	ex := func(v ...string) types.CapabilityScope {
		if v == nil {
			v = []string{}
		}
		return types.CapabilityScope{Include: []string{"*"}, Exclude: v}
	}
	abs := func(rest string) string { return "/" + string(L) + "/" + rest }

	type dims struct {
		h, o, r types.CapabilityScope
		p       *types.CapabilityScope
	}
	grant := func(d dims) types.GrantEntry {
		return types.GrantEntry{Handlers: d.h, Operations: d.o, Resources: d.r, Peers: d.p}
	}
	han := func(s types.CapabilityScope) dims { return dims{h: s, o: wide, r: wide} }
	ope := func(s types.CapabilityScope) dims { return dims{h: wide, o: s, r: wide} }
	res := func(s types.CapabilityScope) dims { return dims{h: wide, o: wide, r: s} }
	pee := func(s types.CapabilityScope) dims { return dims{h: wide, o: wide, r: wide, p: &s} }

	type cell struct {
		name          string
		parent, child dims
		want          bool
	}

	cells := []cell{
		// ---- L4-HAN-INC (handlers include coverage) ----
		{"L4-HAN-INC-concrete/covered", han(inc("system/tree")), han(inc("system/tree")), true},
		{"L4-HAN-INC-concrete/widen", han(inc("system/tree")), han(inc("system/content")), false},
		{"L4-HAN-INC-trailingS/covered", han(inc("system/*")), han(inc("system/tree")), true},
		{"L4-HAN-INC-trailingS/covered-self", han(inc("system/*")), han(inc("system/*")), true},
		{"L4-HAN-INC-trailingS/widen-sibling", han(inc("system/*")), han(inc("other/x")), false},
		{"L4-HAN-INC-trailingS/widen-bare", han(inc("system/*")), han(inc("*")), false},
		{"L4-HAN-INC-Sinterior/covered", han(inc("/*/interior")), han(inc("/" + P2 + "/interior")), true},
		{"L4-HAN-INC-Sinterior/widen", han(inc("/*/interior")), han(inc(abs("other"))), false},
		{"L4-HAN-INC-bareS/covered", han(inc("*")), han(inc("system/tree")), true},
		{"L4-HAN-INC-bareS/covered-self", han(inc("*")), han(inc("*")), true},
		{"L4-HAN-INC-NEVER_MATCH/parent-self", han(inc("*/x")), han(inc("*/x")), false},
		{"L4-HAN-INC-NEVER_MATCH/under-bare", han(inc("*")), han(inc("*/x")), false},
		{"L4-HAN-INC-NEVER_MATCH/parent-covers-nothing", han(inc("*/x")), han(inc("system/tree")), false},

		// ---- L4-HAN-XIN (handlers exclude inheritance; include * both sides) ----
		{"L4-HAN-XIN-concrete/inherited", han(ex("system/secret")), han(ex("system/secret")), true},
		{"L4-HAN-XIN-concrete/inherited-broader", han(ex("system/secret")), han(ex("system/*")), true},
		{"L4-HAN-XIN-concrete/dropped", han(ex("system/secret")), han(ex()), false},
		{"L4-HAN-XIN-concrete/moved", han(ex("system/secret")), han(ex("system/other")), false},
		{"L4-HAN-XIN-trailingS/inherited", han(ex("system/*")), han(ex("system/*")), true},
		{"L4-HAN-XIN-trailingS/inherited-bare", han(ex("system/*")), han(ex("*")), true},
		{"L4-HAN-XIN-trailingS/narrowed", han(ex("system/*")), han(ex("system/secret")), false},
		{"L4-HAN-XIN-trailingS/dropped", han(ex("system/*")), han(ex()), false},
		{"L4-HAN-XIN-Sinterior/inherited", han(ex("/*/interior")), han(ex("/*/interior")), true},
		{"L4-HAN-XIN-Sinterior/narrowed", han(ex("/*/interior")), han(ex(abs("interior"))), false},
		{"L4-HAN-XIN-Sinterior/dropped", han(ex("/*/interior")), han(ex()), false},
		{"L4-HAN-XIN-bareS/inherited", han(ex("*")), han(ex("*")), true},
		{"L4-HAN-XIN-bareS/narrowed", han(ex("*")), han(ex("system/*")), false},
		{"L4-HAN-XIN-bareS/dropped", han(ex("*")), han(ex()), false},
		{"L4-HAN-XIN-NEVER_MATCH/self", han(ex("*/x")), han(ex("*/x")), false},
		{"L4-HAN-XIN-NEVER_MATCH/bare", han(ex("*/x")), han(ex("*")), false},
		{"L4-HAN-XIN-NEVER_MATCH/control", han(ex("x")), han(ex("*")), true},

		// ---- L4-RES-INC (resources include coverage) ----
		{"L4-RES-INC-concrete/covered", res(inc(abs("a"))), res(inc(abs("a"))), true},
		{"L4-RES-INC-concrete/covered-relative", res(inc(abs("a"))), res(inc("a")), true},
		{"L4-RES-INC-concrete/widen", res(inc(abs("a"))), res(inc(abs("b"))), false},
		{"L4-RES-INC-trailingS/covered", res(inc(abs("a/*"))), res(inc(abs("a/b"))), true},
		{"L4-RES-INC-trailingS/covered-self", res(inc(abs("a/*"))), res(inc("a/*")), true},
		{"L4-RES-INC-trailingS/widen", res(inc(abs("a/*"))), res(inc(abs("*"))), false},
		{"L4-RES-INC-Sinterior/covered", res(inc("/*/interior")), res(inc("interior")), true},
		{"L4-RES-INC-Sinterior/covered-foreign", res(inc("/*/interior")), res(inc("/" + P2 + "/interior")), true},
		{"L4-RES-INC-Sinterior/widen", res(inc("/*/interior")), res(inc("/*/*")), false},
		{"L4-RES-INC-bareS/covered", res(inc("*")), res(inc(abs("a/b"))), true},
		{"L4-RES-INC-bareS/widen-foreign", res(inc("*")), res(inc("/" + P2 + "/a")), false},
		{"L4-RES-INC-bareS/widen-peer-wildcard", res(inc("*")), res(inc("/*/*")), false},
		{"L4-RES-INC-NEVER_MATCH/parent-self", res(inc("*/x")), res(inc("*/x")), false},
		{"L4-RES-INC-NEVER_MATCH/under-bare", res(inc("*")), res(inc("*/x")), false},
		{"L4-RES-INC-NEVER_MATCH/reserved", res(inc("./x")), res(inc("./x")), false},

		// ---- L4-RES-XIN (resources exclude inheritance) ----
		{"L4-RES-XIN-concrete/inherited", res(ex(abs("s"))), res(ex("s")), true},
		{"L4-RES-XIN-concrete/inherited-broader", res(ex(abs("s"))), res(ex("*")), true},
		{"L4-RES-XIN-concrete/dropped", res(ex(abs("s"))), res(ex()), false},
		{"L4-RES-XIN-concrete/moved", res(ex(abs("s"))), res(ex(abs("t"))), false},
		{"L4-RES-XIN-trailingS/inherited", res(ex(abs("s/*"))), res(ex(abs("s/*"))), true},
		{"L4-RES-XIN-trailingS/narrowed", res(ex(abs("s/*"))), res(ex(abs("s/x"))), false},
		{"L4-RES-XIN-Sinterior/inherited", res(ex("/*/interior")), res(ex("/*/interior")), true},
		{"L4-RES-XIN-Sinterior/inherited-peer-wildcard", res(ex("/*/interior")), res(ex("/*/*")), true},
		{"L4-RES-XIN-Sinterior/narrowed-local", res(ex("/*/interior")), res(ex("interior")), false},
		{"L4-RES-XIN-bareS/inherited", res(ex("*")), res(ex(abs("*"))), true},
		{"L4-RES-XIN-bareS/narrowed", res(ex("*")), res(ex(abs("a/*"))), false},
		{"L4-RES-XIN-NEVER_MATCH/self", res(ex("*/x")), res(ex("*/x")), false},
		{"L4-RES-XIN-NEVER_MATCH/bare", res(ex("*/x")), res(ex("*")), false},
		{"L4-RES-XIN-NEVER_MATCH/control", res(ex("x")), res(ex("*")), true},

		// ---- L4-OPE-INC (operations, id-scope: literal, no path transforms) ----
		{"L4-OPE-INC-literal/covered", ope(inc("get")), ope(inc("get")), true},
		{"L4-OPE-INC-literal/widen", ope(inc("get")), ope(inc("put")), false},
		{"L4-OPE-INC-literal/widen-bare", ope(inc("get")), ope(inc("*")), false},
		{"L4-OPE-INC-trailingS/covered", ope(inc("tree/*")), ope(inc("tree/read")), true},
		{"L4-OPE-INC-trailingS/covered-self", ope(inc("tree/*")), ope(inc("tree/*")), true},
		{"L4-OPE-INC-trailingS/widen", ope(inc("tree/*")), ope(inc("get")), false},
		{"L4-OPE-INC-bareS/covered", ope(inc("*")), ope(inc("anything")), true},
		{"L4-OPE-INC-bareS/covered-self", ope(inc("*")), ope(inc("*")), true},
		{"L4-OPE-INC-path-formstring/covered", ope(inc("/p/x")), ope(inc("/p/x")), true},
		{"L4-OPE-INC-path-formstring/not-canonicalized", ope(inc("/p/x")), ope(inc("p/x")), false},
		{"L4-OPE-INC-path-formstring/widen", ope(inc("/p/x")), ope(inc("/p/*")), false},

		// ---- L4-OPE-XIN ----
		{"L4-OPE-XIN-literal/inherited", ope(ex("get")), ope(ex("get")), true},
		{"L4-OPE-XIN-literal/inherited-bare", ope(ex("get")), ope(ex("*")), true},
		{"L4-OPE-XIN-literal/dropped", ope(ex("get")), ope(ex()), false},
		{"L4-OPE-XIN-literal/moved", ope(ex("get")), ope(ex("put")), false},
		{"L4-OPE-XIN-trailingS/inherited", ope(ex("tree/*")), ope(ex("tree/*")), true},
		{"L4-OPE-XIN-trailingS/narrowed", ope(ex("tree/*")), ope(ex("tree/read")), false},
		{"L4-OPE-XIN-bareS/inherited", ope(ex("*")), ope(ex("*")), true},
		{"L4-OPE-XIN-bareS/narrowed", ope(ex("*")), ope(ex("get")), false},
		{"L4-OPE-XIN-path-formstring/inherited", ope(ex("/p/x")), ope(ex("/p/x")), true},
		{"L4-OPE-XIN-path-formstring/not-canonicalized", ope(ex("/p/x")), ope(ex("p/x")), false},

		// ---- L4-PEE-INC (peers, id-scope; values are "*" or a canonical peer-id) ----
		{"L4-PEE-INC-literal/covered", pee(inc(P2)), pee(inc(P2)), true},
		{"L4-PEE-INC-literal/widen", pee(inc(P2)), pee(inc(P3)), false},
		{"L4-PEE-INC-literal/widen-bare", pee(inc(P2)), pee(inc("*")), false},
		{"L4-PEE-INC-bareS/covered", pee(inc("*")), pee(inc(P2)), true},
		{"L4-PEE-INC-bareS/covered-self", pee(inc("*")), pee(inc("*")), true},
		{"L4-PEE-INC-trailingS/unreadable-parent", pee(inc("team/*")), pee(inc("team/a")), false},
		{"L4-PEE-INC-trailingS/unreadable-child", pee(inc("*")), pee(inc("team/*")), false},
		{"L4-PEE-INC-path-formstring/unreadable-parent", pee(inc("/p/x")), pee(inc("/p/x")), false},
		{"L4-PEE-INC-path-formstring/unreadable-child", pee(inc("*")), pee(inc("/p/x")), false},

		// ---- L4-PEE-XIN ----
		{"L4-PEE-XIN-literal/inherited", pee(ex(P2)), pee(ex(P2)), true},
		{"L4-PEE-XIN-literal/inherited-bare", pee(ex(P2)), pee(ex("*")), true},
		{"L4-PEE-XIN-literal/dropped", pee(ex(P2)), pee(ex()), false},
		{"L4-PEE-XIN-literal/moved", pee(ex(P2)), pee(ex(P3)), false},
		{"L4-PEE-XIN-bareS/inherited", pee(ex("*")), pee(ex("*")), true},
		{"L4-PEE-XIN-bareS/narrowed", pee(ex("*")), pee(ex(P2)), false},
		{"L4-PEE-XIN-trailingS/unreadable-parent", pee(ex("team/*")), pee(ex("team/*")), false},
		{"L4-PEE-XIN-trailingS/unreadable-child", pee(ex(P2)), pee(ex(P2, "team/*")), false},
		{"L4-PEE-XIN-path-formstring/unreadable-parent", pee(ex("/p/x")), pee(ex("/p/x")), false},
		{"L4-PEE-XIN-path-formstring/unreadable-child", pee(ex(P2)), pee(ex(P2, "/p/x")), false},
	}

	families := map[string]bool{}
	for _, c := range cells {
		parent := types.CapabilityTokenData{Grants: []types.GrantEntry{grant(c.parent)}}
		child := types.CapabilityTokenData{Grants: []types.GrantEntry{grant(c.child)}}
		if got := IsAttenuated(child, parent, L, L, L); got != c.want {
			t.Errorf("%s: IsAttenuated = %v, want %v", c.name, got, c.want)
		}
		// Census cell id = the name up to the arm.
		for i := range c.name {
			if c.name[i] == '/' {
				families[c.name[:i]] = true
				break
			}
		}
	}
	if len(families) != 36 {
		t.Errorf("drove %d distinct L4 cells, want all 36 of the census", len(families))
	}
	t.Logf("Tranche D: drove %d arms across %d L4 scope_subset cells", len(cells), len(families))
}

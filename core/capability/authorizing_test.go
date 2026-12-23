package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// AuthorizingEntry (-P DRAFT 3 §1): the first entry that admits as asked;
// when none does, the first that admits all but its narrowing terms; else
// refused. Mutation: return passing[0] whenever it passes (first-wins) → the
// "a later entry admits" arm is red; drop the fallback → the "narrows" arm.
func TestAuthorizingEntry_FirstAdmittingThenFirstUnnarrowed(t *testing.T) {
	e := func(op string) types.GrantEntry {
		return types.GrantEntry{Operations: types.CapabilityScope{Include: []string{op}}}
	}
	passing := []types.GrantEntry{e("a"), e("b"), e("c")}
	is := func(op string) func(types.GrantEntry) bool {
		return func(g types.GrantEntry) bool { return g.Operations.Include[0] == op }
	}
	none := func(types.GrantEntry) bool { return false }

	if g, ok := AuthorizingEntry(passing, is("b"), is("a")); !ok || g.Operations.Include[0] != "b" {
		t.Errorf("a later entry admits as asked: got %v %v, want b", g.Operations.Include, ok)
	}
	if g, ok := AuthorizingEntry(passing, none, is("c")); !ok || g.Operations.Include[0] != "c" {
		t.Errorf("none admits as asked, c admits all but narrowing: got %v %v, want c", g.Operations.Include, ok)
	}
	if _, ok := AuthorizingEntry(passing, none, nil); ok {
		t.Error("none admits and the handler narrows nothing: want refused")
	}
	if _, ok := AuthorizingEntry(nil, is("a"), is("a")); ok {
		t.Error("no passing entry: want refused")
	}
}

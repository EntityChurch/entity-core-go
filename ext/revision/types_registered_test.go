package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// RegisterTypes drops ReflectType's error, so a type that cannot be
// described is simply absent from what the peer installs. The conflict
// record's 4.0 shape (§2.2) went missing that way on 2026-12-19 (a nested
// struct with no registered type), and only the wire row type_conflict saw
// it. Each type the handler registers must be there, with its fields.
func TestRegisterTypes_TheConflictRecordIsFourPointZeros(t *testing.T) {
	r := types.NewTypeRegistry()
	types.RegisterCoreTypes(r)
	NewHandler().RegisterTypes(r)
	def, ok := r.Get(types.TypeRevisionConflict)
	if !ok {
		t.Fatalf("%s is not registered", types.TypeRevisionConflict)
	}
	for _, f := range []string{"path", "frontier", "shown"} {
		if _, ok := def.Fields[f]; !ok {
			t.Errorf("%s has no field %q: %v", types.TypeRevisionConflict, f, def.Fields)
		}
	}
	// B-616 (arch A-21h-2): frontier is {array_of: {type_ref: primitive/any}}.
	// Core §2.4 has no primitive/map; rust and py publish this form.
	if fr := def.Fields["frontier"]; fr.ArrayOf == nil || fr.ArrayOf.TypeRef != "primitive/any" {
		t.Errorf("frontier is %+v, want array_of primitive/any", fr.ArrayOf)
	}
	for _, f := range []string{"caller_side", "local", "remote", "strategy"} {
		if _, ok := def.Fields[f]; ok {
			t.Errorf("%s still describes 3.21's %q", types.TypeRevisionConflict, f)
		}
	}
}

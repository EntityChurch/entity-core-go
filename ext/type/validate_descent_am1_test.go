package typeext

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// -M Amendment 1 §9.5: validate descends to every depth and fails closed.
// Each case asserts valid and the violation's field, the two compared values
// (core §3.10 M3), on the failing arm and on its control.

type descentCase struct {
	name      string
	types     []types.TypeDefinition
	typeName  string
	data      any
	wantValid bool
	wantField string // the one structural violation's field, when !wantValid
}

func runDescentCases(t *testing.T, cases []descentCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env := newTestEnv(t)
			for _, d := range c.types {
				env.install(t, d)
			}
			r := env.validate(t, makeEntity(t, c.typeName, c.data), c.typeName)
			if r.Valid != c.wantValid {
				t.Fatalf("valid = %v, want %v (violations %+v)", r.Valid, c.wantValid, r.Violations)
			}
			if c.wantValid {
				if len(r.Violations) != 0 {
					t.Fatalf("valid:true with violations %+v", r.Violations)
				}
				return
			}
			if len(r.Violations) != 1 {
				t.Fatalf("want exactly one violation, got %+v", r.Violations)
			}
			v := r.Violations[0]
			if v.Kind != types.ViolationKindStructural || v.Field != c.wantField {
				t.Fatalf("violation (kind %q, field %q), want (structural, %q): %+v", v.Kind, v.Field, c.wantField, v)
			}
		})
	}
}

func rec(name string, fields map[string]types.FieldSpec) types.TypeDefinition {
	return types.TypeDefinition{Name: name, Fields: fields}
}

// VIOLATION-FIELD-2: a member whose type_ref names a type the peer does not
// hold is valid:false, structural, field = the member (§9.5 (b)).
func TestValidate_AnUnresolvedMemberTypeIsAStructuralViolation(t *testing.T) {
	runDescentCases(t, []descentCase{
		{"unresolved", []types.TypeDefinition{rec("t/vf2", map[string]types.FieldSpec{"m": {TypeRef: "t/absent"}})},
			"t/vf2", map[string]any{"m": map[string]any{}}, false, "m"},
		{"control: a type the peer holds, satisfied", []types.TypeDefinition{
			rec("t/vf2c", map[string]types.FieldSpec{"m": {TypeRef: "t/held"}}),
			rec("t/held", map[string]types.FieldSpec{"x": {TypeRef: "primitive/uint"}})},
			"t/vf2c", map[string]any{"m": map[string]any{"x": uint64(1)}}, true, ""},
		{"unresolved at depth: array_of", []types.TypeDefinition{rec("t/vf2a", map[string]types.FieldSpec{"m": {ArrayOf: &types.FieldSpec{TypeRef: "t/absent"}}})},
			"t/vf2a", map[string]any{"m": []any{map[string]any{}}}, false, "m"},
		{"unresolved at depth: map_of", []types.TypeDefinition{rec("t/vf2m", map[string]types.FieldSpec{"m": {MapOf: &types.FieldSpec{TypeRef: "t/absent"}}})},
			"t/vf2m", map[string]any{"m": map[string]any{"k": map[string]any{}}}, false, "m"},
		{"unresolved at depth: a record's member", []types.TypeDefinition{
			rec("t/vf2r", map[string]types.FieldSpec{"m": {TypeRef: "t/mid"}}),
			rec("t/mid", map[string]types.FieldSpec{"y": {TypeRef: "t/absent"}})},
			"t/vf2r", map[string]any{"m": map[string]any{"y": map[string]any{}}}, false, "m"},
		{"unresolved parent in the extends chain", []types.TypeDefinition{
			rec("t/vf2e", map[string]types.FieldSpec{"m": {TypeRef: "t/child"}}),
			{Name: "t/child", Extends: "t/absent"}},
			"t/vf2e", map[string]any{"m": map[string]any{}}, false, "m"},
		{"an extends cycle", []types.TypeDefinition{
			rec("t/vf2y", map[string]types.FieldSpec{"m": {TypeRef: "t/cy1"}}),
			{Name: "t/cy1", Extends: "t/cy2"}, {Name: "t/cy2", Extends: "t/cy1"}},
			"t/vf2y", map[string]any{"m": map[string]any{}}, false, "m"},
	})
}

// VIOLATION-FIELD-3: a type that only extends a primitive validates as that
// primitive (NTS §5.5.2; §9.5 (c)).
func TestValidate_AnExtendedPrimitiveValidatesAsThePrimitive(t *testing.T) {
	defs := []types.TypeDefinition{
		rec("t/vf3", map[string]types.FieldSpec{"m": {TypeRef: "t/count"}}),
		{Name: "t/count", Extends: "primitive/uint"},
	}
	runDescentCases(t, []descentCase{
		{"a text string", defs, "t/vf3", map[string]any{"m": "seven"}, false, "m"},
		{"control: an unsigned integer", defs, "t/vf3", map[string]any{"m": uint64(7)}, true, ""},
		{"through two extends", append(defs[:1:1], types.TypeDefinition{Name: "t/count", Extends: "t/count0"},
			types.TypeDefinition{Name: "t/count0", Extends: "primitive/uint"}), "t/vf3", map[string]any{"m": "seven"}, false, "m"},
	})
}

// VIOLATION-FIELD-4: a named type with no fields holds a bare record (NTS
// §2.8; §9.5 (d)).
func TestValidate_AFieldlessNamedTypeHoldsABareRecord(t *testing.T) {
	defs := []types.TypeDefinition{
		rec("t/vf4", map[string]types.FieldSpec{"m": {TypeRef: "t/empty"}}),
		{Name: "t/empty"},
	}
	runDescentCases(t, []descentCase{
		{"5", defs, "t/vf4", map[string]any{"m": uint64(5)}, false, "m"},
		{"control: {}", defs, "t/vf4", map[string]any{"m": map[string]any{}}, true, ""},
	})
}

// §9.5 (a): descent through union_of; the first matching variant wins.
func TestValidate_DescendsUnionOf(t *testing.T) {
	defs := []types.TypeDefinition{
		rec("t/un", map[string]types.FieldSpec{"m": {UnionOf: []types.FieldSpec{{TypeRef: "primitive/string"}, {TypeRef: "t/pt"}}}}),
		rec("t/pt", map[string]types.FieldSpec{"x": {TypeRef: "primitive/uint"}}),
	}
	runDescentCases(t, []descentCase{
		{"a record variant whose member is wrong", defs, "t/un", map[string]any{"m": map[string]any{"x": "no"}}, false, "m"},
		{"control: the record variant", defs, "t/un", map[string]any{"m": map[string]any{"x": uint64(1)}}, true, ""},
		{"control: the string variant", defs, "t/un", map[string]any{"m": "s"}, true, ""},
	})
}

// A type that recurses through its value descends as deep as the value goes.
func TestValidate_ARecursiveTypeDescendsTheWholeValue(t *testing.T) {
	defs := []types.TypeDefinition{
		rec("t/node", map[string]types.FieldSpec{
			"v":    {TypeRef: "primitive/uint"},
			"kids": {ArrayOf: &types.FieldSpec{TypeRef: "t/node"}, Optional: true},
		}),
	}
	leaf := func(v any) map[string]any { return map[string]any{"v": v} }
	runDescentCases(t, []descentCase{
		{"a wrong value three levels down", defs, "t/node",
			map[string]any{"v": uint64(1), "kids": []any{map[string]any{"v": uint64(2), "kids": []any{leaf("bad")}}}}, false, "kids"},
		{"control", defs, "t/node",
			map[string]any{"v": uint64(1), "kids": []any{map[string]any{"v": uint64(2), "kids": []any{leaf(uint64(3))}}}}, true, ""},
	})
}

// §9.5 (e): a failure inside no member names "".
func TestValidate_AFailureInsideNoMemberNamesTheEmptyField(t *testing.T) {
	env := newTestEnv(t)
	env.install(t, rec("t/top", map[string]types.FieldSpec{"m": {TypeRef: "primitive/uint"}}))
	for _, c := range []struct {
		name, typ string
		data      any
	}{
		{"data is not a map", "t/top", uint64(5)},
		{"the type does not resolve", "t/not-held", map[string]any{"m": uint64(1)}},
	} {
		r := env.validate(t, makeEntity(t, c.typ, c.data), c.typ)
		if r.Valid || len(r.Violations) != 1 || r.Violations[0].Field != "" || r.Violations[0].Kind != types.ViolationKindStructural {
			t.Fatalf("%s: want valid:false, one structural violation with field \"\"; got %+v", c.name, r)
		}
	}
}

// §9.5 (f): a narrowing violation on a system/type entity names `fields`.
func TestValidate_ANarrowingViolationNamesFields(t *testing.T) {
	env := newTestEnv(t)
	r0 := types.NewTypeRegistry()
	types.RegisterCoreTypes(r0)
	for _, d := range r0.All() {
		env.install(t, d)
	}
	parentMin := mustConstraint(t, types.ConstraintMinData{Min: 5}.ToEntity)
	childMin := mustConstraint(t, types.ConstraintMinData{Min: 1}.ToEntity)
	env.install(t, types.TypeDefinition{Name: "app/n-parent", Fields: map[string]types.FieldSpec{
		"age": {TypeRef: "primitive/uint", Constraints: []entity.Entity{parentMin}}}})
	for _, c := range []struct {
		name  string
		min   entity.Entity
		valid bool
	}{
		{"a widening child", childMin, false},
		{"control: a narrowing child", mustConstraint(t, types.ConstraintMinData{Min: 9}.ToEntity), true},
	} {
		child := types.TypeDefinition{Name: "app/n-child", Extends: "app/n-parent", Fields: map[string]types.FieldSpec{
			"age": {TypeRef: "primitive/uint", Constraints: []entity.Entity{c.min}}}}
		ent, err := child.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		r := env.validate(t, ent, types.TypeType)
		if r.Valid != c.valid {
			t.Fatalf("%s: valid = %v, want %v: %+v", c.name, r.Valid, c.valid, r.Violations)
		}
		if c.valid {
			continue
		}
		if len(r.Violations) != 1 || r.Violations[0].Field != "fields" {
			t.Fatalf("%s: want one violation with field \"fields\", got %+v", c.name, r.Violations)
		}
	}
}

// Fail-closed descent must not fail go's own types: every type_ref the core
// registry declares, at any depth, resolves in it. A system/type entity
// validates against the registry's own system/type.
func TestCoreRegistryResolvesEveryTypeItReferences(t *testing.T) {
	r := types.NewTypeRegistry()
	types.RegisterCoreTypes(r)
	defs := map[string]types.TypeDefinition{}
	for _, d := range r.All() {
		defs[d.Name] = d
	}
	if len(defs) < 100 {
		t.Fatalf("the core registry holds %d types; this scan expects the whole registry", len(defs))
	}
	lookup := func(n string) (types.TypeDefinition, bool) { d, ok := defs[n]; return d, ok }
	var walk func(owner string, s types.FieldSpec)
	walk = func(owner string, s types.FieldSpec) {
		if s.TypeRef != "" {
			if _, _, _, fault := effectiveType(s.TypeRef, lookup, 0); fault != "" {
				t.Errorf("%s: %s", owner, fault)
			}
		}
		if s.ArrayOf != nil {
			walk(owner, *s.ArrayOf)
		}
		if s.MapOf != nil {
			// -M Am. 2 §10.4 descends into keys: every key_type go
			// declares is a primitive, or extends one (NTS §4.2).
			kt := s.KeyType
			if kt == "" {
				kt = defaultKeyType
			}
			if prim, _, _, fault := effectiveType(kt, lookup, 0); fault != "" || prim == "" {
				t.Errorf("%s: key_type %s is no primitive (%s)", owner, kt, fault)
			}
			walk(owner, *s.MapOf)
		}
		for _, u := range s.UnionOf {
			walk(owner, u)
		}
	}
	for _, d := range defs {
		if _, _, _, fault := effectiveType(d.Name, lookup, 0); fault != "" {
			t.Errorf("%s: %s", d.Name, fault)
		}
		for f, s := range d.Fields {
			walk(d.Name+"."+f, s)
		}
	}

	env := newTestEnv(t)
	for _, d := range r.All() {
		env.install(t, d)
	}
	minC := mustConstraint(t, types.ConstraintMinData{Min: 1}.ToEntity)
	sample := types.TypeDefinition{Name: "app/sample", Fields: map[string]types.FieldSpec{
		"a": {TypeRef: "primitive/uint", Constraints: []entity.Entity{minC}},
		"b": {ArrayOf: &types.FieldSpec{TypeRef: "primitive/string"}, Optional: true},
		"c": {MapOf: &types.FieldSpec{TypeRef: "system/hash"}},
	}}
	ent, err := sample.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if res := env.validate(t, ent, types.TypeType); !res.Valid {
		t.Fatalf("a system/type entity does not validate against go's own system/type: %+v", res.Violations)
	}
}

package typeext

import (
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// -M Amendment 2 §10.2–§10.4 (VIOLATION-FIELD-5…8): the four `field` edges,
// validate's 64 levels, and map_of's key arm.

// installCore installs go's own core registry, so a system/type entity's own
// data validates (phase 1) and only the narrowing walk can fail it.
func installCore(t *testing.T, env *testEnv) {
	t.Helper()
	r := types.NewTypeRegistry()
	types.RegisterCoreTypes(r)
	for _, d := range r.All() {
		env.install(t, d)
	}
}

// fieldsNamed is the set of violation fields in r.
func fieldsNamed(r types.ValidateResultData) map[string]bool {
	out := map[string]bool{}
	for _, v := range r.Violations {
		out[v.Field] = true
	}
	return out
}

// VIOLATION-FIELD-5 (§10.2, R-M3): a system/type entity whose extends names a
// parent that does not resolve, or whose chain cycles, met in the narrowing
// walk → valid:false, field "extends". Mutations: verifyNarrowing naming
// "fields" or "" for an unresolved parent → "unresolved" fails; the walk as
// recursion with no seen set → "a stored cycle" overflows the stack (the
// pre-Am. 2 walk did, taking the process down); dropping the level bound →
// "65 links" passes.
func TestValidate_AnUnresolvedOrCyclicParentNamesExtends(t *testing.T) {
	env := newTestEnv(t)
	installCore(t, env)
	env.install(t, types.TypeDefinition{Name: "app/vf5-parent", Fields: map[string]types.FieldSpec{"a": {TypeRef: "primitive/uint"}}})
	env.install(t, types.TypeDefinition{Name: "app/vf5-cy1", Extends: "app/vf5-cy2"})
	env.install(t, types.TypeDefinition{Name: "app/vf5-cy2", Extends: "app/vf5-cy1"})
	// A chain of n links above app/vf5-l0: app/vf5-l<n> extends … app/vf5-l0.
	env.install(t, types.TypeDefinition{Name: "app/vf5-l0"})
	for i := 1; i <= 64; i++ {
		env.install(t, types.TypeDefinition{Name: fmt.Sprintf("app/vf5-l%d", i), Extends: fmt.Sprintf("app/vf5-l%d", i-1)})
	}
	for _, c := range []struct {
		name, extends string
		valid         bool
	}{
		{"unresolved", "app/vf5-absent", false},
		{"a stored cycle", "app/vf5-cy1", false},
		{"itself", "app/vf5-child", false},
		{"65 links (the subject's own, then 64)", "app/vf5-l64", false},
		{"control: 64 links", "app/vf5-l63", true},
		{"control: a held parent the narrowing satisfies", "app/vf5-parent", true},
	} {
		child := types.TypeDefinition{Name: "app/vf5-child", Extends: c.extends}
		ent, err := child.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		r := env.validate(t, ent, types.TypeType)
		if r.Valid != c.valid {
			t.Fatalf("%s: valid = %v, want %v: %+v", c.name, r.Valid, c.valid, r.Violations)
		}
		if !c.valid && (len(r.Violations) != 1 || r.Violations[0].Field != "extends" || r.Violations[0].Kind != types.ViolationKindStructural) {
			t.Fatalf("%s: want one structural violation naming \"extends\", got %+v", c.name, r.Violations)
		}
	}
}

// encodeRaw encodes v to ECF for a direct structuralCheck call: the handler's
// own decode is the receive boundary's (32 levels, ecf.MaxNestedLevels), which
// a 64-level value cannot pass, so the level count is driven below it.
func encodeRaw(t *testing.T, v any) cbor.RawMessage {
	t.Helper()
	b, err := ecf.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// mapLookup resolves names from defs.
func mapLookup(defs ...types.TypeDefinition) typeLookup {
	m := map[string]types.TypeDefinition{}
	for _, d := range defs {
		m[d.Name] = d
	}
	return func(n string) (types.TypeDefinition, bool) { d, ok := m[n]; return d, ok }
}

// wantOne asserts structuralCheck's answer: no violation when field is
// "-", else exactly one structural violation naming field.
func wantOne(t *testing.T, name string, vs []types.Violation, field string) {
	t.Helper()
	if field == "-" {
		if len(vs) != 0 {
			t.Fatalf("%s: want valid, got %+v", name, vs)
		}
		return
	}
	if len(vs) != 1 || vs[0].Field != field || vs[0].Kind != types.ViolationKindStructural {
		t.Fatalf("%s: want one structural violation naming %q, got %+v", name, field, vs)
	}
}

// VIOLATION-FIELD-6 (§10.3, R-M4): validate descends exactly 64 levels, a
// level being an extends link followed or a type_ref followed into a nested
// record; past it the value is not satisfied, field the top-level member.
// The row's input is a type nesting itself through array_of: 63 and 64
// levels → valid, 65 → not. Mutations: maxTypeDepth 65 → "65 records"
// passes; 63 → "64 records" fails; counting array_of (or a record's member)
// as a level, as go did before Am. 2 → "63 records" fails.
func TestValidate_DescendsExactly64Levels(t *testing.T) {
	node := types.TypeDefinition{Name: "t/vf6-node", Fields: map[string]types.FieldSpec{
		"c": {ArrayOf: &types.FieldSpec{TypeRef: "t/vf6-node"}, Optional: true}}}
	outer := rec("t/vf6", map[string]types.FieldSpec{"m": {TypeRef: "t/vf6-node"}})
	lookup := mapLookup(node, outer)
	// nested is n records, each the one element of its parent's c.
	nested := func(n int) any {
		v := map[string]any{}
		for i := 1; i < n; i++ {
			v = map[string]any{"c": []any{v}}
		}
		return v
	}
	for _, c := range []struct {
		n     int
		field string
	}{{1, "-"}, {63, "-"}, {64, "-"}, {65, "m"}, {66, "m"}} {
		wantOne(t, fmt.Sprintf("%d records through array_of", c.n),
			structuralCheck("t/vf6", encodeRaw(t, map[string]any{"m": nested(c.n)}), lookup), c.field)
	}

	// The same 64 counted along m's type_ref and its extends links: a member
	// typed p<k>, k links above primitive/uint, holding 7 (no value nesting),
	// is 1 + k levels (-M Am. 4 §12, Am. 5 §13: m's own type_ref is a level).
	// Mutation: count the descent only into a record, as go did until
	// 2026-12-10 → "64 extends links" reads valid.
	defs := []types.TypeDefinition{{Name: "t/vf6-p1", Extends: "primitive/uint"}}
	for i := 2; i <= 66; i++ {
		defs = append(defs, types.TypeDefinition{Name: fmt.Sprintf("t/vf6-p%d", i), Extends: fmt.Sprintf("t/vf6-p%d", i-1)})
	}
	for _, c := range []struct {
		k     int
		field string
	}{{62, "-"}, {63, "-"}, {64, "m"}, {65, "m"}} {
		o := rec(fmt.Sprintf("t/vf6-pk%d", c.k), map[string]types.FieldSpec{"m": {TypeRef: fmt.Sprintf("t/vf6-p%d", c.k)}})
		wantOne(t, fmt.Sprintf("%d extends links", c.k),
			structuralCheck(o.Name, encodeRaw(t, map[string]any{"m": uint64(7)}), mapLookup(append(defs, o)...)), c.field)
	}

	// The count runs along the path: k links above a record, then the
	// descent into it, is k+1 levels.
	rdefs := []types.TypeDefinition{{Name: "t/vf6-r0"}}
	for i := 1; i <= 64; i++ {
		rdefs = append(rdefs, types.TypeDefinition{Name: fmt.Sprintf("t/vf6-r%d", i), Extends: fmt.Sprintf("t/vf6-r%d", i-1)})
	}
	for _, c := range []struct {
		k     int
		field string
	}{{63, "-"}, {64, "m"}} {
		o := rec(fmt.Sprintf("t/vf6-rk%d", c.k), map[string]types.FieldSpec{"m": {TypeRef: fmt.Sprintf("t/vf6-r%d", c.k)}})
		wantOne(t, fmt.Sprintf("%d extends links, then a record", c.k),
			structuralCheck(o.Name, encodeRaw(t, map[string]any{"m": map[string]any{}}), mapLookup(append(rdefs, o)...)), c.field)
	}

	// The entity's own type: 65 links above a record is under no member.
	wantOne(t, "control: the entity's own type, 64 links", structuralCheck("t/vf6-r64",
		encodeRaw(t, map[string]any{}), mapLookup(append(rdefs, types.TypeDefinition{Name: "t/vf6-r65", Extends: "t/vf6-r64"})...)), "-")
	wantOne(t, "the entity's own type, 65 links", structuralCheck("t/vf6-r65",
		encodeRaw(t, map[string]any{}), mapLookup(append(rdefs, types.TypeDefinition{Name: "t/vf6-r65", Extends: "t/vf6-r64"})...)), "")
}

// VIOLATION-FIELD-6 through the handler, at the depth the receive boundary
// lets through: a value the handler can decode answers by the level count.
func TestValidate_DescentThroughTheHandler(t *testing.T) {
	defs := []types.TypeDefinition{
		{Name: "t/vf6h-node", Fields: map[string]types.FieldSpec{
			"c": {ArrayOf: &types.FieldSpec{TypeRef: "t/vf6h-node"}, Optional: true},
			"v": {TypeRef: "primitive/uint", Optional: true}}},
		rec("t/vf6h", map[string]types.FieldSpec{"m": {TypeRef: "t/vf6h-node"}}),
	}
	bad := map[string]any{"c": []any{map[string]any{"c": []any{map[string]any{"v": "x"}}}}}
	good := map[string]any{"c": []any{map[string]any{"c": []any{map[string]any{"v": uint64(1)}}}}}
	runDescentCases(t, []descentCase{
		{"a wrong leaf three records down", defs, "t/vf6h", map[string]any{"m": bad}, false, "m"},
		{"control", defs, "t/vf6h", map[string]any{"m": good}, true, ""},
	})
}

// VIOLATION-FIELD-7 (§10.4, R-M8): descent covers a map_of's keys. Mutation:
// drop the key arm → "a text key under key_type uint" passes.
func TestValidate_MapOfKeysAreChecked(t *testing.T) {
	defs := []types.TypeDefinition{
		rec("t/vf7", map[string]types.FieldSpec{"m": {MapOf: &types.FieldSpec{TypeRef: "primitive/bool"}, KeyType: "primitive/uint"}}),
		rec("t/vf7s", map[string]types.FieldSpec{"m": {MapOf: &types.FieldSpec{TypeRef: "primitive/bool"}}}),
		rec("t/vf7h", map[string]types.FieldSpec{"m": {MapOf: &types.FieldSpec{TypeRef: "primitive/bool"}, KeyType: "t/vf7-bytes"}}),
		{Name: "t/vf7-bytes", Extends: "primitive/bytes"},
		rec("t/vf7u", map[string]types.FieldSpec{"m": {MapOf: &types.FieldSpec{TypeRef: "primitive/bool"}, KeyType: "t/vf7-absent"}}),
		rec("t/vf7r", map[string]types.FieldSpec{"m": {MapOf: &types.FieldSpec{TypeRef: "primitive/bool"}, KeyType: "t/vf7-rec"}}),
		{Name: "t/vf7-rec"},
	}
	runDescentCases(t, []descentCase{
		{"a text key under key_type uint", defs, "t/vf7", map[string]any{"m": map[any]any{"k": true}}, false, "m"},
		{"control: an unsigned-integer key", defs, "t/vf7", map[string]any{"m": map[any]any{uint64(3): true}}, true, ""},
		{"a negative-integer key under uint", defs, "t/vf7", map[string]any{"m": map[any]any{int64(-3): true}}, false, "m"},
		{"one bad key among good", defs, "t/vf7", map[string]any{"m": map[any]any{uint64(1): true, uint64(2): true, "x": true}}, false, "m"},
		{"the value still checked", defs, "t/vf7", map[string]any{"m": map[any]any{uint64(1): "no"}}, false, "m"},
		{"default key type: an integer key", defs, "t/vf7s", map[string]any{"m": map[any]any{uint64(3): true}}, false, "m"},
		{"control: default key type, a text key", defs, "t/vf7s", map[string]any{"m": map[any]any{"k": true}}, true, ""},
		{"key_type that does not resolve", defs, "t/vf7u", map[string]any{"m": map[any]any{"k": true}}, false, "m"},
		{"key_type a record: no key satisfies it", defs, "t/vf7r", map[string]any{"m": map[any]any{"k": true}}, false, "m"},
		{"control: an empty map", defs, "t/vf7", map[string]any{"m": map[any]any{}}, true, ""},
	})
	// A byte-string key under a key_type that extends primitive/bytes: Go
	// maps cannot key on []byte, so build the CBOR by hand: {"m": {h'0102': true}}.
	lookup := mapLookup(defs...)
	raw := cbor.RawMessage{0xa1, 0x61, 'm', 0xa1, 0x42, 0x01, 0x02, 0xf5}
	wantOne(t, "control: key_type extends bytes, a byte-string key", structuralCheck("t/vf7h", raw, lookup), "-")
	rawText := cbor.RawMessage{0xa1, 0x61, 'm', 0xa1, 0x61, 'k', 0xf5}
	wantOne(t, "key_type extends bytes, a text key", structuralCheck("t/vf7h", rawText, lookup), "m")
}

// VIOLATION-FIELD-8 (§10.2, rust item 6): the entity's own type has no
// fields and data is not a map → valid:false, field "" ((d) with (e)).
// Mutation: structuralCheck skipping the map test for a fieldless type →
// "5" passes.
func TestValidate_AFieldlessOwnTypeNonMapDataNamesEmpty(t *testing.T) {
	env := newTestEnv(t)
	env.install(t, types.TypeDefinition{Name: "t/vf8"})
	for _, c := range []struct {
		name  string
		data  any
		valid bool
	}{
		{"data 5", uint64(5), false},
		{"data a text string", "x", false},
		{"data an array", []any{}, false},
		{"control: data {}", map[string]any{}, true},
	} {
		r := env.validate(t, makeEntity(t, "t/vf8", c.data), "t/vf8")
		if r.Valid != c.valid {
			t.Fatalf("%s: valid = %v, want %v: %+v", c.name, r.Valid, c.valid, r.Violations)
		}
		if !c.valid && (len(r.Violations) != 1 || r.Violations[0].Field != "" || r.Violations[0].Kind != types.ViolationKindStructural) {
			t.Fatalf("%s: want one structural violation naming \"\", got %+v", c.name, r.Violations)
		}
	}
}

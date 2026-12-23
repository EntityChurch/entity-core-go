package types

import (
	"reflect"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
)

// -C Am. 5 row 57: a block that writes `fields: {}` publishes it, and one
// that writes none publishes none. omitempty dropped the first.
func TestTypeDefinitionWritesFieldsOnlyWhenTheBlockDoes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields map[string]FieldSpec
		want   bool
	}{
		{"nil", nil, false},
		{"empty", map[string]FieldSpec{}, true},
		{"one", map[string]FieldSpec{"a": {TypeRef: "primitive/uint"}}, true},
	} {
		raw, err := ecf.Encode(TypeDefinition{Name: "x", Fields: tc.fields})
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := ecf.Decode(raw, &m); err != nil {
			t.Fatal(err)
		}
		if _, has := m["fields"]; has != tc.want {
			t.Errorf("%s: fields member present = %v, want %v", tc.name, has, tc.want)
		}
	}
}

// NTS §4.9 and CONTINUATION §2.6 write `fields: {}`; go publishes them so.
func TestEmptyFieldsBlocksPublishTheirFieldsMember(t *testing.T) {
	r := NewTypeRegistry()
	RegisterCoreTypes(r)
	for _, n := range []string{TypeDeletionMarker, "system/continuation/abandon-request"} {
		d, ok := r.Get(n)
		if !ok {
			t.Fatalf("%s not registered", n)
		}
		raw, err := ecf.Encode(d)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := ecf.Decode(raw, &m); err != nil {
			t.Fatal(err)
		}
		f, has := m["fields"]
		if !has {
			t.Errorf("%s: published without fields; its home writes fields: {}", n)
			continue
		}
		if fm, _ := f.(map[any]any); len(fm) != 0 {
			t.Errorf("%s: fields = %v, want {}", n, f)
		}
	}
}

// An untagged embedded struct is inlined on the wire, so its members are the
// type's: the create requests published a definition with no fields.
func TestReflectTypeInlinesAnUntaggedEmbeddedStruct(t *testing.T) {
	r := NewTypeRegistry()
	RegisterCoreTypes(r)
	inner, err := r.ReflectType("x/attestation", reflect.TypeOf(AttestationData{}))
	if err != nil {
		t.Fatal(err)
	}
	outer, err := r.ReflectType("x/create-request", reflect.TypeOf(AttestationCreateRequestData{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(inner.Fields) == 0 || !reflect.DeepEqual(inner.Fields, outer.Fields) {
		t.Errorf("embedded fields not inlined: inner %d fields, outer %v", len(inner.Fields), outer.Fields)
	}

	type base struct {
		A string `cbor:"a"`
		B string `cbor:"b"`
	}
	type withOuter struct {
		base
		B uint64 `cbor:"b"`
	}
	d, err := r.ReflectType("x/with-outer", reflect.TypeOf(withOuter{}))
	if err != nil {
		t.Fatal(err)
	}
	if d.Fields["a"].TypeRef != "primitive/string" || d.Fields["b"].TypeRef != "primitive/uint" {
		t.Errorf("outer member must win and the embedded one stay: %v", d.Fields)
	}
}

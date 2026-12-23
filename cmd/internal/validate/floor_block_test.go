package validate

import (
	"sort"
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// TestGoPublishesEveryFloorTypeAsItsBlock: §9.5 "a core block determines its
// published entity [MUST]". Every floor type go publishes is its block, member
// for member, with extends only where the block has it. The census flattened
// extends away, so go published system/handler/manifest extending
// system/handler/interface, which §3.7's block does not, and nothing failed.
func TestGoPublishesEveryFloorTypeAsItsBlock(t *testing.T) {
	reg := localTypeRegistry()
	var names []string
	for n := range coreTypeFloor {
		names = append(names, n)
	}
	sort.Strings(names)
	compared := 0
	for _, n := range names {
		d, ok := reg.Get(n)
		if !ok {
			t.Errorf("%s: go does not publish this floor type", n)
			continue
		}
		diffs, src, has := floorBlockDiff(n, d)
		if !has {
			continue
		}
		compared++
		if len(diffs) > 0 {
			t.Errorf("%s against %s: %v", n, src, diffs)
		}
	}
	// The reference holds a block for all 54 at 0.8.4.11; fewer compared means
	// it lost some, and the rows for those fall back to the lenient census.
	if compared != len(names) {
		t.Fatalf("compared %d of %d floor types against a block; the spec reference did not load them", compared, len(names))
	}
}

// TestFloorBlockDiffHasTeeth: each difference the census used to flatten or
// downgrade is a difference here.
func TestFloorBlockDiffHasTeeth(t *testing.T) {
	reg := localTypeRegistry()
	base, _ := reg.Get("system/handler/manifest")
	clone := func() types.TypeDefinition {
		c := base
		c.Fields = map[string]types.FieldSpec{}
		for k, v := range base.Fields {
			c.Fields[k] = v
		}
		return c
	}
	if d, _, _ := floorBlockDiff(base.Name, base); len(d) != 0 {
		t.Fatalf("baseline differs: %v", d)
	}
	cases := map[string]func(*types.TypeDefinition){
		"extends added": func(d *types.TypeDefinition) { d.Extends = "system/handler/interface" },
		"extra field": func(d *types.TypeDefinition) {
			d.Fields["extra"] = types.FieldSpec{TypeRef: "primitive/string", Optional: true}
		},
		"optional field missing": func(d *types.TypeDefinition) { delete(d.Fields, "max_scope") },
		"optional flipped":       func(d *types.TypeDefinition) { f := d.Fields["pattern"]; f.Optional = false; d.Fields["pattern"] = f },
		"nested type_ref": func(d *types.TypeDefinition) {
			f := d.Fields["max_scope"]
			a := *f.ArrayOf
			a.TypeRef = "primitive/any"
			f.ArrayOf = &a
			d.Fields["max_scope"] = f
		},
		"default the block lacks": func(d *types.TypeDefinition) { f := d.Fields["name"]; f.Default = "x"; d.Fields["name"] = f },
		"key_type the block lacks": func(d *types.TypeDefinition) {
			f := d.Fields["operations"]
			f.KeyType = "primitive/string"
			d.Fields["operations"] = f
		},
	}
	for name, mut := range cases {
		c := clone()
		mut(&c)
		if d, _, _ := floorBlockDiff(c.Name, c); len(d) == 0 {
			t.Errorf("%s: no difference reported", name)
		}
	}
	env, _ := reg.Get("core/envelope")
	env.Fields = map[string]types.FieldSpec{"root": env.Fields["root"], "included": {MapOf: env.Fields["included"].MapOf, Optional: true}}
	if d, _, _ := floorBlockDiff("core/envelope", env); len(d) == 0 {
		t.Error("core/envelope without the block's key_type: no difference reported")
	}
}

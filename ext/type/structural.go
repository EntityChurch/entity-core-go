package typeext

import (
	"fmt"
	"sort"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// typeLookup resolves a type name to its definition; nil resolves nothing.
type typeLookup func(name string) (types.TypeDefinition, bool)

// maxTypeDepth bounds both an extends chain and the descent into a value
// (ENTITY-NATIVE-TYPE-SYSTEM §15.3's RECOMMENDED 64). A descent that would go
// deeper is a fault, never a pass: valid:true there would claim a check that
// was not run (core §3.10 as -M Amendment 1 §9.5 (b) words it).
const maxTypeDepth = 64

// primitiveNames is the primitive registry (ENTITY-NATIVE-TYPE-SYSTEM §3.1).
// The registry binds each as a fieldless type, so a primitive is recognised by
// name before any lookup: a fieldless named type is a bare record (§2.8), a
// primitive is not.
var primitiveNames = map[string]bool{
	"primitive/string": true,
	"primitive/bytes":  true,
	"primitive/uint":   true,
	"primitive/int":    true,
	"primitive/float":  true,
	"primitive/bool":   true,
	"primitive/null":   true,
	"primitive/any":    true,
}

// effectiveType resolves name's extends chain (ENTITY-NATIVE-TYPE-SYSTEM §6):
// prim is the primitive the chain extends, "" for a record type; fields are
// the chain's merged fields. fault is non-empty when the chain does not
// resolve, cycles (§6.2), or exceeds the depth bound (§15.3); the caller
// reports it as a structural violation (-M Amendment 1 §9.5 (b)).
func effectiveType(name string, lookup typeLookup) (prim string, fields map[string]types.FieldSpec, fault string) {
	fields = map[string]types.FieldSpec{}
	seen := map[string]bool{}
	cur := name
	for depth := 0; ; depth++ {
		if primitiveNames[cur] {
			return cur, fields, ""
		}
		if depth >= maxTypeDepth {
			return "", nil, fmt.Sprintf("type %q: extends chain deeper than %d", name, maxTypeDepth)
		}
		if seen[cur] {
			return "", nil, fmt.Sprintf("type %q: extends cycle at %q", name, cur)
		}
		seen[cur] = true
		if lookup == nil {
			return "", nil, fmt.Sprintf("type %q does not resolve at this peer", cur)
		}
		def, ok := lookup(cur)
		if !ok {
			return "", nil, fmt.Sprintf("type %q does not resolve at this peer", cur)
		}
		for k, v := range def.Fields {
			if _, own := fields[k]; !own {
				fields[k] = v
			}
		}
		if def.Extends == "" {
			return "", fields, ""
		}
		cur = def.Extends
	}
}

// structuralCheck is core §3.10's structural check of an entity's data
// against its type: a required member absent, or a member not of its declared
// type at any depth (-M Amendment 1 §9.5 (a)). Each violation names the
// top-level member (M3); a failure that is inside no member (the type does not
// resolve, or data is not what the type's slot holds) names "" (§9.5 (e)).
func structuralCheck(typeName string, data cbor.RawMessage, lookup typeLookup) []types.Violation {
	prim, fields, fault := effectiveType(typeName, lookup)
	if fault != "" {
		return []types.Violation{{Field: "", Kind: types.ViolationKindStructural, Reason: fault}}
	}
	if prim != "" {
		// A type that extends a primitive validates as that primitive
		// (ENTITY-NATIVE-TYPE-SYSTEM §5.5.2, §5.5.3).
		if why := primitiveFault(data, prim); why != "" {
			return []types.Violation{{Field: "", Kind: types.ViolationKindStructural, Reason: fmt.Sprintf("type %q extends %s: %s", typeName, prim, why)}}
		}
		return nil
	}
	members, err := decodeDataMap(data)
	if err != nil {
		return []types.Violation{{Field: "", Kind: types.ViolationKindStructural, Reason: "entity data is not a map: " + err.Error()}}
	}
	var violations []types.Violation
	for _, fname := range sortedNames(fields) {
		spec := fields[fname]
		raw, present := members[fname]
		if !present {
			if !spec.Optional {
				violations = append(violations, types.Violation{
					Field:  fname,
					Kind:   types.ViolationKindStructural,
					Reason: "required field is absent",
				})
			}
			continue
		}
		if why := valueFault(raw, spec, lookup, 0); why != "" {
			violations = append(violations, types.Violation{
				Field:  fname,
				Kind:   types.ViolationKindStructural,
				Reason: why,
			})
		}
	}
	return violations
}

// valueFault is ENTITY-NATIVE-TYPE-SYSTEM §7.3's validate_value as -M
// Amendment 1 §9.5 rewrites it: it descends type_ref, array_of, map_of and
// union_of to every depth, and reports the first fault as a reason ("" when
// the value satisfies spec).
func valueFault(raw cbor.RawMessage, spec types.FieldSpec, lookup typeLookup, depth int) string {
	if depth > maxTypeDepth {
		return fmt.Sprintf("value nests deeper than %d", maxTypeDepth)
	}
	switch {
	case spec.TypeRef != "":
		return typeRefFault(raw, spec.TypeRef, lookup, depth)
	case spec.ArrayOf != nil:
		var arr []cbor.RawMessage
		if ecf.Decode(raw, &arr) != nil {
			return "declared array_of, the value is not an array"
		}
		for i, el := range arr {
			if why := valueFault(el, *spec.ArrayOf, lookup, depth+1); why != "" {
				return fmt.Sprintf("element %d: %s", i, why)
			}
		}
	case spec.MapOf != nil:
		var m map[interface{}]cbor.RawMessage
		if ecf.Decode(raw, &m) != nil {
			return "declared map_of, the value is not a map"
		}
		keys := make([]string, 0, len(m))
		byKey := make(map[string]cbor.RawMessage, len(m))
		for k, v := range m {
			ks := fmt.Sprintf("%v", k)
			keys = append(keys, ks)
			byKey[ks] = v
		}
		sort.Strings(keys)
		for _, k := range keys {
			if why := valueFault(byKey[k], *spec.MapOf, lookup, depth+1); why != "" {
				return fmt.Sprintf("value at %s: %s", k, why)
			}
		}
	case len(spec.UnionOf) > 0:
		// §7.3.1: the first variant that validates wins.
		for _, variant := range spec.UnionOf {
			if valueFault(raw, variant, lookup, depth) == "" {
				return ""
			}
		}
		return "the value matches no union_of variant"
	}
	return ""
}

// typeRefFault validates a value against a type_ref: a primitive, a type that
// extends a primitive (validated as that primitive, §5.5.2), or a named type,
// whose slot holds a bare record (§2.8) whether or not it declares fields. A
// type_ref that does not resolve is not satisfied (-M Amendment 1 §9.5 (b)).
func typeRefFault(raw cbor.RawMessage, ref string, lookup typeLookup, depth int) string {
	prim, fields, fault := effectiveType(ref, lookup)
	if fault != "" {
		return "declared " + ref + ": " + fault
	}
	if prim != "" {
		if why := primitiveFault(raw, prim); why != "" {
			if prim == ref {
				return why
			}
			return fmt.Sprintf("declared %s, which extends %s: %s", ref, prim, why)
		}
		return ""
	}
	inner, err := decodeDataMap(raw)
	if err != nil {
		return fmt.Sprintf("declared %s, a record, but the value is not a map", ref)
	}
	for _, n := range sortedNames(fields) {
		fs := fields[n]
		v, present := inner[n]
		if !present {
			if !fs.Optional {
				return fmt.Sprintf("member %s: required field is absent", n)
			}
			continue
		}
		if why := valueFault(v, fs, lookup, depth+1); why != "" {
			return fmt.Sprintf("member %s: %s", n, why)
		}
	}
	return ""
}

func sortedNames(fields map[string]types.FieldSpec) []string {
	names := make([]string, 0, len(fields))
	for n := range fields {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// primitiveFault checks raw CBOR against a primitive's encoding
// (ENTITY-CBOR-ENCODING's type-to-encoding mapping); "" on a match.
// primitive/any accepts any value; primitive/null is left permissive.
func primitiveFault(raw cbor.RawMessage, ref string) string {
	var err error
	switch ref {
	case "primitive/string":
		var s string
		err = ecf.Decode(raw, &s)
	case "primitive/bytes":
		var b []byte
		err = ecf.Decode(raw, &b)
	case "primitive/uint":
		var u uint64
		err = ecf.Decode(raw, &u)
	case "primitive/int":
		var i int64
		err = ecf.Decode(raw, &i)
	case "primitive/float":
		var f float64
		err = ecf.Decode(raw, &f)
	case "primitive/bool":
		var b bool
		err = ecf.Decode(raw, &b)
	}
	if err != nil {
		return fmt.Sprintf("field declared %s but the value is not one", ref)
	}
	return ""
}

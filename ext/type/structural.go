package typeext

import (
	"bytes"
	"fmt"
	"sort"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// typeLookup resolves a type name to its definition; nil resolves nothing.
type typeLookup func(name string) (types.TypeDefinition, bool)

// maxTypeDepth is the number of levels validate descends, exactly
// (ENTITY-NATIVE-TYPE-SYSTEM §15.3 as -M Am. 2 §10.3 makes it a MUST for
// validate; one protocol number, Am. 5 §13). A level is one step of
// resolution or descent: an extends link followed, or a type_ref descended
// (Am. 4 §12). array_of, map_of and union_of are not levels. The count
// runs along one path from the entity's own type, so a member whose
// validation needs a 65th level is not satisfied: valid:false, field the
// top-level member it was under (§10.3), and "" when it is under none.
const maxTypeDepth = 64

// descentDec re-walks a member value the receive boundary already bounded
// (core §4.10(d), ecf.MaxNestedLevels). Its own bound is set far above any
// value 64 levels can need, so the level count above, never the decoder,
// decides where validate stops; a decode that fails anyway is a fault, never
// a pass.
var descentDec cbor.DecMode

func init() {
	var err error
	if descentDec, err = (cbor.DecOptions{MaxNestedLevels: 4096}).DecMode(); err != nil {
		panic("typeext: descent decoder: " + err.Error())
	}
}

// defaultKeyType is a map_of's key type when it declares none
// (ENTITY-NATIVE-TYPE-SYSTEM §4.2's key_type row, §7.3's key arm).
const defaultKeyType = "primitive/string"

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

// tooDeep is the fault a 65th level reports (-M Am. 2 §10.3).
func tooDeep() string {
	return fmt.Sprintf("validation needs more than %d levels (ENTITY-NATIVE-TYPE-SYSTEM §15.3; -M Am. 2 §10.3)", maxTypeDepth)
}

// effectiveType resolves name's extends chain (ENTITY-NATIVE-TYPE-SYSTEM §6),
// starting level levels deep: prim is the primitive the chain extends, "" for
// a record type; fields are the chain's merged fields; out is the level after
// every extends link followed (each is one, -M Am. 2 §10.3). fault is
// non-empty when the chain does not resolve, cycles (§6.2), or needs more
// than maxTypeDepth levels; the caller reports it as a structural violation
// (-M Am. 1 §9.5 (b)).
func effectiveType(name string, lookup typeLookup, level int) (prim string, fields map[string]types.FieldSpec, out int, fault string) {
	fields = map[string]types.FieldSpec{}
	seen := map[string]bool{}
	cur := name
	for {
		if primitiveNames[cur] {
			return cur, fields, level, ""
		}
		if seen[cur] {
			return "", nil, level, fmt.Sprintf("type %q: extends cycle at %q", name, cur)
		}
		seen[cur] = true
		if lookup == nil {
			return "", nil, level, fmt.Sprintf("type %q does not resolve at this peer", cur)
		}
		def, ok := lookup(cur)
		if !ok {
			return "", nil, level, fmt.Sprintf("type %q does not resolve at this peer", cur)
		}
		for k, v := range def.Fields {
			if _, own := fields[k]; !own {
				fields[k] = v
			}
		}
		if def.Extends == "" {
			return "", fields, level, ""
		}
		level++
		if level > maxTypeDepth {
			return "", nil, level, fmt.Sprintf("type %q: %s", name, tooDeep())
		}
		cur = def.Extends
	}
}

// structuralCheck is core §3.10's structural check of an entity's data
// against its type: a required member absent, or a member not of its declared
// type at any depth up to 64 levels (-M Am. 1 §9.5 (a); Am. 2 §10.3, §10.4).
// Each violation names the top-level member (M3); a failure that is inside no
// member (the type does not resolve, or data is not what the type's slot
// holds) names "" (§9.5 (e); Am. 2 §10.2).
func structuralCheck(typeName string, data cbor.RawMessage, lookup typeLookup) []types.Violation {
	prim, fields, level, fault := effectiveType(typeName, lookup, 0)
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
	members, err := decodeRecord(data)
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
		if why := valueFault(raw, spec, lookup, level); why != "" {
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
// Amendment 1 §9.5 and Amendment 2 §10.3–§10.4 rewrite it: it descends
// type_ref, array_of, map_of (its keys and its values) and union_of, level
// levels deep so far, and reports the first fault as a reason ("" when the
// value satisfies spec).
func valueFault(raw cbor.RawMessage, spec types.FieldSpec, lookup typeLookup, level int) string {
	switch {
	case spec.TypeRef != "":
		return typeRefFault(raw, spec.TypeRef, lookup, level)
	case spec.ArrayOf != nil:
		var arr []cbor.RawMessage
		if descentDec.Unmarshal(raw, &arr) != nil {
			return "declared array_of, the value is not an array"
		}
		for i, el := range arr {
			if why := valueFault(el, *spec.ArrayOf, lookup, level); why != "" {
				return fmt.Sprintf("element %d: %s", i, why)
			}
		}
	case spec.MapOf != nil:
		keys, vals, err := decodeMapPairs(raw)
		if err != nil {
			return "declared map_of, the value is not a map"
		}
		// §7.3's key arm: each key against key_type, primitive/string when
		// none is declared (-M Am. 2 §10.4: the key type is part of the
		// declared type).
		keyType := spec.KeyType
		if keyType == "" {
			keyType = defaultKeyType
		}
		for i := range keys {
			if why := typeRefFault(keys[i], keyType, lookup, level); why != "" {
				return fmt.Sprintf("key %x: declared key_type %s: %s", []byte(keys[i]), keyType, why)
			}
			if why := valueFault(vals[i], *spec.MapOf, lookup, level); why != "" {
				return fmt.Sprintf("value at key %x: %s", []byte(keys[i]), why)
			}
		}
	case len(spec.UnionOf) > 0:
		// §7.3.1: the first variant that validates wins.
		for _, variant := range spec.UnionOf {
			if valueFault(raw, variant, lookup, level) == "" {
				return ""
			}
		}
		return "the value matches no union_of variant"
	}
	return ""
}

// decodeMapPairs decodes a CBOR map into its keys, each re-encoded to its
// canonical bytes so a key is judged by the same primitive test as a value,
// and its values, ordered by key bytes. err when raw is not a map, or holds a
// key no map key can be (an array or a map).
func decodeMapPairs(raw cbor.RawMessage) ([]cbor.RawMessage, []cbor.RawMessage, error) {
	var m map[interface{}]cbor.RawMessage
	if err := descentDec.Unmarshal(raw, &m); err != nil {
		return nil, nil, err
	}
	type pair struct{ k, v cbor.RawMessage }
	pairs := make([]pair, 0, len(m))
	for k, v := range m {
		kb, err := ecf.Encode(k)
		if err != nil {
			return nil, nil, err
		}
		pairs = append(pairs, pair{kb, v})
	}
	sort.Slice(pairs, func(i, j int) bool { return bytes.Compare(pairs[i].k, pairs[j].k) < 0 })
	keys := make([]cbor.RawMessage, len(pairs))
	vals := make([]cbor.RawMessage, len(pairs))
	for i, p := range pairs {
		keys[i], vals[i] = p.k, p.v
	}
	return keys, vals, nil
}

// typeRefFault validates a value against a type_ref: a primitive, a type that
// extends a primitive (validated as that primitive, §5.5.2), or a named type,
// whose slot holds a bare record (§2.8) whether or not it declares fields. A
// type_ref that does not resolve is not satisfied (-M Amendment 1 §9.5 (b)).
// The type_ref descended is a level, whatever it reaches, and so is each
// extends link of the type it reaches (-M Am. 4 §12: "each type_ref descended
// and each extends link of the type it reaches, in the order the walk takes
// them"; Am. 5 §13 counts VIOLATION-FIELD-6's input as 1 + N). Until
// 2026-12-10 go counted the descent only into a record, so a type_ref to a
// primitive-extending chain read one level short.
func typeRefFault(raw cbor.RawMessage, ref string, lookup typeLookup, level int) string {
	level++
	if level > maxTypeDepth {
		return fmt.Sprintf("declared %s: %s", ref, tooDeep())
	}
	prim, fields, level, fault := effectiveType(ref, lookup, level)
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
	inner, err := decodeRecord(raw)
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
		if why := valueFault(v, fs, lookup, level); why != "" {
			return fmt.Sprintf("member %s: %s", n, why)
		}
	}
	return ""
}

// decodeRecord is decodeDataMap under descentDec: a record the structural
// walk descends into.
func decodeRecord(raw cbor.RawMessage) (map[string]cbor.RawMessage, error) {
	var m map[string]cbor.RawMessage
	if err := descentDec.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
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
		err = descentDec.Unmarshal(raw, &s)
	case "primitive/bytes":
		var b []byte
		err = descentDec.Unmarshal(raw, &b)
	case "primitive/uint":
		var u uint64
		err = descentDec.Unmarshal(raw, &u)
	case "primitive/int":
		var i int64
		err = descentDec.Unmarshal(raw, &i)
	case "primitive/float":
		var f float64
		err = descentDec.Unmarshal(raw, &f)
	case "primitive/bool":
		var b bool
		err = descentDec.Unmarshal(raw, &b)
	}
	if err != nil {
		return fmt.Sprintf("field declared %s but the value is not one", ref)
	}
	return ""
}

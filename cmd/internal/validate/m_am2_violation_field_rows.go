package validate

import (
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// -M Amendment 2 section 10.5's four new rows (VIOLATION-FIELD-5…8): the `field`
// edges of section 10.2, validate's 64 levels (section 10.3) and map_of's key arm (section 10.4).
// Each asserts the two compared values (core §3.10 M3): valid, and the
// violation's field. kind, reason and the violations' order are not compared.
const (
	rowViolationField5 = "validate_unresolved_parent_in_the_narrowing_walk_names_extends"
	rowViolationField6 = "validate_descends_at_most_64_levels_and_fails_closed"
	rowViolationField7 = "validate_map_of_key_of_the_wrong_type_is_a_violation"
	rowViolationField8 = "validate_fieldless_own_type_non_map_data_names_the_empty_field"
	rowViolationField9 = "validate_counts_one_path_from_the_entitys_own_type_its_extends_chain_included"

	violationField5Ref = "ENTITY-CORE-PROTOCOL §3.10 as amended by core PROPOSAL-POST-0.8.4-M Am. 2 section 10.2 and its row VIOLATION-FIELD-5 (section 10.5) — validate of a system/type entity whose extends names a type the peer does not hold → valid:false, field extends (the failure is at the top-level member extends; (f)'s fields needs a parent that resolves). Control: extends naming a held type the narrowing satisfies → valid:true"
	violationField9Ref = "ENTITY-CORE-PROTOCOL §3.10 and ENTITY-NATIVE-TYPE-SYSTEM §15.3 as amended by core PROPOSAL-POST-0.8.4-M Am. 4 (section 12) and its row VIOLATION-FIELD-9 — validate's level bound is one count along one path, from the entity's own type, its own extends chain included: the bound limits the work of one validate, and a per-walk count bounds only each walk. An entity whose own type is 40 extends links above a type declaring member m, m's type 40 extends links above primitive/uint, m holding 7 → valid:false, field m (a per-walk counter answers valid:true). Control: 20 and 20 links → valid:true"
	violationField6Ref = "ENTITY-CORE-PROTOCOL §3.10 and ENTITY-NATIVE-TYPE-SYSTEM §15.3 as amended by core PROPOSAL-POST-0.8.4-M Am. 2 section 10.3 and Am. 5 (section 13: one protocol number, 64) and its row VIOLATION-FIELD-6 as Am. 5 rewords it — validate descends exactly 64 levels, counted as section 12 counts them: m's own type_ref, then each extends link. A member m declared with a type 64 extends links above primitive/uint (65 levels), holding 7 → valid:false, field m. Control: 63 links (64 levels) → valid:true. VIOLATION-FIELD-6b's array_of input (a value nested 65 levels) is not sent: its frame nests deeper than ENTITY-CORE-PROTOCOL §4.10(d)'s recommended received bound (64), so a peer at that bound refuses it at the receive boundary before validate runs, which Am. 5 rules is a refusal and never a verdict"
	violationField7Ref = "ENTITY-CORE-PROTOCOL §3.10 as amended by core PROPOSAL-POST-0.8.4-M Am. 2 section 10.4 (map_of: its keys and its values; ENTITY-NATIVE-TYPE-SYSTEM §7.3's key arm) and its row VIOLATION-FIELD-7 (section 10.5) — validate of an entity whose member m is declared map_of with key_type primitive/uint, holding a map with a text key → valid:false, field m. Control: an unsigned-integer key → valid:true"
	violationField8Ref = "ENTITY-CORE-PROTOCOL §3.10 as amended by core PROPOSAL-POST-0.8.4-M Am. 1 section 9.5 (d) with (e) and Am. 2 section 10.2, and its row VIOLATION-FIELD-8 (section 10.5) — validate of an entity whose own type has no fields, and whose data is 5 → valid:false, field \"\" (no member failed). Control: data {} → valid:true"

	// violationField6Links is the extends chain VIOLATION-FIELD-6 drives (-M
	// Am. 5): 64 links above primitive/uint is 65 levels with m's own type_ref
	// (the row), and 63 links is 64 levels (the control). A validator that
	// accepts at most 63 levels fails the control, one that accepts 65 fails
	// the row, and one that does not count the type_ref answers the row valid.
	violationField6Links = 64
)

// violationFieldCase is one validate of a VIOLATION-FIELD-5…8 row: the type
// to validate against, the subject, and the answer M3 compares.
type violationFieldCase struct {
	name     string
	typeName string
	subject  entity.Entity
	valid    bool
	field    string // the field a violation names, when !valid
}

// judgeViolationFieldCases validates each case and asserts valid, and for a
// failing case a violation whose field is c.field. ok is false with the FAIL
// outcome when a case does not hold.
func judgeViolationFieldCases(validate typeValidator, ref string, cases []violationFieldCase) (CheckOutcome, bool) {
	for _, c := range cases {
		result, err := validate(c.typeName, c.subject)
		if err != nil {
			return FailCheck(c.name + ": " + err.Error() + " (" + ref + ")"), false
		}
		if result.Valid != c.valid {
			return FailCheck(fmt.Sprintf("%s: valid:%v, want valid:%v (violations %+v) (%s)", c.name, result.Valid, c.valid, result.Violations, ref)), false
		}
		if c.valid {
			continue
		}
		named := false
		for _, v := range result.Violations {
			if v.Field == c.field {
				named = true
			}
		}
		if !named {
			return FailCheck(fmt.Sprintf("%s: valid:false but no violation names field %q (got %+v) (%s)", c.name, c.field, result.Violations, ref)), false
		}
	}
	return CheckOutcome{}, true
}

func runViolationFieldAm2Rows(r *CheckRunner, install typeInstaller, validate typeValidator) {
	r.Declare(rowViolationField5, violationField5Ref)
	r.Declare(rowViolationField6, violationField6Ref)
	r.Declare(rowViolationField7, violationField7Ref)
	r.Declare(rowViolationField8, violationField8Ref)
	r.Declare(rowViolationField9, violationField9Ref)

	installAll := func(defs ...types.TypeDefinition) error {
		for _, d := range defs {
			if _, err := install(d.Name, d); err != nil {
				return err
			}
		}
		return nil
	}
	typeEntity := func(def types.TypeDefinition) entity.Entity {
		e, err := def.ToEntity()
		if err != nil {
			panic(err)
		}
		return e
	}

	r.Run(rowViolationField5, func() CheckOutcome {
		// A parent nobody installs: fresh per run, so no earlier run's
		// state can make it resolve.
		absent := fmt.Sprintf("validate/vf5-absent-%d", time.Now().UnixNano())
		if err := installAll(types.TypeDefinition{Name: "validate/vf5-parent",
			Fields: map[string]types.FieldSpec{"a": {TypeRef: "primitive/uint"}}}); err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		if out, ok := judgeViolationFieldCases(validate, violationField5Ref, []violationFieldCase{
			{"extends names a type the peer does not hold", types.TypeType,
				typeEntity(types.TypeDefinition{Name: "validate/vf5-child", Extends: absent}), false, "extends"},
			{"control: extends names a held type the narrowing satisfies", types.TypeType,
				typeEntity(types.TypeDefinition{Name: "validate/vf5-child", Extends: "validate/vf5-parent",
					Fields: map[string]types.FieldSpec{"b": {TypeRef: "primitive/string"}}}), true, ""},
		}); !ok {
			return out
		}
		return PassCheck("a system/type entity whose extends does not resolve → valid:false, field \"extends\"; a held parent → valid:true")
	})

	r.Run(rowViolationField6, func() CheckOutcome {
		link := func(i int) string { return fmt.Sprintf("validate/vf6-p%d", i) }
		defs := []types.TypeDefinition{{Name: link(1), Extends: "primitive/uint"}}
		for i := 2; i <= violationField6Links; i++ {
			defs = append(defs, types.TypeDefinition{Name: link(i), Extends: link(i - 1)})
		}
		over, under := "validate/vf6-outer64links", "validate/vf6-outer63links"
		defs = append(defs,
			types.TypeDefinition{Name: over, Fields: map[string]types.FieldSpec{"m": {TypeRef: link(violationField6Links)}}},
			types.TypeDefinition{Name: under, Fields: map[string]types.FieldSpec{"m": {TypeRef: link(violationField6Links - 1)}}})
		if err := installAll(defs...); err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		if out, ok := judgeViolationFieldCases(validate, violationField6Ref, []violationFieldCase{
			{"m's type 64 extends links above primitive/uint (65 levels)", over, mustEntity(over, map[string]any{"m": uint64(7)}), false, "m"},
			{"control: 63 links (64 levels)", under, mustEntity(under, map[string]any{"m": uint64(7)}), true, ""},
		}); !ok {
			return out
		}
		return PassCheck("a member whose type is 64 extends links deep (65 levels) → valid:false, field \"m\"; 63 links (64 levels) → valid:true")
	})

	// VIOLATION-FIELD-9 (-M Am. 4, section 12; py SA-PY-176): one count along
	// one path, from the entity's own type, its own extends chain included.
	r.Run(rowViolationField9, func() CheckOutcome {
		run := time.Now().UnixNano()
		chain := func(prefix, base string, n int) []types.TypeDefinition {
			name := func(i int) string { return fmt.Sprintf("validate/vf9-%d-%s%d", run, prefix, i) }
			defs := []types.TypeDefinition{{Name: name(1), Extends: base}}
			for i := 2; i <= n; i++ {
				defs = append(defs, types.TypeDefinition{Name: name(i), Extends: name(i - 1)})
			}
			return defs
		}
		// arm builds a member type n links above primitive/uint, a type
		// declaring m of it, and the entity's own type n links above that.
		arm := func(tag string, n int) (string, error) {
			mChain := chain(tag+"m", "primitive/uint", n)
			decl := fmt.Sprintf("validate/vf9-%d-%sdecl", run, tag)
			defs := append(mChain, types.TypeDefinition{Name: decl, Fields: map[string]types.FieldSpec{"m": {TypeRef: mChain[n-1].Name}}})
			own := chain(tag+"o", decl, n)
			defs = append(defs, own...)
			return own[n-1].Name, installAll(defs...)
		}
		deep, err := arm("a", 40)
		if err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		shallow, err := arm("b", 20)
		if err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		if out, ok := judgeViolationFieldCases(validate, violationField9Ref, []violationFieldCase{
			{"the entity's own type 40 extends links above m's declaring type, m's type 40 above primitive/uint", deep, mustEntity(deep, map[string]any{"m": uint64(7)}), false, "m"},
			{"control: 20 and 20", shallow, mustEntity(shallow, map[string]any{"m": uint64(7)}), true, ""},
		}); !ok {
			return out
		}
		return PassCheck("40 + 40 links on one path → valid:false, field \"m\"; 20 + 20 → valid:true")
	})

	r.Run(rowViolationField7, func() CheckOutcome {
		outer := "validate/vf7-outer"
		if err := installAll(types.TypeDefinition{Name: outer, Fields: map[string]types.FieldSpec{
			"m": {MapOf: &types.FieldSpec{TypeRef: "primitive/bool"}, KeyType: "primitive/uint"}}}); err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		if out, ok := judgeViolationFieldCases(validate, violationField7Ref, []violationFieldCase{
			{"a text key under key_type primitive/uint", outer, mustEntity(outer, map[string]any{"m": map[any]any{"k": true}}), false, "m"},
			{"control: an unsigned-integer key", outer, mustEntity(outer, map[string]any{"m": map[any]any{uint64(3): true}}), true, ""},
		}); !ok {
			return out
		}
		return PassCheck("map_of with key_type primitive/uint: a text key → valid:false, field \"m\"; an unsigned-integer key → valid:true")
	})

	r.Run(rowViolationField8, func() CheckOutcome {
		empty := "validate/vf8-empty"
		if err := installAll(types.TypeDefinition{Name: empty}); err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		if out, ok := judgeViolationFieldCases(validate, violationField8Ref, []violationFieldCase{
			{"the entity's own type has no fields, data 5", empty, mustEntity(empty, uint64(5)), false, ""},
			{"control: data {}", empty, mustEntity(empty, map[string]any{}), true, ""},
		}); !ok {
			return out
		}
		return PassCheck("a fieldless own type: data 5 → valid:false, field \"\"; data {} → valid:true")
	})
}

package validate

import (
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// -M Amendment 1 section 9.5 and section 9.7: validate descends to every depth and fails
// closed. Each row asserts the two compared values (core §3.10 M3): valid,
// and a structural violation whose field is the top-level member, with a
// control whose answer is valid:true.
const (
	rowViolationField2 = "validate_unresolved_member_type_is_structural_naming_the_member"
	rowViolationField3 = "validate_extended_primitive_validates_as_the_primitive"
	rowViolationField4 = "validate_fieldless_named_type_holds_a_bare_record"

	violationField2Ref = "ENTITY-CORE-PROTOCOL §3.10 as amended by core PROPOSAL-POST-0.8.4-M Am. 1 section 9.5 (a), (b) and its row VIOLATION-FIELD-2 (section 9.7): validate descends, and a type it does not resolve fails closed — validate of an entity whose type declares a member m with a type_ref naming a type the peer does not hold → valid:false, a structural violation with field m. Control: m declared with a type the peer holds, and a value that satisfies it → valid:true"
	violationField3Ref = "ENTITY-CORE-PROTOCOL §3.10 as amended by core PROPOSAL-POST-0.8.4-M Am. 1 section 9.5 (c) and its row VIOLATION-FIELD-3 (section 9.7); ENTITY-NATIVE-TYPE-SYSTEM §5.5.2 — a member m declared with a type that only extends primitive/uint, holding a text string → valid:false, field m. Control: m holds an unsigned integer → valid:true"
	violationField4Ref = "ENTITY-CORE-PROTOCOL §3.10 as amended by core PROPOSAL-POST-0.8.4-M Am. 1 section 9.5 (d) and its row VIOLATION-FIELD-4 (section 9.7); ENTITY-NATIVE-TYPE-SYSTEM §2.8 — a member m declared with a named type with no fields, holding 5 → valid:false, field m. Control: m holds {} → valid:true"
)

type typeInstaller func(name string, def types.TypeDefinition) (string, error)
type typeValidator func(typeName string, subject entity.Entity) (types.ValidateResultData, error)

// violationFieldArm is one input of a VIOLATION-FIELD row: the member m's
// value, and whether the peer must answer valid:true (the control) or
// valid:false with a structural violation naming m.
type violationFieldArm struct {
	name  string
	m     any
	valid bool
}

// judgeViolationFieldArms validates each arm against outer and asserts valid,
// and for a failing arm a structural violation whose field is "m". ok is
// false with the FAIL outcome when an arm does not hold.
func judgeViolationFieldArms(validate typeValidator, outer, ref string, arms []violationFieldArm) (CheckOutcome, bool) {
	for _, arm := range arms {
		result, err := validate(outer, mustEntity(outer, map[string]any{"m": arm.m}))
		if err != nil {
			return FailCheck(arm.name + ": " + err.Error()), false
		}
		if result.Valid != arm.valid {
			return FailCheck(fmt.Sprintf("%s: valid:%v, want valid:%v (violations %+v) (%s)", arm.name, result.Valid, arm.valid, result.Violations, ref)), false
		}
		if arm.valid {
			continue
		}
		named := false
		for _, v := range result.Violations {
			if v.Kind == types.ViolationKindStructural && v.Field == "m" {
				named = true
			}
		}
		if !named {
			return FailCheck(fmt.Sprintf("%s: valid:false but no structural violation names field \"m\" (got %+v) (%s)", arm.name, result.Violations, ref)), false
		}
	}
	return CheckOutcome{}, true
}

func runViolationFieldAm1Rows(r *CheckRunner, install typeInstaller, validate typeValidator) {
	r.Declare(rowViolationField2, violationField2Ref)
	r.Declare(rowViolationField3, violationField3Ref)
	r.Declare(rowViolationField4, violationField4Ref)

	r.Run(rowViolationField2, func() CheckOutcome {
		// A name nobody installs: fresh per run, so no earlier run's state
		// can make it resolve.
		absent := fmt.Sprintf("validate/vf2-absent-%d", time.Now().UnixNano())
		if _, err := install("validate/vf2-held", types.TypeDefinition{
			Name: "validate/vf2-held", Fields: map[string]types.FieldSpec{"x": {TypeRef: "primitive/uint"}},
		}); err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		if _, err := install("validate/vf2-outer", types.TypeDefinition{
			Name: "validate/vf2-outer", Fields: map[string]types.FieldSpec{"m": {TypeRef: absent}},
		}); err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		if _, err := install("validate/vf2-control", types.TypeDefinition{
			Name: "validate/vf2-control", Fields: map[string]types.FieldSpec{"m": {TypeRef: "validate/vf2-held"}},
		}); err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		if out, ok := judgeViolationFieldArms(validate, "validate/vf2-outer", violationField2Ref, []violationFieldArm{
			{"m's type_ref names a type the peer does not hold", map[string]any{"x": uint64(1)}, false},
		}); !ok {
			return out
		}
		if out, ok := judgeViolationFieldArms(validate, "validate/vf2-control", violationField2Ref, []violationFieldArm{
			{"control: m's type held, value satisfies it", map[string]any{"x": uint64(1)}, true},
		}); !ok {
			return out
		}
		return PassCheck("an unresolved member type → valid:false, structural, field \"m\"; a held one with a satisfying value → valid:true")
	})

	r.Run(rowViolationField3, func() CheckOutcome {
		if _, err := install("validate/vf3-count", types.TypeDefinition{
			Name: "validate/vf3-count", Extends: "primitive/uint",
		}); err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		if _, err := install("validate/vf3-outer", types.TypeDefinition{
			Name: "validate/vf3-outer", Fields: map[string]types.FieldSpec{"m": {TypeRef: "validate/vf3-count"}},
		}); err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		if out, ok := judgeViolationFieldArms(validate, "validate/vf3-outer", violationField3Ref, []violationFieldArm{
			{"m holds a text string", "seven", false},
			{"control: m holds an unsigned integer", uint64(7), true},
		}); !ok {
			return out
		}
		return PassCheck("a type extending primitive/uint: a text string → valid:false, field \"m\"; an unsigned integer → valid:true")
	})

	r.Run(rowViolationField4, func() CheckOutcome {
		if _, err := install("validate/vf4-empty", types.TypeDefinition{Name: "validate/vf4-empty"}); err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		if _, err := install("validate/vf4-outer", types.TypeDefinition{
			Name: "validate/vf4-outer", Fields: map[string]types.FieldSpec{"m": {TypeRef: "validate/vf4-empty"}},
		}); err != nil {
			return SkipCheck("could not install test type: " + err.Error())
		}
		if out, ok := judgeViolationFieldArms(validate, "validate/vf4-outer", violationField4Ref, []violationFieldArm{
			{"m holds 5", uint64(5), false},
			{"control: m holds {}", map[string]any{}, true},
		}); !ok {
			return out
		}
		return PassCheck("a named type with no fields: 5 → valid:false, field \"m\"; {} → valid:true")
	})
}

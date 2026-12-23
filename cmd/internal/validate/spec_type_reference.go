package validate

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"

	"go.entitychurch.org/entity-core-go/core/types"
)

// specTypeBlocksJSON is parseSpecTypeBlocks over the core spec and the
// extensions, committed. TestSpecTypeBlocksMatchTheSpec re-derives it from the
// spec text; UPDATE_SPEC_BLOCKS=1 rewrites it.
//
//go:embed spec_type_blocks.json
var specTypeBlocksJSON []byte

// specReferenceFile is the committed form: the blocks, and the names the
// spec defines twice with different bodies (never used as a reference).
type specReferenceFile struct {
	Blocks     map[string]specTypeBlock  `json:"blocks"`
	Conflicts  map[string][]string       `json:"conflicts"`
	Unreadable map[string]string         `json:"unreadable"`
	Surface    map[string]specDocSurface `json:"surface"`
	Restated   map[string]string         `json:"restated"`
}

var (
	specRefOnce sync.Once
	specRef     specReferenceFile
	specRefErr  error
)

func specReference() (specReferenceFile, error) {
	specRefOnce.Do(func() {
		specRefErr = json.Unmarshal(specTypeBlocksJSON, &specRef)
	})
	return specRef, specRefErr
}

// specOpenTypes are types whose spec reading is open: the block is to change
// through a named proposal, or the spec contradicts itself, or the reading is
// still arch's. A census row on one never FAILs on the divergence (go's
// "defer the gate, never the implementation"); any difference WARNs and names
// the question. Each entry leaves this map when its proposal folds.
// Dispositions: arch -27-a §3.1, §3.2.
var specOpenTypes = map[string]string{
	"system/peer/published-root":          "the block's seq and published_at become uint (arch's type-block proposal, T-4); the seats are right",
	"system/type/validate-request":        "the field is type_name, optional (core -38-D D1); every seat renames type_path when it builds -38-D",
	"system/type/validate-result":         "the core's result becomes {valid, violations?, unevaluated_fields?} (core -38-D D2-D3); the seats follow EXTENSION-TYPE §8.4",
	"system/continuation/advance-request": "round state has no site in CONTINUATION (A-25z-2 (a), arch's)",
	"system/continuation/join":            "round state has no site in CONTINUATION (A-25z-2 (b), arch's)",
	"system/subscription":                 "disclosure and subscriber_capability are the active A-67 draft (§13.1, §14.1), built ahead of the fold",
	"system/subscription/notification":    "uri is optional in the active A-67 draft (§14.1), built ahead of the fold",
	"system/compute/subgraph":             "authorized_data_hashes is COMPUTE §3.1's sealed set, absent when empty (arch's type-block proposal, T-4); the block is wrong",
	"system/encrypted":                    "the six mode fields are in ENCRYPTION §6.1, §7.2, §8.2's per-mode blocks (arch's type-block proposal, T-3)",
}

// proposedBlock is a type's block as an active, for-build proposal states it,
// ahead of the spec text it amends.
type proposedBlock struct {
	def      types.TypeDefinition
	proposal string
}

// specProposedBlocks are the reference blocks a for-build proposal sets for
// types the spec text still defines otherwise (or not at all). The census
// measures against them in place of the text, and a divergence WARNs, never
// FAILs, until the proposal folds ("defer the gate, never the
// implementation"); each entry leaves this map when its fold lands and the
// regenerated spec_type_blocks.json carries the same block.
var specProposedBlocks = map[string]proposedBlock{
	// E2b: the three envelope types are one shape. core/envelope types root
	// and included as core/entity, included optional with key_type
	// system/hash; the other two extend it with no fields. Replaces the
	// holds that NATIVE §5's primitive/any core/envelope and -38-D D4's
	// optional included were open questions.
	"core/envelope": {types.TypeDefinition{Name: "core/envelope", Fields: map[string]types.FieldSpec{
		"root":     {TypeRef: "core/entity"},
		"included": {MapOf: &types.FieldSpec{TypeRef: "core/entity"}, KeyType: "system/hash", Optional: true},
	}}, "PROPOSAL-POST-0.8.4-E DRAFT 2 E2b"},
	"system/envelope":          {types.TypeDefinition{Name: "system/envelope", Extends: "core/envelope"}, "PROPOSAL-POST-0.8.4-E DRAFT 2 E2b"},
	"system/protocol/envelope": {types.TypeDefinition{Name: "system/protocol/envelope", Extends: "core/envelope"}, "PROPOSAL-POST-0.8.4-E DRAFT 2 E2b"},
	// E1: connect:renew's params, a floor type (§3.8).
	"system/protocol/connect/renew": {types.TypeDefinition{Name: "system/protocol/connect/renew", Fields: map[string]types.FieldSpec{
		"replaces": {TypeRef: "system/hash"},
	}}, "PROPOSAL-POST-0.8.4-E DRAFT 2 E1"},
}

// referenceBlock is the block the census measures name against: an active
// proposal's where one is held, else the spec text's.
func referenceBlock(ref specReferenceFile, refErr error, name string) (types.TypeDefinition, string, bool) {
	if p, ok := specProposedBlocks[name]; ok {
		return p.def, "the spec's block as " + p.proposal + " states it (for build, not yet folded)", true
	}
	if refErr == nil {
		if b, ok := ref.Blocks[name]; ok {
			return b.Def, "the spec's block (" + b.Source + ")", true
		}
	}
	return types.TypeDefinition{}, "", false
}

// specRuledTypes are types arch ruled the cohort wrong on (arch -27-a §3.2):
// the spec's text decides them, so any difference from the block FAILs at
// every seat, whatever its severity would otherwise be. A WARN on a ruled
// reading is a failure reported under another name.
var specRuledTypes = map[string]string{
	"compute/error":                    "message is optional (COMPUTE §2.4)",
	"system/delivery-spec":             "operation is optional and defaults to receive (core §3.11, NATIVE §10.7)",
	"system/protocol/execute/response": "the type carries the optional budget_consumed (core §3.3)",
	"system/peer":                      "peer_id is NOT a field on this type (NATIVE §10.1 [MUST])",
}

// censusReference is what a peer's descriptor for def.Name is measured
// against (arch -26-i R2): the spec's own block when the spec has one, and
// otherwise go's descriptor, said so. Both are flattened through `extends`
// and reduced to shape (constraints, defaults and layout are not read from
// the spec, so they are compared on neither side).
func censusReference(local types.TypeDefinition, localReg *types.TypeRegistry) (types.TypeDefinition, string) {
	ref, err := specReference()
	lookup := func(name string) (types.TypeDefinition, bool) {
		if d, _, ok := referenceBlock(ref, err, name); ok {
			return d, true
		}
		return localReg.Get(name)
	}
	if d, src, ok := referenceBlock(ref, err, local.Name); ok {
		return shapeOnly(flattenDef(d, lookup)), src
	}
	if err != nil {
		return shapeOnly(flattenDef(local, lookup)), "go's descriptor (the spec reference did not load: " + err.Error() + ")"
	}
	if src, ok := ref.Conflicts[local.Name]; ok {
		return shapeOnly(flattenDef(local, lookup)), fmt.Sprintf("go's descriptor: the spec defines this type twice with different bodies (%v)", src)
	}
	return shapeOnly(flattenDef(local, lookup)), "go's descriptor: the spec has no formal block for this type"
}

// flattenRemote resolves a peer's descriptor through `extends` with the same
// lookup, so a parent named rather than inlined compares equal.
func flattenRemote(remote types.TypeDefinition, localReg *types.TypeRegistry) types.TypeDefinition {
	ref, err := specReference()
	return shapeOnly(flattenDef(remote, func(name string) (types.TypeDefinition, bool) {
		if d, _, ok := referenceBlock(ref, err, name); ok {
			return d, true
		}
		return localReg.Get(name)
	}))
}

// flattenDef merges each ancestor's fields under the type's own, then clears
// extends. An ancestor that does not resolve stays named, so it is compared.
func flattenDef(def types.TypeDefinition, lookup func(string) (types.TypeDefinition, bool)) types.TypeDefinition {
	out := types.TypeDefinition{Name: def.Name, Fields: map[string]types.FieldSpec{}}
	for k, v := range def.Fields {
		out.Fields[k] = v
	}
	parent, seen := def.Extends, map[string]bool{def.Name: true}
	for parent != "" && !seen[parent] {
		seen[parent] = true
		p, ok := lookup(parent)
		if !ok {
			out.Extends = parent
			break
		}
		for k, v := range p.Fields {
			if _, own := out.Fields[k]; !own {
				out.Fields[k] = v
			}
		}
		parent = p.Extends
	}
	if len(out.Fields) == 0 {
		out.Fields = nil
	}
	return out
}

func shapeOnly(def types.TypeDefinition) types.TypeDefinition {
	if def.Fields == nil {
		return def
	}
	out := def
	out.Fields = make(map[string]types.FieldSpec, len(def.Fields))
	for k, v := range def.Fields {
		out.Fields[k] = shapeOfField(v)
	}
	return out
}

func shapeOfField(f types.FieldSpec) types.FieldSpec {
	s := types.FieldSpec{TypeRef: f.TypeRef, Optional: f.Optional}
	if f.ArrayOf != nil {
		a := shapeOfField(*f.ArrayOf)
		s.ArrayOf = &a
	}
	if f.MapOf != nil {
		m := shapeOfField(*f.MapOf)
		s.MapOf = &m
	}
	for _, u := range f.UnionOf {
		s.UnionOf = append(s.UnionOf, shapeOfField(u))
	}
	return s
}

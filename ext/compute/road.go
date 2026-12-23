package compute

import (
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// A closure's authority follows the road it came by, never its bytes
// (EXTENSION-COMPUTE §4.8 rule 3 as PROPOSAL-EXTENSION-COMPUTE-A-CLOSURE-S-
// AUTHORITY-FOLLOWS-ITS-ROAD-NEVER-ITS-BYTES-AND-A-MEMO-NEVER-CROSSES-AN-
// AUTHORITY restates it: R1, as its Amendment 1 §9.1 widens it). Two
// closures with one content hash are the same code; the road says who chose
// to run it (core §6.8). A writer who can guess a closure's environment can
// reproduce its bytes, so a test on the hash lets the caller's answer
// confirm the guess.
//
// The road is kept with the in-flight value (§2.4: the in-flight
// representation is the implementation's) and never reaches the wire or the
// content store. A closure comes by a road with authority when a frame with
// authority built it from a compute/lambda (evalLambda), reached it by a hash
// reference in the supplied graph (§2.3 SA-1, reachedByHash), or load_scope
// restored it from a binding that held it so (loadClosureEnv). Every other
// closure is a plain entity.Entity and runs with none: one read from the
// tree, returned by a dispatch, or decoded from data.
//
// Am. 1 §9.1: the road belongs to the value in flight wherever the
// evaluation places it: a scope binding, a compute/construct field, an apply
// argument (§2.3 N1), or a data position of §3.5. Placing a closure
// authorizes nothing, and taking it out again (compute/field, compute/index,
// a parameter's binding, load_scope) gives back exactly the road it had. So
// a *closureValue rides inside a *constructedValue's fields and an array's
// elements untouched, and only a value leaving the evaluator (unroadDeep,
// materialize) drops it. A record that arrived as data yields values that
// came as data. A closure the evaluation returns as its result leaves as its
// entity, as any entity result does (§3.2 E1): it carries no road, and
// whoever applies it later applies data.
// closureValue is a compute/closure in flight, with its road and, when this
// evaluation captured its environment, that environment as it was bound.
type closureValue struct {
	ent entity.Entity
	// road: the closure came by a road with authority.
	road bool
	// env is the environment evalLambda captured, each binding with its
	// road, never decoded again from the stored compute/scope (R1, *the road
	// is kept*). Nil for a closure whose environment was not captured in
	// flight: load_scope reads the stored scope.
	env *Scope
}

// closureOf reports whether v is a compute/closure value, and returns its
// entity and, when it is in flight, its road and environment. A plain
// entity.Entity closure is data: no road, no environment in flight.
func closureOf(v interface{}) (entity.Entity, *closureValue, bool) {
	switch t := v.(type) {
	case *closureValue:
		return t.ent, t, true
	case entity.Entity:
		if t.Type == types.TypeComputeClosure {
			return t, nil, true
		}
	}
	return entity.Entity{}, nil, false
}

// reachedByHash is the value of an entity reached by a hash reference in the
// supplied graph (§2.3 SA-1). A compute/closure reached so from a frame with
// authority came by a road with authority; from a frame without, by none.
func (ctx *EvalContext) reachedByHash(ent entity.Entity) interface{} {
	if ent.Type != types.TypeComputeClosure || ctx.noAuthority {
		return ent
	}
	return &closureValue{ent: ent, road: true}
}

// closureFrame is the context a closure's body runs in (§4.8 rule 3, R1):
// the applying frame when that frame has authority and the closure came by a
// road with authority, and a frame without authority otherwise. The closure's
// hash decides nothing.
func closureFrame(cv *closureValue, ctx *EvalContext) *EvalContext {
	if !ctx.noAuthority && cv != nil && cv.road {
		return ctx
	}
	return ctx.withoutAuthority()
}

// unroad is v as every consumer but closure application reads it: a closure
// in flight is its entity. The road is never materialized (§4.8).
func unroad(v interface{}) interface{} {
	if cv, ok := v.(*closureValue); ok {
		return cv.ent
	}
	return v
}

// unroadDeep strips the road from v and from every value it holds, so that a
// value leaving the evaluator (Evaluate's result, an inline scope binding)
// carries exactly the entity it always did. A value holding no closure in
// flight is returned as it is.
func unroadDeep(v interface{}) interface{} {
	if !holdsRoad(v) {
		return v
	}
	switch t := v.(type) {
	case *closureValue:
		return t.ent
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, e := range t {
			out[i] = unroadDeep(e)
		}
		return out
	case map[string]interface{}:
		out := make(map[string]interface{}, len(t))
		for k, e := range t {
			out[k] = unroadDeep(e)
		}
		return out
	case *constructedValue:
		fields := make(map[string]interface{}, len(t.fields))
		for k, e := range t.fields {
			fields[k] = unroadDeep(e)
		}
		return &constructedValue{entityType: t.entityType, fields: fields}
	}
	return v
}

// holdsRoad reports whether v is or holds a closure in flight.
func holdsRoad(v interface{}) bool {
	switch t := v.(type) {
	case *closureValue:
		return true
	case []interface{}:
		for _, e := range t {
			if holdsRoad(e) {
				return true
			}
		}
	case map[string]interface{}:
		for _, e := range t {
			if holdsRoad(e) {
				return true
			}
		}
	case *constructedValue:
		for _, e := range t.fields {
			if holdsRoad(e) {
				return true
			}
		}
	}
	return false
}

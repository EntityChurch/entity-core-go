package compute

import (
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// Scope holds name-to-value bindings during evaluation.
type Scope struct {
	bindings map[string]interface{}
}

// NewScope creates an empty scope.
func NewScope() *Scope {
	return &Scope{bindings: make(map[string]interface{})}
}

func (s *Scope) Has(name string) bool {
	_, ok := s.bindings[name]
	return ok
}

func (s *Scope) Get(name string) interface{} {
	return s.bindings[name]
}

func (s *Scope) Set(name string, value interface{}) {
	s.bindings[name] = value
}

// Copy returns a shallow copy of the scope.
func (s *Scope) Copy() *Scope {
	cp := &Scope{bindings: make(map[string]interface{}, len(s.bindings))}
	for k, v := range s.bindings {
		cp.bindings[k] = v
	}
	return cp
}

// IsEmpty returns true if the scope has no bindings.
func (s *Scope) IsEmpty() bool {
	return len(s.bindings) == 0
}

// CaptureScope creates a compute/scope entity from the current scope and stores
// it in the content store.
//
// v3.19b N1/N3/N4 (§2.3): bindings are kind-tagged. An entity-valued binding
// (an entity.Entity Go value, regardless of its compute/* or app/* type) is
// emitted as {kind:"entity", entity_hash:<hash>} and the entity itself is
// ensured-resident in the content store so load_scope can resolve it. Other
// values are emitted as {kind:"value", value:<bare>}. This makes the captured
// scope content-addressed and navigable-by-kind (no shape heuristics).
func CaptureScope(scope *Scope, cs store.ContentStore) (entity.Entity, error) {
	ent, _, err := captureScope(scope, cs)
	return ent, err
}

// captureScope is CaptureScope, and also returns the environment in flight:
// what load_scope restores for a closure over it within this evaluation
// (§4.8, R1 *the road is kept*). An entity-kind binding is restored as the
// value that was bound, a closure with its road and its own environment; a
// value-kind binding as its stored encoding decodes, which carries no road
// and is what it always restored as. Nothing is read back from the store.
func captureScope(scope *Scope, cs store.ContentStore) (entity.Entity, *Scope, error) {
	if scope.IsEmpty() {
		return entity.Entity{}, NewScope(), nil
	}

	bindings := make(map[string]types.ComputeScopeBinding, len(scope.bindings))
	inFlight := &Scope{bindings: make(map[string]interface{}, len(scope.bindings))}
	for name, v := range scope.bindings {
		b, bound, err := buildScopeBinding(v, cs)
		if err != nil {
			return entity.Entity{}, nil, err
		}
		bindings[name] = b
		if b.Kind == types.ScopeBindingKindEntity {
			inFlight.bindings[name] = bound
		}
	}

	d := types.ComputeScopeData{Bindings: bindings}
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, nil, err
	}
	ent, err := entity.NewEntity(types.TypeComputeScope, cbor.RawMessage(raw))
	if err != nil {
		return entity.Entity{}, nil, err
	}
	if _, err := cs.Put(ent); err != nil {
		return entity.Entity{}, nil, err
	}
	var stored types.ComputeScopeData
	if err := ecf.Decode(raw, &stored); err != nil {
		return entity.Entity{}, nil, err
	}
	for name, b := range stored.Bindings {
		if b.Kind == types.ScopeBindingKindValue {
			inFlight.bindings[name] = b.Value
		}
	}
	return ent, inFlight, nil
}

// buildScopeBinding classifies a Go scope value into a kind-tagged binding.
// Entity-typed values are made store-resident and emitted as kind="entity";
// everything else is emitted inline as kind="value".
//
// v3.19c Part A R3: a *constructedValue (in-flight compute/construct result)
// is materialized to a bare entity.Entity BEFORE being emitted as a kind=
// entity binding, so the referenced entity in the content store follows the
// V7 §1.4 / M1 convention (scope-binding kind tags are compute-internal; the
// entities they reference are V7-bare).
//
// It also returns, for an entity-kind binding, the value load_scope restores
// in flight: the entity, or the closure with its road (§4.8, R1).
func buildScopeBinding(v interface{}, cs store.ContentStore) (types.ComputeScopeBinding, interface{}, error) {
	// Materialize first so a *constructedValue becomes an entity.Entity that
	// the entity-case below handles uniformly.
	if _, isConstructed := v.(*constructedValue); isConstructed {
		mv, err := materialize(v, cs)
		if err != nil {
			return types.ComputeScopeBinding{}, nil, err
		}
		v = mv
	}
	bound := v
	if cv, ok := v.(*closureValue); ok {
		v = cv.ent
	}
	switch ev := v.(type) {
	case entity.Entity:
		// Capture-side residency (v3.19b N1): ensure the binding entity is in
		// the content store so a subsequent load_scope can resolve it via N4.
		// content_store.Put is idempotent by content addressing.
		if _, err := cs.Put(ev); err != nil {
			return types.ComputeScopeBinding{}, nil, err
		}
		h := ev.ContentHash
		return types.ComputeScopeBinding{
			Kind:       types.ScopeBindingKindEntity,
			EntityHash: &h,
		}, bound, nil
	case *entity.Entity:
		if ev == nil {
			return types.ComputeScopeBinding{
				Kind:  types.ScopeBindingKindValue,
				Value: nil,
			}, nil, nil
		}
		if _, err := cs.Put(*ev); err != nil {
			return types.ComputeScopeBinding{}, nil, err
		}
		h := ev.ContentHash
		return types.ComputeScopeBinding{
			Kind:       types.ScopeBindingKindEntity,
			EntityHash: &h,
		}, *ev, nil
	default:
		// A value holding a closure in flight is stored as its entity: the
		// road is never materialized.
		return types.ComputeScopeBinding{
			Kind:  types.ScopeBindingKindValue,
			Value: unroadDeep(v),
		}, nil, nil
	}
}

// LoadScope reconstructs a Scope from a captured compute/scope entity hash.
//
// v3.19b N4/N8 (§2.3) as bounded by A-67 DRAFT 3 §12.3 (row "COMPUTE §2.3
// compute/scope, N4") and core -L ("a hash the request names is authority to
// nothing"):
//
//   - a scope THIS evaluation captured (ctx.createdScopes) keeps N4: its
//     kind="entity" bindings resolve by direct content-store access, because
//     the closure is an entity the peer computed from admitted values;
//   - any other scope was reached by a hash the request names (SA-1, a
//     pre-computed closure as an argument). Each entity binding is admitted
//     only if supplied (carried in the request's included, under the hash the
//     peer computes) or readable as any other reference is (resolve: the
//     evaluation's access model). Holding it admits it for no one.
//
// An inadmissible binding, and an unheld one, answer the same
// *ComputeError "scope_unreachable" (N8), which the caller surfaces as a
// compute/error VALUE at status 200 per F10, not a transport failure.
//
// In a frame without authority (COMPUTE 3.41 §4.8) a captured scope keeps N4
// only if a frame without authority captured it. An environment this
// evaluation captured in flight never comes here (loadClosureEnv).
func LoadScope(envHash hash.Hash, ctx *EvalContext) (*Scope, error) {
	return loadScope(envHash, ctx.createdByEvaluation(envHash), ctx)
}

// loadClosureEnv is load_scope for a closure about to run in ctx, its body's
// frame (§4.3 as R1 restates it).
//
//   - An environment this evaluation captured is restored as it was bound,
//     roads included, and never decoded again from the stored scope (R1,
//     *the road is kept*). Its bindings ride the closure in any frame (N4).
//   - Any other environment is read from the store and admitted as LoadScope
//     admits it. A closure restored from it takes the road of the closure
//     whose environment it is.
//
// An environment the frame cannot admit and one that is not held answer
// alike, scope_unreachable (N8), so a frame without authority cannot tell
// them apart.
func loadClosureEnv(ent entity.Entity, cv *closureValue, ctx *EvalContext) (*Scope, error) {
	if cv != nil && cv.env != nil {
		return cv.env.Copy(), nil
	}
	var cd types.ComputeClosureData
	if err := ecf.Decode(ent.Data, &cd); err != nil {
		return nil, err
	}
	if cd.Env == nil {
		return NewScope(), nil
	}
	s, err := LoadScope(*cd.Env, ctx)
	if err != nil {
		return nil, err
	}
	if cv != nil && cv.road {
		for name, v := range s.bindings {
			if c, ok := v.(entity.Entity); ok && c.Type == types.TypeComputeClosure {
				s.bindings[name] = &closureValue{ent: c, road: true}
			}
		}
	}
	return s, nil
}

func loadScope(envHash hash.Hash, created bool, ctx *EvalContext) (*Scope, error) {
	if envHash.IsZero() {
		return NewScope(), nil
	}
	var (
		ent entity.Entity
		ok  bool
	)
	if created {
		ent, ok = ctx.ContentStore.Get(envHash)
	} else {
		ent, ok = admitScopeEntity(envHash, ctx)
	}
	if !ok {
		// The scope entity itself was unreachable — this is the same failure
		// class as a binding entity being unreachable; surface as N8.
		return nil, newComputeError(ErrScopeUnreachable,
			"scope entity not found: "+envHash.String())
	}
	var d types.ComputeScopeData
	if err := ecf.Decode(ent.Data, &d); err != nil {
		return nil, err
	}
	s := &Scope{bindings: make(map[string]interface{}, len(d.Bindings))}
	for name, b := range d.Bindings {
		v, err := resolveScopeBinding(name, b, created, ctx)
		if err != nil {
			return nil, err
		}
		s.bindings[name] = v
	}
	return s, nil
}

// admitScopeEntity admits an entity a request-named scope reaches: supplied
// (in the request's included, keyed by the hash the peer computes) or
// readable (resolve, the evaluation's own access model). Never because the
// content store holds it.
func admitScopeEntity(h hash.Hash, ctx *EvalContext) (entity.Entity, bool) {
	if ent, ok := ctx.Included[h]; ok && ent.ContentHash == h {
		return ent, true
	}
	return resolve(h, ctx)
}

// resolveScopeBinding turns a kind-tagged binding back into a Go scope value.
// Entity bindings of a scope this evaluation created go through direct
// content-store access (N4); those of any other scope are admitted by
// admitScopeEntity. A miss and an inadmissible binding both yield
// scope_unreachable (N8).
func resolveScopeBinding(name string, b types.ComputeScopeBinding, created bool, ctx *EvalContext) (interface{}, error) {
	switch b.Kind {
	case types.ScopeBindingKindEntity:
		if b.EntityHash == nil {
			return nil, newComputeError(ErrInvalidExpression,
				"scope binding "+name+": kind=entity missing entity_hash")
		}
		var (
			ent entity.Entity
			ok  bool
		)
		if created {
			// N4: the closure is this evaluation's own; its bindings were
			// admitted values when it captured them.
			ent, ok = ctx.ContentStore.Get(*b.EntityHash)
		} else {
			ent, ok = admitScopeEntity(*b.EntityHash, ctx)
		}
		if !ok {
			return nil, newComputeError(ErrScopeUnreachable,
				"scope binding "+name+": entity "+b.EntityHash.String()+" not resolvable")
		}
		return ent, nil
	case types.ScopeBindingKindValue:
		return b.Value, nil
	default:
		return nil, newComputeError(ErrInvalidExpression,
			"scope binding "+name+": unknown kind "+b.Kind)
	}
}

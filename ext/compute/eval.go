package compute

import (
	"fmt"
	"sort"
	"strings"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// tailCall is the trampoline continuation for tail call optimization (v3.8 T2).
// Returned by evaluateInner from tail positions; never escapes Evaluate().
type tailCall struct {
	entity entity.Entity
	scope  *Scope
	// ctx, when set, is the context the continuation runs in: a frame without
	// authority (EXTENSION-COMPUTE §4.8 as the B-474 draft states it). Nil
	// keeps the current one.
	ctx *EvalContext
}

// EvalContext provides the environment for expression evaluation.
//
// Capability fields per PROPOSAL-ENTITY-NATIVE-HANDLER-DISPATCH §6.1:
//   - Capability:       authorization ceiling for impure ops (handler grant for
//     entity-native dispatch; installation grant for reactive;
//     caller's cap for explicit eval)
//   - CallerCapability: chain initiator, propagated to sub-dispatches for
//     history attribution; absent for autonomous (reactive) eval
//   - Author:           identity that initiated the chain
type EvalContext struct {
	ContentStore          store.ContentStore
	LocationIndex         store.LocationIndex
	LocalPeerID           string
	Capability            entity.Entity
	CallerCapability      entity.Entity
	Author                crypto.PeerID
	Included              map[hash.Hash]entity.Entity
	RegisterDep           func(path string)
	DispatchExecute       func(path, op string, resource *types.ResourceTarget, params entity.Entity, override *entity.Entity) (*handler.Response, error)
	HasContentStoreAccess bool
	AuthorizedDataHashes  map[hash.Hash]bool // D5: sealed set from installed subgraph
	SubgraphRoot          string             // v3.8 R2: root path for relative path resolution
	// ConstraintKeysOf is the dispatcher's lookup of a local handler's declared
	// constraint_keys (handler.HandlerContext.ConstraintKeysOf): the target of
	// a compute/apply pre-flight reads its grant entries against it (§5.6,
	// -41-C F8). Nil, or nil for a handler not held, is "declares none".
	ConstraintKeysOf func(handlerPattern string) []string
	// ServeBound is compute's serve bound (core §6.3 serve_bound; §6.8 row
	// 1's second authority): the ceiling on every lookup/tree read beside the
	// principal's capability (EXTENSION-COMPUTE §7.2, check_caller_path). On
	// the explicit road it is what dispatch handed compute; on the reactive
	// road, compute's declared max_scope. Nil is "no ceiling known here"
	// (CheckCallerPathBounded), for a hand-built context.
	ServeBound []types.GrantEntry

	// createdScopes is every compute/scope this evaluation captured itself
	// (evalLambda → CaptureScope). A closure over one of them is an entity
	// the peer computed from admitted values, so N4 holds for its bindings;
	// any other scope was reached by a hash the request names, and its
	// bindings are admitted one by one (LoadScope, A-67 DRAFT 3 §12.3).
	createdScopes map[hash.Hash]createdBy

	// PeerOwnAct marks an evaluation that serves no principal and is the
	// peer's own act (core -C Amendment 1; handler.HandlerContext.PeerOwnAct).
	// Only it is unscoped by core -L: holding admits under it, as nowhere
	// else. An evaluation with no Capability that is not marked admits by
	// supplied, created and sealed only.
	PeerOwnAct bool

	// created is every entity this evaluation wrote to its content store
	// (materialize, CaptureScope, a system/hash apply argument): N4, an entity
	// the peer computed from admitted values (A-67 Am. 3 §15.4). Recorded by
	// the recordingStore beginEvaluation installs, with the kind of frame
	// that put it (COMPUTE 3.41 §4.2).
	created map[hash.Hash]createdBy
	// readable caches boundReadable's answer per hash for this evaluation.
	readable map[hash.Hash]bool

	// noAuthority marks a frame without authority (EXTENSION-COMPUTE §4.8,
	// arch B-474 DRAFT 1 K2/K3): code that arrived as data — an expression
	// lookup/tree read, or a closure this evaluation did not build from
	// supplied code. It holds no capability, no allowance and no sealed set,
	// and resolves by Tier 1 only what this evaluation created. Built only by
	// withoutAuthority, and never cleared: inside it, authority is not
	// regained (rule 4).
	noAuthority bool
	// authorizedClosures is the evaluation's authorized set (§4.8 rule 3):
	// the content hash of every closure built by a compute/lambda in a frame
	// with authority, and of every compute/closure such a frame reached by
	// hash. Keyed by hash, never a mark on the value, because environments are
	// stored by hash and a captured closure comes back without one. Shared by
	// every frame of the evaluation.
	authorizedClosures map[hash.Hash]bool
}

// withoutAuthority is §4.8's frame without authority over ctx: the same
// stores and the same evaluation (what it created, the authorized set), and
// none of the reader's authority. Its capability covers nothing, so every
// impure operation is permission_denied; it reads no allowance and no sealed
// set; nothing supplied is admitted in it.
func (ctx *EvalContext) withoutAuthority() *EvalContext {
	if ctx.noAuthority {
		return ctx
	}
	// Share the evaluation's state: allocate before the copy, so a write
	// through either context lands in the one map.
	if ctx.created == nil {
		ctx.created = make(map[hash.Hash]createdBy)
	}
	if ctx.createdScopes == nil {
		ctx.createdScopes = make(map[hash.Hash]createdBy)
	}
	if ctx.authorizedClosures == nil {
		ctx.authorizedClosures = make(map[hash.Hash]bool)
	}
	inner := ctx.ContentStore
	if rs, ok := inner.(*recordingStore); ok {
		inner = rs.ContentStore
	}
	n := &EvalContext{
		LocalPeerID:        ctx.LocalPeerID,
		LocationIndex:      ctx.LocationIndex,
		Author:             ctx.Author,
		SubgraphRoot:       ctx.SubgraphRoot,
		ConstraintKeysOf:   ctx.ConstraintKeysOf,
		ServeBound:         []types.GrantEntry{},
		createdScopes:      ctx.createdScopes,
		created:            ctx.created,
		authorizedClosures: ctx.authorizedClosures,
		noAuthority:        true,
		DispatchExecute: func(path, op string, _ *types.ResourceTarget, _ entity.Entity, _ *entity.Entity) (*handler.Response, error) {
			return nil, newComputeError(ErrPermissionDenied,
				"code that arrived as data runs with no authority (EXTENSION-COMPUTE §4.8): "+path+":"+op)
		},
	}
	if inner != nil {
		n.ContentStore = &recordingStore{ContentStore: inner, ctx: n}
	}
	return n
}

// authorizeClosure adds a closure's hash to the authorized set when the frame
// that built or reached it has authority (§4.8 rule 3).
func (ctx *EvalContext) authorizeClosure(h hash.Hash) {
	if ctx.noAuthority || h.IsZero() {
		return
	}
	if ctx.authorizedClosures == nil {
		ctx.authorizedClosures = make(map[hash.Hash]bool)
	}
	ctx.authorizedClosures[h] = true
}

// closureRunsWithAuthority is §4.8 rule 3 at an application: the applying
// frame has authority and the closure's hash is in the authorized set.
func (ctx *EvalContext) closureRunsWithAuthority(h hash.Hash) bool {
	return !ctx.noAuthority && ctx.authorizedClosures[h]
}

// recordingStore records every entity an evaluation puts, so the evaluation
// can tell what it created from what it merely finds held.
type recordingStore struct {
	store.ContentStore
	ctx *EvalContext
}

func (r *recordingStore) Put(ent entity.Entity) (hash.Hash, error) {
	h, err := r.ContentStore.Put(ent)
	if err == nil {
		r.ctx.recordCreated(h)
	}
	return h, err
}

// beginEvaluation routes the evaluation's writes through a recordingStore.
// Idempotent: Evaluate calls it at every entry.
func (ctx *EvalContext) beginEvaluation() {
	if ctx.ContentStore == nil {
		return
	}
	if rs, ok := ctx.ContentStore.(*recordingStore); ok && rs.ctx == ctx {
		return
	}
	ctx.ContentStore = &recordingStore{ContentStore: ctx.ContentStore, ctx: ctx}
}

// createdBy records which kinds of frame put an entity this evaluation
// created (COMPUTE 3.41 §4.2): created_by_evaluation holds in a frame without
// authority only for what a frame without authority put.
type createdBy uint8

const (
	createdWithAuthority createdBy = 1 << iota
	createdWithoutAuthority
)

func (ctx *EvalContext) frameKind() createdBy {
	if ctx.noAuthority {
		return createdWithoutAuthority
	}
	return createdWithAuthority
}

// createdByEvaluation is §4.2's created_by_evaluation(h, ctx): any put by
// this evaluation in a frame with authority, and only a put by a frame
// without authority in one without. Never a dispatched handler's write: those
// go to the handler's store, not through the recordingStore.
func (ctx *EvalContext) createdByEvaluation(h hash.Hash) bool {
	by := ctx.created[h] | ctx.createdScopes[h]
	if ctx.noAuthority {
		return by&createdWithoutAuthority != 0
	}
	return by != 0
}

func (ctx *EvalContext) recordCreated(h hash.Hash) {
	if ctx.created == nil {
		ctx.created = make(map[hash.Hash]createdBy)
	}
	ctx.created[h] |= ctx.frameKind()
}

// recordCreatedScope marks h as a scope this evaluation captured.
func (ctx *EvalContext) recordCreatedScope(h hash.Hash) {
	if h.IsZero() {
		return
	}
	if ctx.createdScopes == nil {
		ctx.createdScopes = make(map[hash.Hash]createdBy)
	}
	ctx.createdScopes[h] |= ctx.frameKind()
}

// Evaluate evaluates a compute expression entity with scope, budget, and context.
// Uses a trampoline loop for tail call optimization (v3.8 T2): tail positions
// in evaluateInner return tailCall continuations instead of recursing, so
// tail-recursive iteration uses O(1) depth and O(n) budget.
func Evaluate(ent entity.Entity, scope *Scope, budget *Budget, ctx *EvalContext) (interface{}, error) {
	ctx.beginEvaluation()
	if budget.Depth <= 0 {
		return nil, newComputeError(ErrDepthExceeded, "Maximum evaluation depth exceeded")
	}
	budget.Depth--

	for {
		budget.Operations--
		if budget.Operations <= 0 {
			budget.Depth++
			return nil, newComputeError(ErrBudgetExhausted, "Computation budget exhausted")
		}

		result, err := evaluateInner(ent, scope, budget, ctx)
		if err != nil {
			budget.Depth++
			return nil, err
		}
		if tc, ok := result.(tailCall); ok {
			ent = tc.entity
			scope = tc.scope
			if tc.ctx != nil {
				ctx = tc.ctx // §4.8: a frame without authority
			}
			continue
		}

		budget.Depth++
		return result, nil
	}
}

func evaluateInner(ent entity.Entity, scope *Scope, budget *Budget, ctx *EvalContext) (interface{}, error) {
	switch ent.Type {
	case types.TypeComputeLiteral:
		return evalLiteral(ent)

	case types.TypeComputeLookupScope:
		return evalLookupScope(ent, scope)

	case types.TypeComputeLookupTree:
		return evalLookupTree(ent, scope, budget, ctx)

	case types.TypeComputeLookupHash:
		return evalLookupHash(ent, scope, budget, ctx)

	case types.TypeComputeApply:
		return evalApply(ent, scope, budget, ctx)

	case types.TypeComputeIf:
		return evalIf(ent, scope, budget, ctx)

	case types.TypeComputeLet:
		return evalLet(ent, scope, budget, ctx)

	case types.TypeComputeLambda:
		return evalLambda(ent, scope, ctx)

	case types.TypeComputeArithmetic:
		return evalArithmetic(ent, scope, budget, ctx)

	case types.TypeComputeCompare:
		return evalCompare(ent, scope, budget, ctx)

	case types.TypeComputeLogic:
		return evalLogic(ent, scope, budget, ctx)

	case types.TypeComputeField:
		return evalField(ent, scope, budget, ctx)

	case types.TypeComputeConstruct:
		return evalConstruct(ent, scope, budget, ctx)

	case types.TypeComputeIndex:
		return evalIndex(ent, scope, budget, ctx)

	case types.TypeComputeLength:
		return evalLength(ent, scope, budget, ctx)

	case types.TypeComputeNumericCast:
		return evalNumericCast(ent, scope, budget, ctx)

	// SA-1 (v3.16 §2.3): Evaluating a value-type entity returns it as-is —
	// generalizes the compute/lookup/hash "return non-expressions as values"
	// rule (§4.1). Lets pre-computed values be threaded directly as args.
	case types.TypeComputeClosure, types.TypeComputeScope,
		types.TypeComputeResult, types.TypeComputeError:
		return ent, nil

	default:
		return nil, newComputeError(ErrUnknownType, "Unknown compute type: "+ent.Type)
	}
}

// evalOperand evaluates a sub-expression whose result will be CONSUMED — read
// for its value by an arithmetic/compare/logic/field/index/cast/if-condition/
// construct-field/apply-arg site — and enforces §2131 (v3.23) "error
// short-circuit normative": an is_error operand short-circuits and propagates,
// it is never read for its fields.
//
// This is the one chokepoint that unifies the two error representations Go
// carries — the reason a single missed consumer is how the representation split
// stays invisible (py, 2026-08-16: ~300 tests covered only the minted form). A
// minted *ComputeError arrives as a Go error and passes straight through; an
// entity-VALUE compute/error (an SA-1 literal, or a `compute/lookup/hash`
// resolving to a stored error) arrives as a value with nil error, and
// computeErrorFromValue converts it to the *ComputeError to propagate.
//
// Use this — NOT bare Evaluate — at every value-consuming site. Producers that
// must return an error AS A VALUE (the top-level result surfaced via F10; a
// `let`/scope binding that flows the value onward until a later consumer reads
// it) call Evaluate directly, keeping the spec's "errors are values that flow
// and are detected at consumers" model (§2128, the NaN analogy) intact.
func evalOperand(ent entity.Entity, scope *Scope, budget *Budget, ctx *EvalContext) (interface{}, error) {
	v, err := Evaluate(ent, scope, budget, ctx)
	if err != nil {
		return nil, err
	}
	if ce, isErr := computeErrorFromValue(v); isErr {
		return nil, ce
	}
	return v, nil
}

func evalLiteral(ent entity.Entity) (interface{}, error) {
	var d types.ComputeLiteralData
	if err := ecf.Decode(ent.Data, &d); err != nil {
		return nil, err
	}
	return d.Value, nil
}

func evalLookupScope(ent entity.Entity, scope *Scope) (interface{}, error) {
	var d types.ComputeLookupScopeData
	if err := ecf.Decode(ent.Data, &d); err != nil {
		return nil, err
	}
	if scope.Has(d.Name) {
		return scope.Get(d.Name), nil
	}
	return nil, newComputeError(ErrNotFound, "No scope binding: "+d.Name)
}

func evalLookupTree(ent entity.Entity, scope *Scope, budget *Budget, ctx *EvalContext) (interface{}, error) {
	var d types.ComputeLookupTreeData
	if err := ecf.Decode(ent.Data, &d); err != nil {
		return nil, err
	}
	path := d.Path
	if d.Relative && ctx.SubgraphRoot != "" {
		path = store.CleanPath(ctx.SubgraphRoot + "/" + path)
	} else if !strings.HasPrefix(path, "/") && ctx.LocalPeerID != "" {
		// EXTENSION-COMPUTE v3.20 / V7 §5.4: bare path with relative absent/false
		// resolves to /{local_peer_id}/path. Without this, dep-tracking keys on
		// the verbatim bare string while tree writes notify on the canonical
		// absolute path → reactive subgraph silently never recomputes.
		path = store.QualifyPath(ctx.LocalPeerID, path)
	}
	// EXTENSION-COMPUTE §7.2: lookup/tree checks ctx.capability AND
	// ctx.serve_bound cover the path before reading (check_caller_path, core
	// §6.8 row 1, two authorities; arch -07-h §2 item 2). With no capability
	// bound, only the peer's own act reads, by its explicit mark; anything
	// else has no authority and is refused (core §5.2; -F F13: a null is no
	// authority; arch -07-h §2 item 3).
	if ctx.Capability.ContentHash.IsZero() {
		if !ctx.PeerOwnAct {
			return nil, newComputeError(ErrPermissionDenied,
				"no capability bound and not the peer's own act: no authority for tree read: "+path)
		}
	} else {
		capData, err := types.CapabilityTokenDataFromEntity(ctx.Capability)
		if err != nil {
			return nil, newComputeError(ErrPermissionDenied,
				"cannot decode evaluation capability: "+err.Error())
		}
		granterPeerID, gerr := capability.ResolveGranterPeerID(capData.Granter, ctx.ContentStore, crypto.PeerID(ctx.LocalPeerID))
		if gerr != nil {
			return nil, newComputeError(ErrPermissionDenied, "granter unresolvable: "+gerr.Error())
		}
		if !capability.CheckCallerPathBounded("get", path, capData, ctx.ServeBound, "system/tree", crypto.PeerID(ctx.LocalPeerID), granterPeerID) {
			return nil, newComputeError(ErrPermissionDenied,
				"capability or compute's serve bound does not cover tree read: "+path)
		}
	}
	if ctx.RegisterDep != nil {
		ctx.RegisterDep(path)
	}
	if ctx.LocationIndex == nil {
		return nil, newComputeError(ErrNotFound, "No entity at path: "+path)
	}
	h, ok := ctx.LocationIndex.Get(path)
	if !ok {
		return nil, newComputeError(ErrNotFound, "No entity at path: "+path)
	}
	treeEnt, ok := ctx.ContentStore.Get(h)
	if !ok {
		return nil, newComputeError(ErrNotFound, "No entity at path: "+path)
	}
	if IsComputeExpression(treeEnt) {
		// Code read from the tree is data from whoever bound it
		// (EXTENSION-COMPUTE §4.8 rule 2, arch B-474 K2): it runs with no
		// authority and in an empty scope, so it can neither act under the
		// reader's capability nor return the reader's bindings.
		return tailCall{entity: treeEnt, scope: NewScope(), ctx: ctx.withoutAuthority()}, nil
	}
	return treeEnt, nil
}

func evalLookupHash(ent entity.Entity, scope *Scope, budget *Budget, ctx *EvalContext) (interface{}, error) {
	var d types.ComputeLookupHashData
	if err := ecf.Decode(ent.Data, &d); err != nil {
		return nil, err
	}
	// Per spec §4.3: resolve through validate_compute_resolvable.
	// Installed subgraphs: Tier 2 sealed set authorizes non-compute targets.
	// Explicit eval: needs reverse index or content_store_access for non-compute targets.
	target, err := resolveOrError(d.Hash, ctx, "hash lookup")
	if err != nil {
		return nil, err
	}
	if IsComputeExpression(target) {
		return tailCall{entity: target, scope: scope}, nil
	}
	return target, nil
}

func evalIf(ent entity.Entity, scope *Scope, budget *Budget, ctx *EvalContext) (interface{}, error) {
	var d types.ComputeIfData
	if err := ecf.Decode(ent.Data, &d); err != nil {
		return nil, err
	}

	condTarget, err := resolveOrError(d.Condition, ctx, "if condition")
	if err != nil {
		return nil, err
	}
	condition, err := evalOperand(condTarget, scope, budget, ctx)
	if err != nil {
		return nil, err
	}

	if truthy(condition) {
		thenTarget, err := resolveOrError(d.Then, ctx, "if then")
		if err != nil {
			return nil, err
		}
		return tailCall{entity: thenTarget, scope: scope}, nil
	}
	if d.Else != nil {
		elseTarget, err := resolveOrError(*d.Else, ctx, "if else")
		if err != nil {
			return nil, err
		}
		return tailCall{entity: elseTarget, scope: scope}, nil
	}
	return nil, nil
}

func evalLet(ent entity.Entity, scope *Scope, budget *Budget, ctx *EvalContext) (interface{}, error) {
	var d types.ComputeLetData
	if err := ecf.Decode(ent.Data, &d); err != nil {
		return nil, err
	}

	newScope := scope.Copy()
	for _, binding := range d.Bindings {
		valueTarget, err := resolveOrError(binding.Value, ctx, "let binding "+binding.Name)
		if err != nil {
			return nil, err
		}
		value, err := Evaluate(valueTarget, newScope, budget, ctx)
		if err != nil {
			return nil, err
		}
		newScope.Set(binding.Name, value)
	}

	bodyTarget, err := resolveOrError(d.Body, ctx, "let body")
	if err != nil {
		return nil, err
	}
	return tailCall{entity: bodyTarget, scope: newScope}, nil
}

func evalLambda(ent entity.Entity, scope *Scope, ctx *EvalContext) (interface{}, error) {
	var d types.ComputeLambdaData
	if err := ecf.Decode(ent.Data, &d); err != nil {
		return nil, err
	}

	envEnt, err := CaptureScope(scope, ctx.ContentStore)
	if err != nil {
		return nil, err
	}
	ctx.recordCreatedScope(envEnt.ContentHash)

	closureData := types.ComputeClosureData{
		Params: d.Params,
		Body:   d.Body,
	}
	if !envEnt.ContentHash.IsZero() {
		closureData.Env = &envEnt.ContentHash
	}
	closure, err := closureData.ToEntity()
	if err != nil {
		return nil, err
	}
	// §4.8 rule 3: a closure built in a frame with authority is supplied code.
	ctx.authorizeClosure(closure.ContentHash)
	return closure, nil
}

// --- Resolution ---

// resolve resolves a hash to an entity through the layered access model (§4.2)
// with expression-graph scoping (v3.6 D2) and A-67 Amendment 3 §15.4: a hash
// the expression names admits nothing by itself (core -L). An entity in
// `included` counts as supplied only under the hash the peer computes.
func resolve(h hash.Hash, ctx *EvalContext) (entity.Entity, bool) {
	ent, ok := resolveEntity(h, ctx)
	if ok && ent.Type == types.TypeComputeClosure {
		// §2.3 SA-1 / §4.8 rule 3: a closure reached by hash from a frame
		// with authority is fixed by the supplied code's bytes.
		ctx.authorizeClosure(ent.ContentHash)
	}
	return ent, ok
}

func resolveEntity(h hash.Hash, ctx *EvalContext) (entity.Entity, bool) {
	if ctx.Included != nil {
		if ent, ok := ctx.Included[h]; ok && ent.ContentHash == h {
			return validateComputeResolvable(ent, h, ctx, true)
		}
	}
	if ctx.ContentStore != nil {
		if ent, ok := ctx.ContentStore.Get(h); ok {
			return validateComputeResolvable(ent, h, ctx, false)
		}
	}
	return entity.Entity{}, false
}

// validateComputeResolvable is EXTENSION-COMPUTE §4.2's three tiers, with
// Tier 1 as A-67 Amendment 3 §15.4 rewrites it: being a compute type admits
// nothing by itself. A compute-typed entity resolves when it was supplied in
// `included`, created by this evaluation (N4), sealed into the installed
// subgraph (Tier 2), or bound at a path the principal may `get` within
// compute's serve bound. Non-compute
// entities stay unresolvable outside Tier 0 and Tier 2 (v3.6 D2). Anything
// else is unresolved, which every caller answers exactly as not held.
func validateComputeResolvable(ent entity.Entity, h hash.Hash, ctx *EvalContext, supplied bool) (entity.Entity, bool) {
	// §4.8: a frame without authority reads no allowance and no sealed set,
	// and Tier 1 admits only what a frame without authority in this
	// evaluation put (3.41 §4.2) — nothing by readability or supply, and
	// nothing a frame with authority produced: its hash is computable from a
	// guess at its content.
	if ctx.noAuthority {
		if isComputeType(ent) && ctx.createdByEvaluation(h) {
			return ent, true
		}
		return entity.Entity{}, false
	}
	if ctx.HasContentStoreAccess {
		return ent, true
	}
	// Tier 2: sealed set from installed subgraph (D5).
	if ctx.AuthorizedDataHashes != nil && ctx.AuthorizedDataHashes[h] {
		return ent, true
	}
	if !isComputeType(ent) {
		return entity.Entity{}, false
	}
	// Tier 1: membership in the expression the caller supplied.
	if supplied || ctx.PeerOwnAct || ctx.createdByEvaluation(h) || ctx.boundReadable(h) {
		return ent, true
	}
	return entity.Entity{}, false
}

// boundReadable reports whether h is bound at a path the evaluation's
// principal may `get` (the authority lookup/tree reads under, ctx.Capability).
// No capability reads nothing: the peer's own act is decided before this, by
// its mark, never by a capability's absence (core -C Amendment 1). An index
// that cannot say which paths bind h admits nothing: the lookup fails closed,
// and answers as not held.
func (ctx *EvalContext) boundReadable(h hash.Hash) bool {
	if v, ok := ctx.readable[h]; ok {
		return v
	}
	v := ctx.computeBoundReadable(h)
	if ctx.readable == nil {
		ctx.readable = make(map[hash.Hash]bool)
	}
	ctx.readable[h] = v
	return v
}

func (ctx *EvalContext) computeBoundReadable(h hash.Hash) bool {
	if ctx.LocationIndex == nil || ctx.Capability.ContentHash.IsZero() {
		return false
	}
	paths, err := store.PathsBinding(ctx.LocationIndex, h)
	if err != nil || len(paths) == 0 {
		return false
	}
	capData, err := types.CapabilityTokenDataFromEntity(ctx.Capability)
	if err != nil {
		return false
	}
	granterPeerID, gerr := capability.ResolveGranterPeerID(capData.Granter, ctx.ContentStore, crypto.PeerID(ctx.LocalPeerID))
	if gerr != nil {
		return false
	}
	for _, p := range paths {
		if capability.CheckCallerPathBounded("get", p, capData, ctx.ServeBound, "system/tree", crypto.PeerID(ctx.LocalPeerID), granterPeerID) {
			return true
		}
	}
	return false
}

// isComputeType returns true if the entity is a compute expression, value,
// result, error, or metadata type (v3.6 D2 §4.2).
func isComputeType(ent entity.Entity) bool {
	switch ent.Type {
	case types.TypeComputeLiteral,
		types.TypeComputeLookupScope, types.TypeComputeLookupTree, types.TypeComputeLookupHash,
		types.TypeComputeApply, types.TypeComputeIf, types.TypeComputeLet, types.TypeComputeLambda,
		types.TypeComputeArithmetic, types.TypeComputeCompare, types.TypeComputeLogic,
		types.TypeComputeField, types.TypeComputeConstruct,
		types.TypeComputeIndex, types.TypeComputeLength, types.TypeComputeNumericCast,
		types.TypeComputeClosure, types.TypeComputeScope,
		types.TypeComputeResult, types.TypeComputeError,
		types.TypeComputeSubgraph,
		types.TypeComputeInstallRequest, types.TypeComputeInstallResult:
		return true
	}
	return false
}

func resolveOrError(h hash.Hash, ctx *EvalContext, label string) (entity.Entity, error) {
	ent, ok := resolve(h, ctx)
	if !ok {
		return entity.Entity{}, newComputeError(ErrNotFound,
			fmt.Sprintf("Cannot resolve hash for %s: %s", label, h))
	}
	return ent, nil
}

// --- Expression detection (§4.7) ---

// IsComputeExpression returns true if the entity is a compute expression type.
func IsComputeExpression(ent entity.Entity) bool {
	switch ent.Type {
	case types.TypeComputeLiteral,
		types.TypeComputeLookupScope, types.TypeComputeLookupTree, types.TypeComputeLookupHash,
		types.TypeComputeApply,
		types.TypeComputeIf, types.TypeComputeLet, types.TypeComputeLambda,
		types.TypeComputeArithmetic, types.TypeComputeCompare, types.TypeComputeLogic,
		types.TypeComputeField, types.TypeComputeConstruct,
		types.TypeComputeIndex, types.TypeComputeLength, types.TypeComputeNumericCast:
		return true
	}
	return false
}

// coerceResourceTarget converts an evaluated resource expression value into
// a *types.ResourceTarget. The expression must yield either a resource-target
// struct (typed or as a CBOR-decoded map) or a system/protocol/resource-target
// entity. Returns invalid_expression error if the value can't be coerced.
func coerceResourceTarget(value interface{}) (*types.ResourceTarget, error) {
	switch v := value.(type) {
	case nil:
		return nil, newComputeError(ErrInvalidExpression,
			"compute/apply resource field resolved to nil")
	case *types.ResourceTarget:
		return v, nil
	case types.ResourceTarget:
		return &v, nil
	case entity.Entity:
		if v.Type != types.TypeResourceTarget {
			return nil, newComputeError(ErrTypeMismatch,
				"compute/apply resource entity must be system/protocol/resource-target, got "+v.Type)
		}
		var rt types.ResourceTarget
		if err := ecf.Decode(v.Data, &rt); err != nil {
			return nil, newComputeError(ErrInvalidExpression,
				"cannot decode resource-target entity: "+err.Error())
		}
		return &rt, nil
	}
	// Generic CBOR-decoded map shape.
	raw, err := ecf.Encode(value)
	if err != nil {
		return nil, newComputeError(ErrInvalidExpression,
			"compute/apply resource field has unsupported value type")
	}
	var rt types.ResourceTarget
	if err := ecf.Decode(raw, &rt); err != nil {
		return nil, newComputeError(ErrInvalidExpression,
			"compute/apply resource field must yield a resource-target struct: "+err.Error())
	}
	if len(rt.Targets) == 0 {
		return nil, newComputeError(ErrInvalidExpression,
			"compute/apply resource-target must have at least one target")
	}
	return &rt, nil
}

// --- Truthiness (§4.5) ---

func truthy(value interface{}) bool {
	if value == nil {
		return false
	}
	switch v := value.(type) {
	case bool:
		return v
	case int64:
		return v != 0
	case uint64:
		return v != 0
	case float64:
		return v != 0
	case string:
		return v != ""
	case []interface{}:
		return len(v) > 0
	}
	return true
}

// --- Canonical map ordering (§8.2) ---

type mapEntry struct {
	Key  string
	Hash hash.Hash
}

// canonicalSorted returns map entries in ECF canonical map key order:
// sort by encoded byte length, then lexicographically.
func canonicalSorted(m map[string]hash.Hash) []mapEntry {
	entries := make([]mapEntry, 0, len(m))
	for k, v := range m {
		entries = append(entries, mapEntry{Key: k, Hash: v})
	}
	sort.Slice(entries, func(i, j int) bool {
		li, lj := len(entries[i].Key), len(entries[j].Key)
		if li != lj {
			return li < lj
		}
		return entries[i].Key < entries[j].Key
	})
	return entries
}

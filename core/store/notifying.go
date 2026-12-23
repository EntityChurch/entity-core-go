package store

import (
	"errors"
	"log"
	"sync"
	"sync/atomic"

	"go.entitychurch.org/entity-core-go/core/hash"
)

// ErrEventBufferFull is the async event-delivery loss when the tree-event
// channel is full: the event is dropped rather than blocking the writer.
//
// It happens AFTER the binding committed, so it is never returned by Set /
// SetWithContext / Remove — that error channel is the commit side only, and a
// caller that answered it as a refused write would refuse a write that landed
// and stays (core -K K7/K8: the commit is the atomic act; a failure after it
// is never a refusal of the write). It is reported out of band instead: on
// CascadeResult.EventDeliveryErr, in the DroppedEvents counter, and in the
// debug log. Per V7 §2870 ("tree.put is atomic at the binding level only"),
// downstream consumers reconcile via state reads, gap-detection on
// previous_hash chains, or operator intervention.
var ErrEventBufferFull = errors.New("tree event buffer full: consumer not keeping up")

// ErrShuttingDown is the async event-delivery loss when the peer is shutting
// down (done channel closed): the binding has committed; the event is not
// emitted because the consumer pipeline is being torn down. Reported the same
// way as ErrEventBufferFull, never through Set's error.
var ErrShuttingDown = errors.New("peer shutting down: event not emitted")

// NotifyingLocationIndex wraps a LocationIndex and emits TreeChangeEvent on
// mutations (Set and Remove). Read operations pass through unchanged.
//
// Named sync hooks run inline during the write, before the async channel emit.
// Each hook can return a *ConsumerResult to halt the cascade (non-200 status)
// or nil for success. Use AddNamedSyncHook for infrastructure that must be
// consistent with writes (e.g., query indexes, auto-version).
//
// The async channel is best-effort — events may be dropped if the channel is
// full.
//
// The done channel prevents panics from sending to a closed events channel
// during shutdown.
type NotifyingLocationIndex struct {
	inner           LocationIndex
	events          chan<- TreeChangeEvent
	done            <-chan struct{}
	namedHooks      []NamedSyncHook
	maxCascadeDepth uint64
	debugLog        *log.Logger
	droppedEvents   atomic.Uint64
	dropHook        atomic.Pointer[func()]

	// suppressEmit, when set, makes emit a no-op (no send to events channel,
	// no saturation counter increment). Used during peer construction's
	// seed phase to avoid event-channel fill before any consumer is wired.
	// Toggled via SetEmitSuppressed.
	suppressEmit atomic.Bool

	// commitObservers run on every committed change, before the named sync
	// hooks and outside the cascade: no hook's halt skips one and none
	// appears in a CascadeResult. preBindHooks run before a binding
	// commits (AddPreBindHook).
	commitObservers []func(TreeChangeEvent)
	preBindHooks    []NamedPreBindHook

	// bindMu makes each write's read of the path and its commit to inner one
	// step against every other write through this index, so a conditional
	// write's check holds at its commit (ConditionalWriter, A-16c-1). It is
	// held around the inner index's calls only: never across a pre-bind
	// hook, an observer or the cascade, which may write again.
	bindMu sync.Mutex
}

// NamedPreBindHook runs before a binding commits, with the event the write
// will produce if it commits. It returns a function to run once the write
// has committed or failed (nil: nothing to run). It is how a keeper keeps a
// statement's signature before the binding that makes the statement reachable
// (companion DRAFT 9 item 6): retain, keep, bind, release.
type NamedPreBindHook struct {
	Name string
	Fn   func(TreeChangeEvent) (after func())
}

// AddCommitObserver registers fn to run on every committed change (Set,
// Remove, CompareAndSwap, CompareAndRemove), after the commit and before the
// sync hooks. It is infrastructure, not a consumer: it cannot halt, is not
// skipped by a halt, and is not reported. Same lifecycle as AddNamedSyncHook.
func (n *NotifyingLocationIndex) AddCommitObserver(fn func(TreeChangeEvent)) {
	n.commitObservers = append(n.commitObservers, fn)
}

// AddPreBindHook registers a NamedPreBindHook. Same lifecycle as
// AddNamedSyncHook.
func (n *NotifyingLocationIndex) AddPreBindHook(name string, fn func(TreeChangeEvent) (after func())) {
	n.preBindHooks = append(n.preBindHooks, NamedPreBindHook{Name: name, Fn: fn})
}

func (n *NotifyingLocationIndex) observeCommit(evt TreeChangeEvent) {
	for _, fn := range n.commitObservers {
		fn(evt)
	}
}

// preBind runs the pre-bind hooks for a binding of h at path and returns
// what to run once the write has committed or failed.
func (n *NotifyingLocationIndex) preBind(evt TreeChangeEvent) func() {
	if len(n.preBindHooks) == 0 {
		return func() {}
	}
	var afters []func()
	for _, hook := range n.preBindHooks {
		if after := hook.Fn(evt); after != nil {
			afters = append(afters, after)
		}
	}
	return func() {
		for _, after := range afters {
			after()
		}
	}
}

// NewNotifyingLocationIndex wraps inner and sends mutation events to events.
// The caller owns both channels. Close done before closing events to prevent
// send-to-closed-channel panics.
func NewNotifyingLocationIndex(inner LocationIndex, events chan<- TreeChangeEvent, done <-chan struct{}) *NotifyingLocationIndex {
	return &NotifyingLocationIndex{
		inner:           inner,
		events:          events,
		done:            done,
		maxCascadeDepth: DefaultMaxCascadeDepth,
	}
}

// SetDebugLog enables debug logging for dropped events and other diagnostics.
func (n *NotifyingLocationIndex) SetDebugLog(l *log.Logger) {
	n.debugLog = l
}

// SetDropHook registers fn to run each time emit drops an event on a full
// channel. It runs inside the write that emitted, so it must not block or
// write to the store. Nil clears it.
func (n *NotifyingLocationIndex) SetDropHook(fn func()) {
	if fn == nil {
		n.dropHook.Store(nil)
		return
	}
	n.dropHook.Store(&fn)
}

// DroppedEvents returns how many events emit has dropped on a full channel
// since construction. Each drop happened after its binding committed; the
// write that caused it carried the loss on CascadeResult.EventDeliveryErr.
func (n *NotifyingLocationIndex) DroppedEvents() uint64 {
	return n.droppedEvents.Load()
}

// AddNamedSyncHook registers a named synchronous callback that runs inline
// during each write (Set/Remove), before the async channel emit. Hooks are
// called in registration order. A non-200 return halts the cascade — remaining
// hooks are skipped.
//
// Hooks must be registered before the peer starts serving — not safe to call
// concurrently with Set/Remove.
func (n *NotifyingLocationIndex) AddNamedSyncHook(name string, fn func(TreeChangeEvent) *ConsumerResult) {
	n.namedHooks = append(n.namedHooks, NamedSyncHook{Name: name, Fn: fn})
}

// AddNamedSyncHookWithPattern is the pattern-filtered variant: the hook only
// fires when the event path matches pattern (NamedSyncHook.Pattern grammar —
// `*` for all, `prefix/*` for prefix match, or exact path). Non-matching
// events skip the hook entirely — it does not appear in CascadeResult.
//
// Same lifecycle constraints as AddNamedSyncHook.
func (n *NotifyingLocationIndex) AddNamedSyncHookWithPattern(name, pattern string, fn func(TreeChangeEvent) *ConsumerResult) {
	n.namedHooks = append(n.namedHooks, NamedSyncHook{Name: name, Pattern: pattern, Fn: fn})
}

// SetMaxCascadeDepth configures the system refusal threshold. Writes whose
// MutationContext.CascadeDepth >= this value are refused (binding does NOT
// commit). Default is DefaultMaxCascadeDepth (32).
func (n *NotifyingLocationIndex) SetMaxCascadeDepth(depth uint64) {
	n.maxCascadeDepth = depth
}

// SetEmitSuppressed toggles event emission. When suppressed, emit is a no-op:
// no event is pushed to the events channel, no saturation counter is
// incremented. Sync hooks still run (they're not part of emit).
//
// The peer constructor uses this during the seed phase: hundreds of type/
// handler/grant entities are bound before any consumer of the events channel
// is wired, so emitting them would either fill the channel (no consumer) or
// return ErrEventBufferFull (saturating during construction). Both are
// wrong — seed writes are not application events. Suppression is cleaner
// than running an internal drainer goroutine because there's no race
// between the drainer and the constructor.
//
// Toggling this during normal operation is also legal (e.g., to perform a
// bulk-rebuild without firing events), but callers must understand the
// downstream consequences: history won't record, subscriptions won't fire,
// query indexes won't update.
func (n *NotifyingLocationIndex) SetEmitSuppressed(suppressed bool) {
	n.suppressEmit.Store(suppressed)
}

func (n *NotifyingLocationIndex) Set(path string, h hash.Hash) error {
	_, err := n.setInternal(path, h, nil)
	return err
}

// SetWithContext stores a hash at the given path, runs the sync-phase cascade,
// and returns the cascade result. The binding commits before any consumer runs
// (per PROPOSAL-CASCADE-SEMANTICS §3.1). If CascadeDepth exceeds the system
// refusal threshold, the binding does NOT commit and all consumers are skipped.
// Returns a non-nil error if and only if the underlying storage Set fails: the
// binding did not land, the cascade is not run and no event is emitted. A
// failure after the commit (the async emit) is CascadeResult.EventDeliveryErr.
func (n *NotifyingLocationIndex) SetWithContext(path string, h hash.Hash, ctx *MutationContext) (*CascadeResult, error) {
	return n.setInternal(path, h, ctx)
}

// SetIfWithContext is SetWithContext, committed only while path holds
// expected (ConditionalWriter).
func (n *NotifyingLocationIndex) SetIfWithContext(path string, expected, h hash.Hash, ctx *MutationContext) (*CascadeResult, error) {
	return n.setCond(path, h, ctx, &expected)
}

func (n *NotifyingLocationIndex) setInternal(path string, h hash.Hash, ctx *MutationContext) (*CascadeResult, error) {
	return n.setCond(path, h, ctx, nil)
}

// setCond binds h at path; with cond non-nil, only while path holds *cond.
func (n *NotifyingLocationIndex) setCond(path string, h hash.Hash, ctx *MutationContext, cond *hash.Hash) (*CascadeResult, error) {
	// Check cascade depth BEFORE committing the binding.
	if ctx != nil && ctx.CascadeDepth != nil && *ctx.CascadeDepth >= n.maxCascadeDepth {
		names := make([]string, len(n.namedHooks))
		for i, hook := range n.namedHooks {
			names[i] = hook.Name
		}
		return &CascadeResult{
			BindingCommitted: false,
			Skipped:          names,
			CascadeDepth:     *ctx.CascadeDepth,
		}, nil
	}

	prev, existed := n.inner.Get(path)

	// No-op suppression: if the binding already points to this hash, skip
	// the cascade and emit entirely (SYSTEM-COMPOSITION §1.1).
	if existed && prev == h {
		if cond != nil {
			if _, err := HoldsExpected(prev, existed, *cond); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}

	pending := TreeChangeEvent{Path: path, Hash: h, ChangeType: ChangeCreated, Context: ctx}
	if existed {
		pending.PreviousHash, pending.ChangeType = prev, ChangeModified
	}
	after := n.preBind(pending)
	// The read the event reports, the condition and the commit are one step.
	n.bindMu.Lock()
	prev, existed = n.inner.Get(path)
	if cond != nil {
		if _, err := HoldsExpected(prev, existed, *cond); err != nil {
			n.bindMu.Unlock()
			after()
			return nil, err
		}
	}
	if existed && prev == h {
		n.bindMu.Unlock()
		after()
		return nil, nil
	}
	if err := n.inner.Set(path, h); err != nil {
		n.bindMu.Unlock()
		after()
		return nil, err
	}
	n.bindMu.Unlock()

	var evt TreeChangeEvent
	if existed {
		evt = TreeChangeEvent{
			Path:         path,
			Hash:         h,
			PreviousHash: prev,
			ChangeType:   ChangeModified,
			Context:      ctx,
		}
	} else {
		evt = TreeChangeEvent{
			Path:       path,
			Hash:       h,
			ChangeType: ChangeCreated,
			Context:    ctx,
		}
	}

	n.observeCommit(evt)
	after()
	cr := n.runCascade(evt, ctx)
	// Emit AFTER sync hooks run (the cascade contract: hooks see the event
	// before async consumers do). The binding has committed and the sync
	// hooks have run, so a lost async event is out of band — never Set's
	// error (core -K K7/K8).
	return n.emitAfterCommit(evt, cr, ctx), nil
}

// emitAfterCommit emits evt for a change that has committed, and records a
// delivery loss on the cascade result (creating one when no hook ran) rather
// than returning it: the caller's error channel is the commit side only.
func (n *NotifyingLocationIndex) emitAfterCommit(evt TreeChangeEvent, cr *CascadeResult, ctx *MutationContext) *CascadeResult {
	err := n.emit(evt)
	if err == nil {
		return cr
	}
	if cr == nil {
		cr = &CascadeResult{BindingCommitted: true}
		if ctx != nil && ctx.CascadeDepth != nil {
			cr.CascadeDepth = *ctx.CascadeDepth
		}
	}
	cr.EventDeliveryErr = err
	return cr
}

func (n *NotifyingLocationIndex) Get(path string) (hash.Hash, bool) {
	return n.inner.Get(path)
}

func (n *NotifyingLocationIndex) Has(path string) bool {
	return n.inner.Has(path)
}

func (n *NotifyingLocationIndex) Remove(path string) (hash.Hash, bool, error) {
	h, ok, _, err := n.removeInternal(path, nil)
	return h, ok, err
}

// RemoveWithContext removes a path, runs the sync-phase cascade, and returns
// the cascade result alongside the removed hash. A non-nil error is the inner
// index's unbind failure: nothing was unbound, no event fires, no consumer
// runs.
func (n *NotifyingLocationIndex) RemoveWithContext(path string, ctx *MutationContext) (hash.Hash, bool, *CascadeResult, error) {
	return n.removeInternal(path, ctx)
}

// RemoveIfWithContext is RemoveWithContext, committed only while path holds
// expected (ConditionalWriter). A zero expected is met by an unbound path,
// and removes nothing.
func (n *NotifyingLocationIndex) RemoveIfWithContext(path string, expected hash.Hash, ctx *MutationContext) (*CascadeResult, error) {
	_, _, cr, err := n.removeCond(path, ctx, &expected)
	return cr, err
}

func (n *NotifyingLocationIndex) removeInternal(path string, ctx *MutationContext) (hash.Hash, bool, *CascadeResult, error) {
	return n.removeCond(path, ctx, nil)
}

// removeCond unbinds path; with cond non-nil, only while path holds *cond.
func (n *NotifyingLocationIndex) removeCond(path string, ctx *MutationContext, cond *hash.Hash) (hash.Hash, bool, *CascadeResult, error) {
	n.bindMu.Lock()
	if cond != nil {
		cur, bound := n.inner.Get(path)
		if _, err := HoldsExpected(cur, bound, *cond); err != nil {
			n.bindMu.Unlock()
			return hash.Hash{}, false, nil, err
		}
	}
	h, ok, err := n.inner.Remove(path)
	n.bindMu.Unlock()
	if err != nil {
		return hash.Hash{}, false, nil, err
	}
	if !ok {
		return h, false, nil, nil
	}

	evt := TreeChangeEvent{
		Path:         path,
		PreviousHash: h,
		ChangeType:   ChangeDeleted,
		Context:      ctx,
	}

	n.observeCommit(evt)
	cr := n.runCascade(evt, ctx)
	return h, true, n.emitAfterCommit(evt, cr, ctx), nil
}

// runCascade iterates named sync hooks in order. On the first non-200 return,
// remaining hooks are skipped (halt semantics per §4.2).
func (n *NotifyingLocationIndex) runCascade(evt TreeChangeEvent, ctx *MutationContext) *CascadeResult {
	if len(n.namedHooks) == 0 {
		return nil
	}

	var depth uint64
	if ctx != nil && ctx.CascadeDepth != nil {
		depth = *ctx.CascadeDepth
	}

	cr := &CascadeResult{
		BindingCommitted: true,
		CascadeDepth:     depth,
	}

	halted := false
	for _, hook := range n.namedHooks {
		if halted {
			cr.Skipped = append(cr.Skipped, hook.Name)
			continue
		}
		// Pattern filter: hooks that don't match the event path are skipped
		// silently — they didn't participate, so they don't appear in any
		// CascadeResult bucket. Empty pattern matches everything (preserves
		// legacy AddNamedSyncHook behavior).
		if !pathMatchesPattern(hook.Pattern, evt.Path) {
			continue
		}
		result := hook.Fn(evt)
		if result == nil || result.Status == 0 || result.Status == 200 {
			cr.Completed = append(cr.Completed, hook.Name)
		} else {
			cr.Halted = append(cr.Halted, CascadeHaltEntry{
				Name:  hook.Name,
				Error: *result,
			})
			halted = true
		}
	}

	return cr
}

func (n *NotifyingLocationIndex) List(prefix string) []LocationEntry {
	return n.inner.List(prefix)
}

func (n *NotifyingLocationIndex) ListErr(prefix string) ([]LocationEntry, error) {
	return ListChecked(n.inner, prefix)
}

func (n *NotifyingLocationIndex) LenPrefix(prefix string) int {
	return n.inner.LenPrefix(prefix)
}

// CompareAndSwap forwards to the inner index. On success it emits an Updated
// event and runs the sync-phase cascade so observers stay coherent with
// regular Set traffic. On CAS failure no event is emitted.
func (n *NotifyingLocationIndex) CompareAndSwap(path string, expected, new hash.Hash) error {
	evt := TreeChangeEvent{
		Path:         path,
		Hash:         new,
		PreviousHash: expected,
		ChangeType:   ChangeModified,
	}
	after := n.preBind(evt)
	n.bindMu.Lock()
	err := n.inner.CompareAndSwap(path, expected, new)
	n.bindMu.Unlock()
	if err != nil {
		after()
		return err
	}
	n.observeCommit(evt)
	after()
	n.runCascade(evt, nil)
	n.emit(evt)
	return nil
}

// CompareAndRemove forwards to the inner index. On success it emits a Deleted
// event and runs the sync-phase cascade. On CAS failure no event is emitted.
func (n *NotifyingLocationIndex) CompareAndRemove(path string, expected hash.Hash) error {
	n.bindMu.Lock()
	err := n.inner.CompareAndRemove(path, expected)
	n.bindMu.Unlock()
	if err != nil {
		return err
	}
	evt := TreeChangeEvent{
		Path:         path,
		PreviousHash: expected,
		ChangeType:   ChangeDeleted,
	}
	n.observeCommit(evt)
	n.runCascade(evt, nil)
	n.emit(evt)
	return nil
}

// emit tries to send an event to the async channel. Returns:
//   - nil on successful send.
//   - ErrShuttingDown if the peer is shutting down (done closed).
//   - ErrEventBufferFull if the channel is full and would block.
//
// Either error is a loss AFTER the commit (per V7 §2870 the binding has
// already landed): emitAfterCommit records it on the CascadeResult, the
// saturation counter and the debug log, and never returns it as the write's
// error. Blocking the caller until consumed would give one slow sink the
// power to halt the peer's write path; refusing the write would refuse a
// write that landed (core -K K7/K8).
func (n *NotifyingLocationIndex) emit(evt TreeChangeEvent) error {
	// Suppression path: no-op for events fired during construction's seed
	// phase or any explicit bulk-rebuild. Sync hooks have already run; the
	// async event delivery is what's suppressed.
	if n.suppressEmit.Load() {
		return nil
	}
	// Fast-path done check. Go's select picks at random when multiple cases
	// are ready; bias toward done first so we don't push events into a
	// channel about to be torn down.
	select {
	case <-n.done:
		return ErrShuttingDown
	default:
	}
	select {
	case <-n.done:
		return ErrShuttingDown
	case n.events <- evt:
		return nil
	default:
		// Saturation. Increment counter for observability and surface as
		// error to caller. Operators should monitor this counter — sustained
		// growth means the consumer pipeline is undersized for the workload.
		count := n.droppedEvents.Add(1)
		if hook := n.dropHook.Load(); hook != nil {
			(*hook)()
		}
		if n.debugLog != nil {
			n.debugLog.Printf("tree event buffer full (saturation count: %d): path=%s — event dropped after the binding committed", count, evt.Path)
		}
		return ErrEventBufferFull
	}
}

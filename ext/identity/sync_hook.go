package identity

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// OnTreeChange is the sync-hook for the identity handler per §6.8 / I4. It
// is the convergence point for any identity-context attestation entering
// the local tree at the named subtrees, regardless of source (incoming
// sync, local create_attestation, application-level direct writes via L0).
//
// The hook filters events to attestation-bearing paths under
// system/identity/{public/cert,internal/cert,relationships/*/cert} and
// dispatches IdentityVerifyCert. Validation failures unbind the path
// (fail-closed) per §6.8 / §9.4.
//
// Returns nil for events that don't apply, or that pass validation. The
// hook never returns a halt — fail-closed validation rejection is
// expressed as path-unbind, not cascade-halt, per
// PROPOSAL-CASCADE-SEMANTICS §4.2.
func (h *Handler) OnTreeChange(evt store.TreeChangeEvent) *store.ConsumerResult {
	if h.onRevocationMarker(evt) {
		return nil
	}
	if evt.ChangeType == store.ChangeDeleted {
		return nil
	}
	if evt.Context != nil && isInternalProcessAttestationOp(evt.Context.Operation) {
		// Skip events the hook itself induced (fail-closed unbind, etc.)
		// and local creates (see isInternalProcessAttestationOp).
		return nil
	}
	_, barePath := store.SplitNamespace(evt.Path)
	_, isPublish := quorumOfEventPath(barePath)
	if !isPublish && !isIdentityCertPath(barePath) {
		return nil
	}
	if evt.Context != nil && evt.Context.Scope != nil {
		// One write binds many entities in no fixed order: a statement
		// judged as it lands is judged against a tree missing what the same
		// write binds after it — its quorum, or the publish that seeds its
		// anchor — and an unbinding is never revisited. Judge once, after
		// the write's last binding (§6.3 is the convergence point for what
		// enters the tree, not for each step of entering it).
		h.deferArrival(evt)
		return nil
	}
	if isPublish {
		h.seedArrivingPublish(evt)
		h.runRevocationSweep()
		return nil
	}
	if h.judgeArrival(evt) {
		h.unbindRefused(evt)
	}
	h.runRevocationSweep()
	return nil
}

// unbindRefused is the fail-closed unbind (§6.8, §9.4) of a statement the
// hook refused: at the path it was judged at, evt.Path, in whatever
// namespace that is, and only while that path still binds it. It is
// IDENTITY's own code, so it writes under IDENTITY's grant (core -C Am. 8
// §14). Before this it stripped the namespace and unbound THIS peer's
// binding at the same relative path, leaving the refused statement bound
// (go -10-h). A failure is recorded as a failure observation, never dropped.
func (h *Handler) unbindRefused(evt store.TreeChangeEvent) {
	h.mu.RLock()
	cs, li, peerID := h.cs, h.li, h.peerID
	h.mu.RUnlock()
	if cs == nil || li == nil {
		return
	}
	hctx := handler.OwnCodeContext(cs, li, peerID, h.identityHash(), handlerPattern)
	err := hctx.LocationIndex.CompareAndRemove(evt.Path, evt.Hash)
	var cas *store.CasError
	if err == nil || errors.As(err, &cas) {
		return
	}
	_, _, _ = emitControllerEvent(hctx, types.EventSubkindFailureObservation, HandlerIDFailClosedUnbind,
		evt.Hash, "", "unbind_failed", fmt.Sprintf("the refused statement at %s was not unbound: %v", evt.Path, err))
}

// arrivalBatch is what one multi-binding write delivered to identity.
type arrivalBatch struct {
	events []store.TreeChangeEvent
}

// deferArrival queues evt on its write's scope; the first event of a write
// registers the finisher that converges the batch.
func (h *Handler) deferArrival(evt store.TreeChangeEvent) {
	scope := evt.Context.Scope
	h.arrivalsMu.Lock()
	if h.arrivals == nil {
		h.arrivals = make(map[*store.WriteScope]*arrivalBatch)
	}
	b, ok := h.arrivals[scope]
	if !ok {
		b = &arrivalBatch{}
		h.arrivals[scope] = b
	}
	b.events = append(b.events, evt)
	h.arrivalsMu.Unlock()
	if !ok {
		scope.Defer("identity/process-attestation", func() {
			h.arrivalsMu.Lock()
			delete(h.arrivals, scope)
			h.arrivalsMu.Unlock()
			h.convergeArrivals(b.events)
		})
	}
}

// convergeArrivals gives every deferred verdict of one write, over the tree
// as the write left it: every publish seeds first (item 54: a recovery's
// anchor is the publish's), then every statement is judged, certs before the
// lifecycle events naming them, until two passes give the same verdicts.
// What is refused at that fixed point is unbound.
//
// Every statement is judged again, accepted ones too (repair set §7.2: bind
// order changes no verdict or side effect). Re-judging only what was refused
// held only while accepting a statement changed nothing another verdict
// reads, and item 54's entry move changes exactly that: Q′'s recovery judged
// against the entry for k1 before Q's recovery moved it stayed bound, and in
// the other order was refused (TestMergeOrder_TwoStatementsReadingOneEntry).
// An effect a verdict reads runs once, on a statement's first acceptance;
// a cap effect, which none reads, runs once at the fixed point.
func (h *Handler) convergeArrivals(events []store.TreeChangeEvent) {
	var statements []store.TreeChangeEvent
	for _, evt := range events {
		_, barePath := store.SplitNamespace(evt.Path)
		if _, ok := quorumOfEventPath(barePath); ok {
			h.seedArrivingPublish(evt)
			continue
		}
		statements = append(statements, evt)
	}
	sort.SliceStable(statements, func(i, j int) bool {
		return h.arrivalTier(statements[i]) < h.arrivalTier(statements[j])
	})
	applied := make([]bool, len(statements))
	var verdict []bool // refused, per statement; nil before the first pass
	// Each pass that differs from the one before it accepted something new
	// or applied an effect; that is bounded by the statements, plus the pass
	// that confirms.
	for pass := 0; pass <= len(statements)+1; pass++ {
		cur := make([]bool, len(statements))
		for i, evt := range statements {
			if !h.stillBound(evt) {
				continue
			}
			ent, a, ok := h.arrivingStatement(evt)
			if !ok {
				continue
			}
			if cur[i] = h.refuseArrival(evt, ent, a); !cur[i] && !applied[i] {
				applied[i] = true
				h.applyArrival(ent, a)
			}
		}
		if verdict != nil && equalVerdicts(cur, verdict) {
			break
		}
		verdict = cur
	}
	for i, evt := range statements {
		if !verdict[i] || !h.stillBound(evt) {
			continue
		}
		h.unbindRefused(evt)
	}
	// The cap effects, which no verdict reads, run once, here, for what the
	// fixed point still accepts and is still bound — never for a statement a
	// later pass refused (repair set §7.2; nothing un-revokes a cap). After
	// the unbinds, so a mint reads the tree the write leaves.
	for i, evt := range statements {
		if verdict[i] || !h.stillBound(evt) {
			continue
		}
		if ent, a, ok := h.arrivingStatement(evt); ok {
			h.runArrivalCapEffects(ent.ContentHash, a)
		}
	}
	// A revocation bound by an earlier write can first count at this one
	// (repair set §7.14 item 3: the obligation is on the outcome).
	h.runRevocationSweep()
}

func equalVerdicts(a, b []bool) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// stillBound reports whether evt's binding is still the tree's: a later
// write in the same batch, or a finisher, may have replaced or removed it.
func (h *Handler) stillBound(evt store.TreeChangeEvent) bool {
	h.mu.RLock()
	li := h.li
	h.mu.RUnlock()
	if li == nil {
		return false
	}
	got, ok := li.Get(evt.Path)
	return ok && got == evt.Hash
}

// arrivalTier orders one write's statements by what their verdicts read:
// a cert first, then a handoff (a recovery may name one), then the rest.
func (h *Handler) arrivalTier(evt store.TreeChangeEvent) int {
	h.mu.RLock()
	cs := h.cs
	h.mu.RUnlock()
	if cs == nil {
		return 3
	}
	ent, ok := cs.Get(evt.Hash)
	if !ok || ent.Type != types.TypeAttestation {
		return 3
	}
	a, err := types.AttestationDataFromEntity(ent)
	if err != nil {
		return 3
	}
	switch a.Kind() {
	case types.KindIdentityCert:
		return 0
	case types.KindIdentityRotationHandoff:
		return 1
	case types.KindIdentityRotationRecovery, types.KindIdentityRetirement:
		return 2
	}
	return 3
}

// seedArrivingPublish: a quorum-publish arriving is seed_contacts_cache's
// trigger (companion DRAFT 14 item 46; DRAFT 15 item 54 — its handle's
// signature arrives with it, kept by the keeper before the bind).
func (h *Handler) seedArrivingPublish(evt store.TreeChangeEvent) {
	_, barePath := store.SplitNamespace(evt.Path)
	q, ok := quorumOfEventPath(barePath)
	if !ok {
		return
	}
	h.mu.RLock()
	cs := h.cs
	h.mu.RUnlock()
	if cs != nil && !evt.Hash.IsZero() {
		if ent, ok := cs.Get(evt.Hash); ok && ent.Type == types.TypeAttestation {
			if a, err := types.AttestationDataFromEntity(ent); err == nil && a.Kind() == types.KindQuorumPublish {
				h.seedContactsCache(q)
			}
		}
	}
}

// judgeArrival judges an identity statement arriving at a cert path and
// applies its effects when it is accepted. It reports true when the
// statement is refused — the caller unbinds it (fail-closed, §6.8 / §9.4).
func (h *Handler) judgeArrival(evt store.TreeChangeEvent) (refuse bool) {
	ent, a, ok := h.arrivingStatement(evt)
	if !ok {
		return false
	}
	if h.refuseArrival(evt, ent, a) {
		return true
	}
	h.applyArrival(ent, a)
	// A one-binding write is its own fixed point.
	h.runArrivalCapEffects(ent.ContentHash, a)
	return false
}

// arrivingStatement is the identity statement evt binds, when the substrate
// is wired and the binding is one; anything else is not identity's to judge.
func (h *Handler) arrivingStatement(evt store.TreeChangeEvent) (entity.Entity, types.AttestationData, bool) {
	h.mu.RLock()
	cs, li, att, q := h.cs, h.li, h.att, h.q
	h.mu.RUnlock()
	if cs == nil || li == nil || att == nil || q == nil {
		// Substrate not yet wired — skip; the post-state will reconverge
		// when local writes from configure / create_attestation re-fire
		// process_attestation.
		return entity.Entity{}, types.AttestationData{}, false
	}
	if evt.Hash.IsZero() {
		return entity.Entity{}, types.AttestationData{}, false
	}
	ent, ok := cs.Get(evt.Hash)
	if !ok || ent.Type != types.TypeAttestation {
		// Path falls under cert/ but the binding is something else — skip.
		return entity.Entity{}, types.AttestationData{}, false
	}
	a, err := types.AttestationDataFromEntity(ent)
	if err != nil || !isIdentityKind(a.Kind()) {
		return entity.Entity{}, types.AttestationData{}, false
	}
	return ent, a, true
}

// refuseArrival is phase 1's verdict on an arriving statement, with no side
// effect but the keep. It reads the tree and changes nothing a verdict reads,
// so a write's statements can be judged again until they agree.
func (h *Handler) refuseArrival(evt store.TreeChangeEvent, ent entity.Entity, a types.AttestationData) bool {
	h.mu.RLock()
	cs, li, att, q, self := h.cs, h.li, h.att, h.q, h.peerID
	h.mu.RUnlock()
	// The receiving side keeps what it relies on (companion DRAFT 4 item
	// 22): the cert's entitled signatures that the request binding it
	// carries, through keep, before the cert is judged on them.
	if evt.Context != nil && evt.Context.KeepCarried != nil {
		_ = att.KeepEntitledCarried(evt.Context.KeepCarried, evt.Context.WriteBinds, ent.ContentHash, a)
	}
	// Phase 2a does not unbind a revocation (repair set §7.4). Unbinding
	// fails closed for a statement that grants and open for one that
	// removes: a revocation that arrives ahead of its revoker's chain would
	// be gone when the chain arrives, and its target live. It stays bound and
	// counts toward nothing until it verifies — every reader judges it as it
	// reads (items 15, 18, 56).
	if a.Kind() == types.KindRevocation {
		return false
	}
	if err := IdentityVerifyCert(cs, li, self, att.Index(), q, ent.ContentHash, a); err != nil {
		return true
	}
	// A lifecycle event answers to this reader's own anchor (companion
	// DRAFT 15 item 55; §9.4 for a contact's recovery, items 46, 49, 50), or
	// it is unbound.
	// §9.2 is step 4a of the verdict above (repair set §7.7).
	return lifecycleApplies(nil, cs, li, self, att.Index(), q, ent.ContentHash, a) != nil
}

// applyArrival runs an accepted statement's effects that another verdict
// reads, on its first acceptance. The contacts entry follows its handle where
// the new handle signed (item 54). A handle cert arriving no longer seeds:
// only the handle's own signature over a publish does. The cap effects are
// not here: they wait for the fixed point (runArrivalCapEffects).
func (h *Handler) applyArrival(ent entity.Entity, a types.AttestationData) {
	// IDENTITY's own code, under its grant (core -C Am. 8 §14).
	own := h.ownCode()
	if _, err := followHandle(own.Store, own.LocationIndex, ent.ContentHash, a); err != nil {
		_, _, _ = emitControllerEvent(own, types.EventSubkindFailureObservation, HandlerIDUpdateHandleCacheTo,
			ent.ContentHash, a.Kind(), "contacts_write_failed", err.Error())
	}
}

// KeepBeforeBind is identity's pre-bind hook (store.NamedPreBindHook): the
// receiving side keeps a synced cert's entitled signatures that the binding
// request carries BEFORE the binding that makes the cert reachable, holding
// the cert under a retention until then (companion DRAFT 9 items 6 and 22:
// retain, keep, bind, release). Binding first made the cert reachable before
// it verified: a reader that saw it in between found no signature. The keep
// in OnTreeChange stays, idempotent, for a tree with no pre-bind hook wired.
func (h *Handler) KeepBeforeBind(evt store.TreeChangeEvent) func() {
	if evt.Hash.IsZero() || evt.Context == nil || evt.Context.KeepCarried == nil {
		return nil
	}
	if evt.Context != nil && isInternalProcessAttestationOp(evt.Context.Operation) {
		return nil
	}
	_, barePath := store.SplitNamespace(evt.Path)
	if !isIdentityCertPath(barePath) {
		return nil
	}
	h.mu.RLock()
	cs := h.cs
	att := h.att
	h.mu.RUnlock()
	if cs == nil || att == nil {
		return nil
	}
	ent, ok := cs.Get(evt.Hash)
	if !ok || ent.Type != types.TypeAttestation {
		return nil
	}
	a, err := types.AttestationDataFromEntity(ent)
	if err != nil || !isIdentityKind(a.Kind()) {
		return nil
	}
	release, err := handler.RetainAhead(store.DurableContent(cs), ent.ContentHash)
	if err != nil {
		return release
	}
	_ = att.KeepEntitledCarried(evt.Context.KeepCarried, evt.Context.WriteBinds, ent.ContentHash, a)
	return release
}

// isIdentityCertPath returns true when the peer-relative path is one of
// the §5.1 identity-cert-bearing paths the sync hook covers:
//
//   - system/identity/internal/cert/{hash_hex}
//   - system/identity/public/cert/{hash_hex}
//   - system/identity/relationships/{contact_hex}/cert/{hash_hex}
//
// Excludes signature siblings (paths under .../signature*).
func isIdentityCertPath(barePath string) bool {
	if !strings.HasPrefix(barePath, "system/identity/") {
		return false
	}
	if strings.Contains(barePath, "/signature") {
		return false
	}
	switch {
	case strings.HasPrefix(barePath, "system/identity/internal/cert/"):
		return true
	case strings.HasPrefix(barePath, "system/identity/public/cert/"):
		return true
	case strings.HasPrefix(barePath, "system/identity/relationships/"):
		return strings.Contains(barePath, "/cert/")
	}
	return false
}

// isInternalProcessAttestationOp identifies operations the hook should
// skip. Two categories:
//
//   - Re-entrant operations the hook itself (or :process_attestation)
//     induced; skipped to prevent validation loops.
//   - Local attestation-creation operations (attestation-create /
//     -supersede / -revoke). Per PR-8.3 / TV-IF-INTERNAL-CERT-READABLE,
//     locally-created identity-certs MUST remain tree-gettable from the
//     local peer; fail-closed unbind at create time would tear down the
//     binding before signatures (which are written separately, after
//     the cert hash is known) have a chance to land. The structural
//     validation in att.Create is sufficient at the create site;
//     signature-graph validation runs explicitly via :process_attestation
//     or implicitly when consumers call IdentityVerifyCert
//     (e.g., :configure's enumerateLiveControllerCerts). Cross-peer
//     arrivals come through different op strings (subscription deliver,
//     continuation advance) and remain fail-closed.
func isInternalProcessAttestationOp(op string) bool {
	switch op {
	case "process_attestation-failed",
		"process_attestation-cache-quorum-publish",
		"process_attestation-issue-cap",
		"process_attestation-revoke-cap",
		"create_attestation-rollback",
		"supersede_attestation-rollback",
		"attestation-create",
		"attestation-supersede",
		"attestation-revoke",
		// PI-5 (Rev 3) controller-events emit op — internal write that
		// MUST NOT trigger re-entrant validation. Events are bound at
		// system/identity/events/... not in cert subtrees, so they
		// wouldn't match isProcessableIdentityCertPath anyway, but list
		// for clarity.
		"controller-event-emit":
		return true
	}
	return false
}

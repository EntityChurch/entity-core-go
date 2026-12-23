package network

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// handleMaintainPeer implements §4.1 maintain-peer: connect if needed, then
// install the reconnect lifecycle continuation graph and the lifecycle
// subscriptions, and return session info.
//
// A failed connect (M2) answers 502 connection_failed and leaves nothing
// behind, unless a relationship already exists (M1) and reconnect is on: then
// the retry is re-armed (backoff continuation re-installed, next delayed
// advance scheduled) and the answer is 200. That is the backoff
// continuation's own re-entry road, and it must not strand the retry loop.
func (h *Handler) handleMaintainPeer(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}
	p := h.boundPeer()
	if p == nil {
		return handler.NewErrorResponse(500, "internal_error", "network handler not bound to a peer")
	}

	// Accept the declared §2.1 input type AND primitive/any: the backoff
	// continuation's re-EXECUTE arrives as primitive/any (continuation
	// params assembly is untyped); shape validation is the decode below.
	if req.Params.Type != types.TypeNetworkMaintainRequest && req.Params.Type != "primitive/any" {
		return handler.NewErrorResponse(400, "invalid_params",
			"maintain-peer params must be "+types.TypeNetworkMaintainRequest+", got "+req.Params.Type)
	}
	params, err := types.MaintainRequestDataFromEntity(req.Params)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_params", "decode maintain-request: "+err.Error())
	}
	if params.PeerID == "" {
		return handler.NewErrorResponse(400, "invalid_params", "maintain-request requires peer_id")
	}
	peerID := crypto.PeerID(params.PeerID)
	if peerID == p.PeerID() {
		return handler.NewErrorResponse(400, "invalid_params", "cannot maintain a relationship with self")
	}
	remoteHash, err := types.ComputePeerIdentityHashFromPeerID(peerID)
	if err != nil {
		return handler.NewErrorResponse(400, "invalid_params",
			"cannot derive identity hash for peer_id (status-path key required): "+err.Error())
	}

	// The dial-only option (go's SDK feature, core/handler's package doc): a
	// kept link is not declared without an open session, because with
	// reconnect on its own retry would dial at once, off the mark. Refused
	// 503 no_open_connection before anything is written: no transport
	// profile, no relationship, no subscription, no continuation, and an
	// existing relationship keeps its own retry (no re-arm). EnsureConnected
	// under the mark finds the open session or dials nothing. With one open,
	// this is the ordinary maintain-peer.
	if refused := dialOnlyRefusal(ctx, hctx, p, peerID, "maintain-peer declares no kept link"); refused != nil {
		return refused, nil
	}

	// Publish the dial address as a transport profile so EnsureConnected
	// (and every later redial) can resolve it.
	if params.Address != "" {
		if err := p.RegisterRemote(peerID, params.Address); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "register address: "+err.Error())
		}
	}

	// 1. Connect if needed (§4.1 step 1). EnsureConnected reuses the pooled
	// binding or dials + handshakes; the establish path writes the §3.13
	// connected status and pool insert starts keepalive (§4.1 steps 2 and 5
	// are ambient in core/peer — the handler adds no second write or loop).
	// The dial runs OUTSIDE the per-peer gate below: concurrent calls coalesce
	// onto one establishment (§10.3 obligation 5) and each answers as its own
	// dial would have (§4.10(i)). Holding the gate across it would turn N
	// waiters into N sequential dials, each its own bound.
	connectErr := p.EnsureConnected(ctx, peerID)

	// M3 (PROPOSAL-CONCURRENT-MAINTAIN-PEER-CALLS-ANSWER-AS-ONE-AT-A-TIME-AND-
	// A-RELATIONSHIP-BEGINS-WHEN-IT-IS-ESTABLISHED): everything from here —
	// deciding whether a relationship exists, the answer, and what is
	// installed — runs one call at a time per peer.
	unlock := h.lockMaintain(peerID)
	defer unlock()

	// M1: a relationship exists once a call has connected AND installed the
	// graph, never because a concurrent first call created an in-memory
	// record before its dial ended (that check-then-act answered 200 to the
	// waiters on a failed first establishment, at all three seats). A graph
	// that survives a restart in the tree is a relationship too (workbench-go
	// row 11): adopt it with a session marked graphInstalled, so no second
	// set of lifecycle subscriptions is created.
	sess := h.getSession(peerID)
	relationship := sess != nil && sess.isGraphInstalled()
	if !relationship && h.hasTreeResidentGraph(hctx.LocationIndex, peerID) {
		relationship = true
		sess, _ = h.getOrCreateSession(peerID, remoteHash, params)
		sess.mu.Lock()
		sess.graphInstalled = true
		sess.mu.Unlock()
	}

	if connectErr != nil {
		if relationship && sess.params.ReconnectEnabled() {
			// M2: re-entry on an existing relationship (the backoff
			// continuation's re-EXECUTE, or a caller's): keep the retry loop
			// alive. Re-install the backoff continuation and schedule the
			// next delayed advance.
			if aerr := h.armBackoffRetry(hctx, sess); aerr != nil {
				h.debugf("maintain-peer %s: re-arm backoff failed: %v", peerID, aerr)
			}
			// 200, not 502. maintain-peer's contract is MAINTAIN, not
			// "connect now": with the retry armed, the operation did what it
			// promises — the relationship is being kept alive, and the peer
			// being unreachable this instant is the condition it exists to
			// handle, not a failure of it. Returning 502 here also made the
			// backoff continuation's own re-EXECUTE look like a failed chain
			// dispatch, which bound a lost marker per retry.
			//
			// 502 is retained below for reconnect:false, where "connect now"
			// IS the whole contract, and for a call with no relationship. No
			// status field on the result: that would rebuild the
			// connected/disconnected mirror §3.13 already owns.
			h.debugf("maintain-peer %s: unreachable, retry armed — 200 (maintain, not connect-now): %v", peerID, connectErr)
			return handler.NewResponse(200, types.TypeNetworkMaintainResult, sess.result())
		}
		if !relationship && sess != nil {
			// A record with no graph (an install that failed after its
			// connect) is not a relationship (M1); a failed connect leaves
			// nothing behind (M2).
			h.dropSession(peerID)
		}
		return handler.NewErrorResponse(502, "connection_failed",
			fmt.Sprintf("connect to %s: %v", peerID, connectErr))
	}

	sess, _ = h.getOrCreateSession(peerID, remoteHash, params)
	sess.mu.Lock()
	// Connected: the failure episode (if any) is over. The tree's copy clears
	// itself — the establish path's `connected` write omits failing_since.
	sess.failingSince = 0
	sess.params = params
	graphNeeded := !sess.graphInstalled
	sess.mu.Unlock()

	// 2–4. Install the continuation graph + lifecycle subscriptions.
	// Continuation re-puts are content-idempotent; subscriptions are created
	// once per relationship: under the gate, graphNeeded's read and its set are
	// one step, so calls that connect together install one set (M3).
	if graphNeeded {
		if params.ReconnectEnabled() {
			if err := h.installReconnectContinuations(hctx, sess); err != nil {
				return handler.NewErrorResponse(500, "storage_error", err.Error())
			}
		}
		if params.ResubscribeEnabled() {
			if err := h.installResubscribeContinuation(hctx, sess); err != nil {
				return handler.NewErrorResponse(500, "storage_error", err.Error())
			}
		}

		var subIDs []string
		if params.ReconnectEnabled() {
			id, err := h.subscribeLifecycle(ctx, remoteHash, onDisconnectPath(peerID))
			if err != nil {
				return handler.NewErrorResponse(500, "internal_error", err.Error())
			}
			subIDs = append(subIDs, id)
		}
		if params.ResubscribeEnabled() {
			id, err := h.subscribeLifecycle(ctx, remoteHash, onReconnectPath(peerID))
			if err != nil {
				return handler.NewErrorResponse(500, "internal_error", err.Error())
			}
			subIDs = append(subIDs, id)
		}
		sess.mu.Lock()
		sess.subscriptionIDs = subIDs
		sess.graphInstalled = true
		sess.mu.Unlock()
	}

	return handler.NewResponse(200, types.TypeNetworkMaintainResult, sess.result())
}

// installReconnectContinuations writes the on-disconnect standing
// continuation (inbox resident — the lifecycle subscription's delivery
// target) and the STANDING backoff continuation (managed-namespace resident
// — advanced only by the handler's delayed self-advance, never via
// system/inbox/*). STANDING per §A6.0, NOT the §4.1-pseudocode one-shot: the
// one-shot loses the re-arm race and dies after ~2 attempts — see
// installBackoffContinuation. Writes are direct handler-authorized tree binds per §11:
// the graph lives in the handler's managed namespaces, authorized by its own
// grant, with dispatch_capability = the handler grant (the F2 pattern).
func (h *Handler) installReconnectContinuations(hctx *handler.HandlerContext, sess *session) error {
	reconnectParams, err := ecf.Encode(map[string]interface{}{
		"peer_id": string(sess.peerID),
		"address": sess.params.Address,
	})
	if err != nil {
		return fmt.Errorf("encode reconnect params: %w", err)
	}

	// Standing on-disconnect trigger (result_field null, remaining null).
	//
	// on_error names the managed-namespace backoff path — the §11 resident
	// the handler advances on its own schedule (armBackoffRetry, below). A
	// reconnect failing against an offline peer is the EXPECTED path through
	// this graph, not an anomaly. Without on_error the failure fell through
	// to a §3.10 lost marker per attempt, which recorded the lifecycle
	// working as if it were breaking, and is what produced the notif-sub-*
	// marker family.
	//
	// What on_error does here, exactly (CONTINUATION 1.33): the reconnect's
	// 502 is a forward step's own failure, so it is delivered to on_error,
	// which re-arms the paced retry (reconnect-failed). That is §3.4's
	// prescription for a retry loop, "give the loop an on_error that re-arms
	// it", and it is why no marker is bound. handleReconnect arms the same
	// timer itself, so an on_error delivery that is lost costs an A.1 marker
	// and never the loop; arming twice replaces one timer at one derived
	// time. on_error never targets the backoff continuation itself: advancing
	// it would redial at once and skip the §2.2 wait.
	//
	// The marker-proposal §5 blanket "MUST NOT route to system/inbox/*" does
	// not bite: backoffPath is the managed namespace, not an inbox resident.
	onDisconnect := types.ContinuationData{
		Target:             HandlerPattern,
		Operation:          "reconnect",
		Resource:           &types.ResourceTarget{Targets: []string{HandlerPattern}},
		Params:             cbor.RawMessage(reconnectParams),
		DispatchCapability: hctx.HandlerGrant.ContentHash,
		OnError: &types.DeliverySpec{
			URI:       peerPath(sess.peerID),
			Operation: "reconnect-failed",
		},
	}
	if err := h.bindContinuation(hctx, onDisconnectPath(sess.peerID), onDisconnect); err != nil {
		return err
	}
	return h.installBackoffContinuation(hctx, sess)
}

// installBackoffContinuation (re-)installs the §4.1 backoff continuation that
// re-EXECUTEs maintain-peer with the session's original request. Content-
// idempotent, so re-installing is free.
//
// STANDING (remaining_executions null), where §4.1's pseudocode shows a
// one-shot re-installed per retry. The one-shot shape cannot survive this
// graph, and the reason is an ordering hazard worth stating plainly:
//
//	advance reads the continuation (remaining 1)
//	  → dispatches maintain-peer
//	      → maintain-peer re-arms, re-installing the one-shot
//	  → advance decrements the remaining it read, and DELETES the path
//
// The re-install lands INSIDE the dispatch and is clobbered by lifecycle
// bookkeeping that runs after the dispatch returns. The retry loop therefore
// dies after ~2 attempts, silently: the path is empty, so the next timer
// advances nothing and reports {advanced:false} with status 200. That
// contradicts the ruling that retry-forever is normative — a peer offline for
// a week and returning is the P2P norm — and it is invisible to the green
// `network` category, whose anchor restarts the peer immediately and so never
// needs a third retry. Verified on the tree: after the stall the backoff path
// holds nothing. Bisected to before this cycle's work; not a regression.
//
// Standing removes the dance entirely. Nothing consumes the continuation, so
// nothing has to race to re-create it. This is coherent because the execution
// count was never Go's pacing authority: the handler's derived timer is
// (scheduleBackoffAdvance), and the continuation is only the dispatch vehicle
// it advances. The one-shot is load-bearing in the spec's design, where
// on_error fires the retry immediately and the count is the only brake.
// Residency is bounded by the session: release-peer deletes the graph.
//
// The underlying defect is in the §4.1 graph, not in Go, so it was routed to
// arch 2026-07-16 (the one-shot backoff clobber) rather than patched over
// here.
func (h *Handler) installBackoffContinuation(hctx *handler.HandlerContext, sess *session) error {
	sess.mu.Lock()
	params := sess.params
	sess.mu.Unlock()
	paramsEnt, err := params.ToEntity()
	if err != nil {
		return fmt.Errorf("encode maintain-request for backoff: %w", err)
	}
	backoff := types.ContinuationData{
		Target:             HandlerPattern,
		Operation:          "maintain-peer",
		Resource:           &types.ResourceTarget{Targets: []string{HandlerPattern}},
		Params:             paramsEnt.Data,
		DispatchCapability: hctx.HandlerGrant.ContentHash,
	}
	return h.bindContinuation(hctx, backoffPath(sess.peerID), backoff)
}

// installResubscribeContinuation writes the standing on-reconnect
// continuation dispatching the internal restore-subscriptions operation
// (§4.1 step 3 / §7).
func (h *Handler) installResubscribeContinuation(hctx *handler.HandlerContext, sess *session) error {
	restoreParams, err := ecf.Encode(map[string]interface{}{
		"peer_id": string(sess.peerID),
	})
	if err != nil {
		return fmt.Errorf("encode restore params: %w", err)
	}
	onReconnect := types.ContinuationData{
		Target:             HandlerPattern,
		Operation:          "restore-subscriptions",
		Resource:           &types.ResourceTarget{Targets: []string{HandlerPattern}},
		Params:             cbor.RawMessage(restoreParams),
		DispatchCapability: hctx.HandlerGrant.ContentHash,
	}
	return h.bindContinuation(hctx, onReconnectPath(sess.peerID), onReconnect)
}

// bindContinuation stores a continuation entity and binds it at path via the
// handler-authorized tree write seam.
//
// The binding begins the record's retention generation, as CONTINUATION's
// install does, with NETWORK's own grant kept under it: the advance arms only
// a record its validating operation stored (binding-admits Am. 1 §4; Am. 7
// §20.1), and here that operation is maintain-peer. Without the generation
// every record below advanced nothing and a dropped peer was never redialled.
func (h *Handler) bindContinuation(hctx *handler.HandlerContext, path string, cont types.ContinuationData) error {
	ent, err := cont.ToEntity()
	if err != nil {
		return fmt.Errorf("build continuation for %s: %w", path, err)
	}
	authority := handler.ContinuationAuthority(ent)
	if authority == "" {
		return fmt.Errorf("continuation for %s names no dispatch_capability", path)
	}
	retention, err := hctx.BeginBoundRetention(path, authority)
	if err != nil {
		return fmt.Errorf("begin retention for %s: %w", path, err)
	}
	defer retention.Abandon()
	if err := hctx.KeepCapability(hctx.HandlerGrant, retention.Effect()); err != nil {
		return fmt.Errorf("keep the handler grant for %s: %w", path, err)
	}
	contHash, err := hctx.Store.Put(ent)
	if err != nil {
		return fmt.Errorf("store continuation for %s: %w", path, err)
	}
	// The record is marked as the one maintain-peer last wrote, so it arms
	// only until it is replaced or consumed (binding-admission §24.1).
	mark, err := hctx.BeginWrittenRecord(path, contHash)
	if err != nil {
		return fmt.Errorf("mark continuation for %s: %w", path, err)
	}
	defer mark.Abandon()
	if _, err := hctx.TreeSet(path, contHash, "maintain-peer"); err != nil {
		return fmt.Errorf("bind continuation at %s: %w", path, err)
	}
	if err := mark.Bound(); err != nil {
		return fmt.Errorf("mark continuation at %s: %w", path, err)
	}
	return retention.Bound()
}

// armBackoffRetry (re-)installs the backoff continuation and schedules its
// delayed advance per the session's §2.2 backoff config.
func (h *Handler) armBackoffRetry(hctx *handler.HandlerContext, sess *session) error {
	if err := h.installBackoffContinuation(hctx, sess); err != nil {
		return err
	}
	h.scheduleBackoffAdvance(sess)
	return nil
}

// abandonRelationship is the terminal §2.2 give-up: an OPTIONAL retry bound
// (max_attempts / max_elapsed_ms) was reached, so the retry loop stops and the
// §3.13 status records WHY.
//
// `disconnected` + reason `retry-exhausted`, NOT a fourth status value: the
// enum is three-state, and giving up is a statement about why the peer is
// disconnected rather than a new way of being disconnected. failing_since is
// preserved — the episode did not end, it was abandoned, and when it started
// is exactly what an operator wants to see next to "we stopped trying".
//
// Only reachable when a caller opted into a bound; the default is retry-forever.
func (h *Handler) abandonRelationship(sess *session, st types.RetryState, failingSince uint64) {
	p := h.boundPeer()
	if p == nil {
		return
	}
	h.debugf("reconnect %s: giving up after %d attempt(s) since failing_since=%d — §2.2 retry bound reached",
		sess.peerID, st.Attempt, failingSince)

	prev, _ := h.readPeerStatus(sess)
	if _, err := protocol.WritePeerStatus(
		p.Store(), p.LocationIndex(), string(p.PeerID()), sess.remoteHash,
		types.PeerStatusData{
			PeerID:       string(sess.peerID),
			Status:       types.PeerStatusDisconnected,
			Reason:       types.PeerStatusReasonRetryExhausted,
			LastError:    prev.LastError,
			LastSeen:     prev.LastSeen,
			FailingSince: failingSince,
		},
	); err != nil {
		h.debugf("reconnect %s: terminal retry-exhausted status write: %v", sess.peerID, err)
	}
}

// scheduleBackoffAdvance starts (or replaces) the session's retry timer: at the
// derived next-attempt time, self-advance the backoff continuation, which
// one-shot re-EXECUTEs maintain-peer. The advance is a self-authored EXECUTE —
// there is no request context alive when the timer fires.
//
// The schedule is DERIVED, not counted (§2.2 / §A4): the next attempt is a pure
// function of (failing_since, cfg, now), so nothing here increments and nothing
// is written per attempt. Opening an episode stamps failing_since once, which is
// what a later restart re-reads.
func (h *Handler) scheduleBackoffAdvance(sess *session) {
	now := uint64(time.Now().UnixMilli())
	st, failingSince := h.retryState(sess, now)
	if failingSince == 0 {
		// No episode on record anywhere: this failure opens one. Stamping it
		// here (rather than counting) is what makes the delay grow across
		// attempts, since every later attempt re-derives from this instant.
		failingSince = now
		sess.mu.Lock()
		sess.failingSince = failingSince
		sess.mu.Unlock()
		st, _ = h.retryState(sess, now)
	}

	// The §2.2 give-up, if the caller opted into one. Derived like the pacing,
	// so nothing had to remember to record that we gave up.
	if st.Exhausted {
		sess.mu.Lock()
		if sess.retryTimer != nil {
			sess.retryTimer.Stop()
			sess.retryTimer = nil
		}
		sess.mu.Unlock()
		h.abandonRelationship(sess, st, failingSince)
		return
	}

	delay := time.Duration(0)
	if st.NextAttemptAt > now {
		delay = time.Duration(st.NextAttemptAt-now) * time.Millisecond
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.retryTimer != nil {
		sess.retryTimer.Stop()
	}
	peerID := sess.peerID
	chainID := sess.chainID
	h.debugf("reconnect %s: %d attempt(s) fired since failing_since=%d, next retry in %s",
		peerID, st.Attempt, failingSince, delay)
	sess.retryTimer = time.AfterFunc(delay, func() {
		// Session may have been released while the timer was pending.
		if h.getSession(peerID) != sess {
			return
		}
		advReq := types.ContinuationAdvanceRequestData{}
		advEnt, err := advReq.ToEntity()
		if err != nil {
			h.debugf("reconnect %s: build advance request: %v", peerID, err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		// Carry the session's maintain chain. The advance re-EXECUTEs
		// maintain-peer, so everything downstream belongs to THIS
		// relationship's lifecycle: seeding it here is what puts the retry
		// loop's markers under the chain_id that maintain-result already
		// hands the caller. Without it the advance generates a fresh chain
		// per retry (step 6) and the markers scatter, unwalkable from the
		// advertised id — which is exactly the state this fixes.
		status, result, err := h.selfExecute(ctx, "system/continuation", "advance", advEnt,
			&types.ResourceTarget{Targets: []string{backoffPath(peerID)}}, chainID)
		if err != nil {
			h.debugf("reconnect %s: backoff advance dispatch: %v", peerID, err)
			return
		}
		if status != 200 {
			h.debugf("reconnect %s: backoff advance returned %d: %s", peerID, status, errorCode(result))
		}
	})
}

// handleReconnect is the internal operation the on-disconnect continuation
// dispatches. The lifecycle subscription fires on EVERY status transition
// (including the establish's own `connected` write), so the operation is
// guarded: already-connected is a 200 no-op.
func (h *Handler) handleReconnect(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}
	p := h.boundPeer()
	if p == nil {
		return handler.NewErrorResponse(500, "internal_error", "network handler not bound to a peer")
	}
	peerID, resp := decodePeerIDParam(req.Params)
	if resp != nil {
		return resp, nil
	}
	// Row 11: recover from the tree-resident graph after a restart rather than
	// 404 into the restored continuation, which would bind a permanent lost
	// marker per peer-status transition.
	sess := h.recoverSession(peerID, hctx.LocationIndex)
	if sess == nil {
		return handler.NewErrorResponse(404, "not_found",
			"no maintain session for peer "+string(peerID))
	}

	if st, ok := h.readPeerStatus(sess); ok && st.Status == types.PeerStatusConnected {
		return reconnectResult("already-connected")
	}

	// Dial-only (as maintain-peer above): a reconnect under the mark dials
	// nothing and arms no retry, which would dial later, off the mark.
	if refused := dialOnlyRefusal(ctx, hctx, p, peerID, "reconnect arms no retry"); refused != nil {
		return refused, nil
	}

	if err := p.EnsureConnected(ctx, peerID); err != nil {
		// Schedule the paced retry, then surface 502. The advancing
		// continuation delivers it to its on_error (reconnect-failed), which
		// re-arms the same timer, so no lost-error marker is bound.
		if sess.params.ReconnectEnabled() {
			if aerr := h.armBackoffRetry(hctx, sess); aerr != nil {
				h.debugf("reconnect %s: arm backoff failed: %v", peerID, aerr)
			}
		}
		return handler.NewErrorResponse(502, "connection_failed",
			fmt.Sprintf("reconnect to %s: %v", peerID, err))
	}
	sess.mu.Lock()
	sess.failingSince = 0
	sess.mu.Unlock()
	return reconnectResult("reconnected")
}

// handleReconnectFailed is the on-disconnect continuation's on_error
// (CONTINUATION 1.33): a failed reconnect is delivered here, and the paced
// retry is re-armed. The peer is named by the delivery's resource,
// system/network/peers/{peer}; the delivery itself carries the failure.
func (h *Handler) handleReconnectFailed(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}
	var peerID crypto.PeerID
	if hctx.Resource != nil {
		for _, t := range hctx.Resource.Targets {
			if id := peerFromPath(t); id != "" {
				peerID = id
			}
		}
	}
	if peerID == "" {
		return handler.NewErrorResponse(400, "invalid_params", "reconnect-failed requires a system/network/peers/{peer} resource")
	}
	sess := h.recoverSession(peerID, hctx.LocationIndex)
	if sess == nil {
		return handler.NewErrorResponse(404, "not_found", "no maintain session for peer "+string(peerID))
	}
	if sess.params.ReconnectEnabled() {
		if err := h.armBackoffRetry(hctx, sess); err != nil {
			return handler.NewErrorResponse(500, "internal_error", "arm backoff: "+err.Error())
		}
	}
	return reconnectResult("rearmed")
}

// handleRestoreSubscriptions is the internal §7.2 operation the on-reconnect
// continuation dispatches. Guarded on connected (the subscription also fires
// on demotion transitions).
//
// Scope (rung 3): the §7.2 first half — re-validate the deliver tokens of
// tree-resident subscriptions whose delivery targets the reconnected peer,
// dropping dead ones (token missing or expired). Surviving subscriptions
// stay registered in the engine's in-memory index (the peer process never
// stopped — only the connection dropped), so they resume delivering with no
// re-registration. The §7.2 second half (re-subscribing on the REMOTE peer)
// requires a local record of outbound subscriptions that no impl keeps yet —
// flagged in docs/validation/spec-issues rather than papered over.
//
// Drop mechanism (convergence pass, tracker #7): a dead subscription is
// removed by a DIRECT handler-authorized tree delete — the §7.2 pseudocode's
// `entity_tree.put(sub_path, null)`, matching entity-core-py. NOT a
// self-authored `unsubscribe`: these subscriptions deliver TO the remote,
// so their `subscriber_identity` is the REMOTE, and the subscription
// handler's unsubscribe is subscriber-gated — a local-peer-authored
// unsubscribe 403s (`not_subscription_owner`). The tree write itself is not
// cap-gated (authorization is at dispatch, not at the write seam), so the
// handler-authorized delete is the correct, spec-sanctioned mechanism.
//
// Engine-index note: unlike entity-core-py, Go's subscription engine has no
// hook that drops the in-memory index when a subscription ENTITY is deleted
// (its OnTreeChange matches watched-resource patterns, not the registry
// path). The index instead self-heals on the next delivery attempt — the
// engine re-reads the deliver token, finds it gone/expired, and
// terminateSubscription clears both index and tree. Bounded staleness, no
// mis-delivery (an invalid-token attempt terminates rather than delivers).
// The immediate-drop hook parity is a convergence-pass follow-up on the
// subscription extension, not the network handler.
func (h *Handler) handleRestoreSubscriptions(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	hctx := req.Context
	if hctx == nil || hctx.Store == nil || hctx.LocationIndex == nil {
		return handler.NewErrorResponse(500, "internal_error", "missing store or location index")
	}
	peerID, resp := decodePeerIDParam(req.Params)
	if resp != nil {
		return resp, nil
	}
	// Row 11: recover from the tree-resident graph after a restart rather than
	// 404 into the restored on-reconnect continuation (the marker-storm source).
	sess := h.recoverSession(peerID, hctx.LocationIndex)
	if sess == nil {
		return handler.NewErrorResponse(404, "not_found",
			"no maintain session for peer "+string(peerID))
	}
	if st, ok := h.readPeerStatus(sess); !ok || st.Status != types.PeerStatusConnected {
		return restoreResult(0, 0, "not-connected")
	}

	retained, dropped := 0, 0
	nowMs := uint64(time.Now().UnixMilli())
	for _, entry := range hctx.LocationIndex.List("system/subscription/") {
		subEnt, ok := hctx.Store.Get(entry.Hash)
		if !ok || subEnt.Type != types.TypeSubscription {
			continue
		}
		sub, err := types.SubscriptionDataFromEntity(subEnt)
		if err != nil {
			continue
		}
		if !deliveryTargetsPeer(sub.DeliverURI, peerID) {
			continue
		}
		tokenEnt, ok := hctx.Store.Get(sub.DeliverToken)
		alive := ok
		if ok {
			if tok, terr := types.CapabilityTokenDataFromEntity(tokenEnt); terr == nil {
				if capability.CapabilityValidity(tok, nowMs, capability.Skew()) == capability.PastEnd { // S-8: one predicate (F ≥ end + S)
					alive = false
				}
			}
		}
		if alive {
			retained++
			continue
		}
		// Token expired or missing during the disconnect — the subscription
		// is dead (§7.2). Direct handler-authorized tree delete (the
		// pseudocode's put(sub_path, null)); NOT a subscriber-gated
		// unsubscribe (would 403 — the subscriber is the remote).
		// A failed unbind is not counted as dropped: it is still bound.
		if _, ok, _, err := hctx.TreeRemove(entry.Path, "restore-subscriptions"); err == nil && ok {
			dropped++
			// The record's proof ends with it (binding-admission §24.1).
			if err := hctx.ReleaseBound(entry.Path); err != nil {
				h.debugf("restore-subscriptions %s: release %s: %v", peerID, entry.Path, err)
			}
		}
	}
	h.debugf("restore-subscriptions %s: %d retained, %d dropped", peerID, retained, dropped)
	return restoreResult(retained, dropped, "restored")
}

// readPeerStatus reads the current §3.13 status entity for the session's peer.
func (h *Handler) readPeerStatus(sess *session) (types.PeerStatusData, bool) {
	p := h.boundPeer()
	if p == nil {
		return types.PeerStatusData{}, false
	}
	return protocol.ReadPeerStatus(p.Store(), p.LocationIndex(), string(p.PeerID()), sess.remoteHash)
}

// deliveryTargetsPeer reports whether a subscription's deliver URI routes to
// the given remote peer (§7.2: "entity://{peer_id}/...").
func deliveryTargetsPeer(deliverURI string, peerID crypto.PeerID) bool {
	return strings.HasPrefix(deliverURI, "entity://"+string(peerID)+"/") ||
		deliverURI == "entity://"+string(peerID)
}

// decodePeerIDParam extracts peer_id from an internal operation's params.
func decodePeerIDParam(params entity.Entity) (crypto.PeerID, *handler.Response) {
	var d struct {
		PeerID string `cbor:"peer_id"`
	}
	if len(params.Data) > 0 {
		if err := ecf.Decode(params.Data, &d); err != nil {
			resp, _ := handler.NewErrorResponse(400, "invalid_params", "decode params: "+err.Error())
			return "", resp
		}
	}
	if d.PeerID == "" {
		resp, _ := handler.NewErrorResponse(400, "invalid_params", "params require peer_id")
		return "", resp
	}
	return crypto.PeerID(d.PeerID), nil
}

func reconnectResult(outcome string) (*handler.Response, error) {
	raw, _ := ecf.Encode(map[string]interface{}{"outcome": outcome})
	ent, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
	return &handler.Response{Status: 200, Result: ent}, nil
}

func restoreResult(retained, dropped int, outcome string) (*handler.Response, error) {
	raw, _ := ecf.Encode(map[string]interface{}{
		"outcome":  outcome,
		"retained": retained,
		"dropped":  dropped,
	})
	ent, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
	return &handler.Response{Status: 200, Result: ent}, nil
}

// dialOnlyRefusal is the dial-only option's answer for an operation whose
// effect is a later dial (go's SDK feature, core/handler's package doc): nil
// when the dispatch is unmarked or a session with peerID is open, else 503
// no_open_connection. Under the mark EnsureConnected establishes nothing; it
// finds the open session or refuses.
func dialOnlyRefusal(ctx context.Context, hctx *handler.HandlerContext, p *peer.Peer, peerID crypto.PeerID, what string) *handler.Response {
	if !hctx.OpenConnectionOnly() && !handler.OpenConnectionOnlyFrom(ctx) {
		return nil
	}
	if err := p.EnsureConnected(handler.ContextOpenConnectionOnly(ctx), peerID); !errors.Is(err, peer.ErrNoOpenConnection) {
		return nil
	}
	resp, _ := handler.NewErrorResponse(503, handler.CodeNoOpenConnection,
		"no session is open with "+string(peerID)+", and under the dial-only option "+what+" without one")
	return resp
}

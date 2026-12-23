package continuation

import "go.entitychurch.org/entity-core-go/core/handler"

// ownCodeContext is CONTINUATION's own code run off a request it does not
// serve: the join sweep (a round another caller's join let expire) and the
// collection of expired chain-error markers. Its writes and removals are
// judged against CONTINUATION's grant and attributed to it (core -C Am. 8 §14;
// binding-admits §23.6, arch -11-o §1.1), never made on the authority of the
// request the sweep happens to ride, and it carries no caller capability and
// none of the request's included, carried signatures or write scope.
//
// It keeps the request's dispatch plumbing, because a fire-partial round
// dispatches: through hctx.Execute, re-rooted at the join's own
// dispatch_capability (§3.5 step 5), with the request's bounds and depth, as
// the reap did before. That dispatch's authority is the record's, never this
// context's.
//
// CONTINUATION's grant is wide today (`*`): it refuses nothing, and that is a
// finding about the grant, not a reason to leave these writes unjudged.
// Narrowing it is a declaration (B-515), with no change here.
func ownCodeContext(hctx *handler.HandlerContext) *handler.HandlerContext {
	own := handler.OwnCodeContext(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID, hctx.LocalIdentityHash, handlerPattern)
	own.CapabilityIndex = hctx.CapabilityIndex
	own.ServeBoundOf = hctx.ServeBoundOf
	own.ConstraintKeysOf = hctx.ConstraintKeysOf
	own.RequestID = hctx.RequestID
	own.Bounds = hctx.Bounds
	own.ChainDepth = hctx.ChainDepth
	own.Execute = hctx.Execute
	own.GoAsync = hctx.GoAsync
	own.AdmitCarried = hctx.AdmitCarried
	own.DeliverTokenGrant = hctx.DeliverTokenGrant
	own.MintDeliverToken = hctx.MintDeliverToken
	return own
}

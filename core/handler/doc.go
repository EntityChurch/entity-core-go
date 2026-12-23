// Package handler defines the Handler interface, handler registry, request
// context, and dispatch logic.
//
// Handlers are registered at path patterns and process EXECUTE requests.
// The registry matches incoming request paths to registered handlers.
// HandlerContext provides the execution environment (storage access,
// capability checking, entity emission).
//
// # The dial-only option
//
// Go's own SDK-layer feature, not a protocol rule. A dispatch made under it
// opens no connection: its remote target is reached over a session already
// open with that target, in either direction (a pooled outbound session, or a
// session the target opened to this peer), that is active, not closed and not
// draining. Otherwise the dispatch is refused 503 no_open_connection and
// nothing is sent: no dial, no live-establishment seam, no store-and-forward,
// and no waiting on an establishment another dispatch started.
//
// The option reaches every sub-dispatch the dispatch causes on this peer, and
// nothing removes it. It is never on the wire: it adds no EXECUTE member and
// changes no byte, and a ctx is never built from the wire, so a peer that
// receives a marked dispatch's request runs it as its own.
//
// Setting it:
//
//   - An SDK caller marks a top-level dispatch's ctx with
//     ContextOpenConnectionOnly and passes that ctx to
//     protocol.Dispatcher.DispatchLocalExecute (or to a peer's RemoteExecute).
//   - A handler adds it to one sub-request with WithOpenConnectionOnly; that
//     sub-request and everything below it are marked, and the handler's other
//     sub-requests are not.
//   - OpenConnectionOnlyFrom reads it from a ctx, and
//     HandlerContext.OpenConnectionOnly from a handler's context.
//
// The refusal is 503 with code CodeNoOpenConnection, answered to the
// in-process caller; core/peer's sentinel is peer.ErrNoOpenConnection. A
// caller above the dispatch boundary — an SDK Execute, a handler's
// sub-dispatch to a remote target — receives the 503 response, not the
// sentinel: errors.Is(err, peer.ErrNoOpenConnection) is false there, so
// classify by the status and code (workbench-go -10-f §5). It is
// go's local code, not one the protocol defines. Nothing was learned about the
// target, so the refusal writes no peer status. A send that fails over a
// session that was open when it was selected is not this refusal: it answers
// the transport's code (CodeConnectionBroken or CodeRecvTimeout), and nothing
// resends it or dials again, marked or not.
//
// What it does not reach: work a marked dispatch leaves behind to run later
// under its own context (a continuation a timer advances, a subscription's
// later delivery). That work is not a sub-dispatch of the marked one. The one
// exception go makes is system/network maintain-peer and reconnect, whose
// whole effect is a later dial: under the mark they declare and arm nothing
// unless a session is already open.
//
// A peer-wide default (every dispatch dial-only unless a caller says
// otherwise) is not provided.
//
// Where it comes from: core 0.8.4.15 (PROPOSAL-POST-0.8.4-O) took
// open_connection_only out of the protocol and left whether a host keeps the
// mode, and its code, to the host. Architecture's backlog item B-505 places
// it among the SDK conventions as one option on an `execute`. Go carries it
// now, ahead of that convention, under the names it had before the removal.
//
// Dependencies: entity, hash, capability, store
package handler

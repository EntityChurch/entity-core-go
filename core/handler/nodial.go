package handler

import "context"

// CodeNoOpenConnection is the code of the dial-only refusal (503). Go's local
// code: the protocol defines no such code since core 0.8.4.15, which left it
// to the host.
const (
	CodeNoOpenConnection = "no_open_connection"
)

// WithOpenConnectionOnly marks one handler-initiated sub-request dial-only: it
// and every sub-dispatch below it open no connection. A handler may add the
// mark; there is no option that removes it. Go's SDK option, never on the
// wire: see the package documentation, "The dial-only option".
func WithOpenConnectionOnly() ExecuteOption {
	return func(o *ExecuteOpts) { o.OpenConnectionOnly = true }
}

// openConnectionOnlyKey carries the dial-only mark on a context.Context, so the
// outbound layer, which receives a ctx and no HandlerContext, reads it before
// it begins a session.
type openConnectionOnlyKey struct{}

// ContextOpenConnectionOnly returns ctx carrying the dial-only mark. Pass it to
// a top-level dispatch (protocol.Dispatcher.DispatchLocalExecute, or a peer's
// RemoteExecute); every sub-dispatch it causes inherits the mark. A ctx is
// never built from the wire, so the mark cannot arrive in one.
func ContextOpenConnectionOnly(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if OpenConnectionOnlyFrom(ctx) {
		return ctx
	}
	return context.WithValue(ctx, openConnectionOnlyKey{}, true)
}

// OpenConnectionOnlyFrom reports whether ctx carries the dial-only mark.
func OpenConnectionOnlyFrom(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(openConnectionOnlyKey{}).(bool)
	return v
}

// OpenConnectionOnly reports whether this execution runs under the dial-only
// mark. The dispatcher sets it where a marked dispatch starts and on every
// sub-request below it, and also puts the mark on the ctx a handler receives;
// it is kept here too so a handler that sub-dispatches under a fresh ctx
// (context.Background()) still passes it on.
func (hctx *HandlerContext) OpenConnectionOnly() bool {
	return hctx != nil && hctx.openConnectionOnly
}

// MarkOpenConnectionOnly puts this execution under the dial-only mark. There is
// no way to clear it.
func (hctx *HandlerContext) MarkOpenConnectionOnly() {
	if hctx != nil {
		hctx.openConnectionOnly = true
	}
}

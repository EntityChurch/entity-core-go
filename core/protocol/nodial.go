package protocol

import (
	"context"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
)

// openOnlyRefusal is the dial-only option read BEFORE this peer's own outbound
// gate (PROPOSAL-SDK-AN-OPEN-ONLY-EXECUTE-… Amendment 2, SDK-OPEN-ONLY-8; KEPT
// §3r.2; arch -11-p §1.2). The gate judges a send. A dispatch under the option
// to a peer this peer holds no open session with can make no send, so there
// is nothing to judge: it was not attempted, 503 no_open_connection, whatever
// the gate would have said. Answering the gate's 403 told a host the remote
// had turned it down when nobody was asked.
//
// nil when the dispatch is not under the option, when this dispatcher cannot
// see sessions (OpenSession unset: no peer, nothing to dial), or when a
// session is open — the gate then judges as always.
func (d *Dispatcher) openOnlyRefusal(ctx context.Context, uri string) *handler.Response {
	if !handler.OpenConnectionOnlyFrom(ctx) || d.OpenSession == nil {
		return nil
	}
	u, err := entity.ParseURI(uri)
	if err != nil || u.PeerID == "" {
		return nil
	}
	if d.OpenSession(ctx, crypto.PeerID(u.PeerID)) {
		return nil
	}
	resp, _ := handler.NewErrorResponse(503, handler.CodeNoOpenConnection,
		"no session is open with "+u.PeerID+", and this dispatch may not begin one (dial-only): not attempted")
	return resp
}

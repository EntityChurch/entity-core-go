package protocol

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// AdmitCarried is carried admission's dispatch (EXTENSION-INBOX v5.10 §3.2a
// step 5): the carried EXECUTE runs as its author's request, verified by §5.2
// verify_request from the address gate on, its own expires_at and once
// included: it is unprotected (core §4.2a), so the structure step requires a
// deadline, the deadline step judges it, and the once step records it. Until
// 2026-11-16 a nil connState skipped all three, so an inner deadline earlier
// than the wrapper's was not judged and a once request ran again when it was
// also deposited (G-16b-2). Only session authorship is skipped — it does not
// apply, because this admission replaces it. A carried
// request never reaches the connect handler: connect is a session's own
// exchange (§4.2a).
func (d *Dispatcher) AdmitCarried(ctx context.Context, env entity.Envelope) (uint, error) {
	if env.Root.Type != types.TypeExecute {
		return 400, fmt.Errorf("carried request root is %s, not %s", env.Root.Type, types.TypeExecute)
	}
	execData, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		return 400, fmt.Errorf("decode carried EXECUTE: %w", err)
	}
	if absoluteURIPathInvalid(execData.URI) {
		msg := fmt.Sprintf("carried EXECUTE uri %s is not a valid absolute path", execData.URI)
		r, _ := handler.NewErrorResponse(400, "invalid_path", msg)
		return d.deliverCarriedRefusal(ctx, env, execData, r, msg)
	}
	if h := extractHandlerPathForConnect(execData.URI); h {
		msg := fmt.Sprintf("a carried EXECUTE cannot target %s", connectPath)
		r, _ := handler.NewErrorResponse(400, "invalid_request", msg)
		return d.deliverCarriedRefusal(ctx, env, execData, r, msg)
	}
	resp, err := d.handleExecute(ctx, env, nil, true)
	if err != nil {
		return 500, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return 500, fmt.Errorf("decode carried EXECUTE_RESPONSE: %w", err)
	}
	// A request that reaches its handler names deliver_to, so it is answered
	// 202 and its result goes there asynchronously. Anything at or above 400
	// here is a step of verify_request refusing it, before the handler.
	if rd.Status >= 400 {
		var errEnt entity.Entity
		if derr := ecf.Decode(rd.Result, &errEnt); derr != nil {
			return rd.Status, fmt.Errorf("decode carried refusal: %w", derr)
		}
		return rd.Status, d.deliverRefusal(ctx, env, execData, rd.Status, errEnt)
	}
	return rd.Status, nil
}

// deliverCarriedRefusal delivers r, an error a step of verify_request refuses
// a carried EXECUTE with (deliverRefusal), and reports it.
func (d *Dispatcher) deliverCarriedRefusal(ctx context.Context, env entity.Envelope, execData types.ExecuteData, r *handler.Response, msg string) (uint, error) {
	if err := d.deliverRefusal(ctx, env, execData, r.Status, r.Result); err != nil {
		return r.Status, fmt.Errorf("%s: %w", msg, err)
	}
	return r.Status, fmt.Errorf("%s", msg)
}

// deliverRefusal is EXTENSION-INBOX 5.13 §3.2a step 5: a refusal is a
// response, so a step of verify_request that refuses a carried EXECUTE is
// delivered once, by its deliver_to, as a system/inbox/delivery whose status is
// the refusal's and whose result is its system/protocol/error. "Once" is the
// admission record's: inbox step 3 refuses the same carried entity again before
// it reaches here. Until 2026-11-16 go dropped it (G-16d-2), so the author
// could not tell refused from lost. Core 0.8.3.33 §4.2a: the author receives a
// carried request's response "by deliver_to". The delivery runs under the
// EXECUTE's own deliver_token, never the depositor's authority; one that is
// absent cannot be authorized and is reported, not sent another way.
func (d *Dispatcher) deliverRefusal(ctx context.Context, env entity.Envelope, execData types.ExecuteData, status uint, errEnt entity.Entity) error {
	if execData.DeliverTo == nil {
		return nil // inbox step 1 refuses a carried EXECUTE with no deliver_to
	}
	tok, ok := env.FindIncluded(execData.DeliverToken)
	if execData.DeliverToken.IsZero() || !ok {
		return fmt.Errorf("carried refusal %d not delivered to %s: the EXECUTE carries no deliver_token to deliver it under", status, execData.DeliverTo.URI)
	}
	return d.deliverToInbox(ctx, execData, &handler.Response{Status: status, Result: errEnt}, tok, env.Included)
}

// extractHandlerPathForConnect reports whether a handler uri addresses the
// connect handler or anything under it.
func extractHandlerPathForConnect(uri string) bool {
	p := entity.ExtractHandlerPath(uri)
	return p == connectPath || (len(p) > len(connectPath) && p[:len(connectPath)+1] == connectPath+"/")
}

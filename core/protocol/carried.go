package protocol

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// AdmitCarried is carried admission's dispatch (EXTENSION-INBOX v5.10 §3.2a
// step 5): the carried EXECUTE runs as its author's request, verified by §5.2
// verify_request from the address gate on. Only session authorship is
// skipped — it does not apply, because this admission replaces it. A carried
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
		return 400, fmt.Errorf("carried EXECUTE uri %s is not a valid absolute path", execData.URI)
	}
	if h := extractHandlerPathForConnect(execData.URI); h {
		return 400, fmt.Errorf("a carried EXECUTE cannot target %s", connectPath)
	}
	resp, err := d.handleExecute(ctx, env, nil)
	if err != nil {
		return 500, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return 500, fmt.Errorf("decode carried EXECUTE_RESPONSE: %w", err)
	}
	return rd.Status, nil
}

// extractHandlerPathForConnect reports whether a handler uri addresses the
// connect handler or anything under it.
func extractHandlerPathForConnect(uri string) bool {
	p := entity.ExtractHandlerPath(uri)
	return p == connectPath || (len(p) > len(connectPath) && p[:len(connectPath)+1] == connectPath+"/")
}

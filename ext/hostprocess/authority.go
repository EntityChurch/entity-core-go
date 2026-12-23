package hostprocess

import (
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
)

// allowances is what a grant entry admits beyond its scope (Am. 2 13.3, Am. 5
// 16.4): expanding, and absent means the most restricted mode.
type allowances struct {
	Programs []string `cbor:"programs,omitempty"`
	Terminal bool     `cbor:"terminal,omitempty"`
}

// admits reports whether program is one the entry admits: `"*"` admits any
// program, and any other entry is the exact string the request's program
// carries, with no path resolution (Am. 5 16.4). An entry naming no program
// starts none.
func (a allowances) admits(program string) bool {
	for _, p := range a.Programs {
		if p == "*" || p == program {
			return true
		}
	}
	return false
}

// authorizing is the allowances of the entry the core admitted the request
// by: the first entry of the presented capability's grants that passed
// check_permission (core §5.2), which dispatch hands the handler as
// MatchingGrant. The bridge adds no admission rule (Am. 5 16.2); it applies
// that entry's terms.
//
// The peer's own act passes no check (core §6.8 row 3) and holds no entry, so
// it has no allowances: it starts no program and binds no terminal, and it
// reaches input, resize and signal as the core admits it. Allowances that do
// not decode are read as absent, the most restricted mode (core §3.6), never
// as a wider one.
func authorizing(hctx *handler.HandlerContext) allowances {
	var a allowances
	if hctx.MatchingGrant == nil || len(hctx.MatchingGrant.Allowances) == 0 {
		return a
	}
	if err := ecf.Decode(hctx.MatchingGrant.Allowances, &a); err != nil {
		return allowances{}
	}
	return a
}

// startTarget is Am. 5 16.2's resource rule for run and spawn: exactly one
// target, host/process/, the namespace with its slash, in this peer's frame.
// Absent, or any other path, is 400 invalid_request.
func startTarget(hctx *handler.HandlerContext, op string) *handler.Response {
	eff := hctx.EffectiveTargets()
	want := "/" + string(hctx.LocalPeerID) + "/" + HandlerPattern + "/"
	if len(eff) != 1 || capability.Canonicalize(eff[0], hctx.LocalPeerID) != want {
		return refusal(400, "invalid_request", "host/process: "+op+"'s resource is host/process/, the namespace with its slash (Am. 5 16.2)")
	}
	return nil
}

func refusal(status uint, code, msg string) *handler.Response {
	resp, err := handler.NewErrorResponse(status, code, msg)
	if err != nil {
		return &handler.Response{Status: status}
	}
	return resp
}

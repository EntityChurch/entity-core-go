package hostprocess

import (
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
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

// readAllowances is one entry's allowances, read key by key. A value that
// does not decode is absent for that key only, the most restricted mode
// (core §3.6), and the entry's other allowances stand (core -P DRAFT 4
// Am. 1, §1a's last sentence; P-11): an unreadable terminal refuses a
// terminal and still starts the programs the entry names. Allowances that
// are not a map are absent in every key.
func readAllowances(g types.GrantEntry) allowances {
	var a allowances
	if len(g.Allowances) == 0 {
		return a
	}
	var m map[string]cbor.RawMessage
	if err := cbor.Unmarshal(g.Allowances, &m); err != nil {
		return allowances{}
	}
	if v, ok := m["programs"]; ok {
		var programs []string
		if err := ecf.Decode(v, &programs); err == nil {
			a.Programs = programs
		}
	}
	if v, ok := m["terminal"]; ok {
		var terminal bool
		if err := ecf.Decode(v, &terminal); err == nil {
			a.Terminal = terminal
		}
	}
	return a
}

// authorizing is the allowances of the entry that authorizes a run or spawn
// (Am. 7 18.1; core §5.2 as -P DRAFT 3 amends it): the first entry that
// passed check_permission and admits what the request asks for, the program
// it names and, when it carries one, a terminal. Both terms refuse; none
// narrows. ok false is the refusal, and the answer is the first passing
// entry's: 403 capability_denied.
//
// An earlier entry that passes and starts no program never hides a later one
// that starts it (-P P-1, P-2), and a holder admits what it may delegate
// (P-9, §5.6 covers a child entry by one parent entry).
//
// The peer's own act passes no check (core §6.8 row 3) and holds no entry,
// so it has no allowances: it starts no program and binds no terminal, and it
// reaches input, resize and signal as the core admits it.
func authorizing(hctx *handler.HandlerContext, program string, terminal bool) (allowances, bool) {
	e, ok := capability.AuthorizingEntry(hctx.Passing(), func(g types.GrantEntry) bool {
		a := readAllowances(g)
		return a.admits(program) && (!terminal || a.Terminal)
	}, nil)
	if !ok {
		return allowances{}, false
	}
	return readAllowances(e), true
}

// firstPassing is the first entry check_permission passed, whose answer a
// refusal gives (-P DRAFT 3 §1); the zero entry when none did.
func firstPassing(hctx *handler.HandlerContext) types.GrantEntry {
	if p := hctx.Passing(); len(p) > 0 {
		return p[0]
	}
	return types.GrantEntry{}
}

// startTarget is Am. 7 18.2's resource rule for run and spawn: exactly one
// target, a prefix in this peer's frame, host/process/ or a path under it
// ending in "/", every segment non-empty. Anything else is 400
// invalid_request. A prefix that is, or lies under, a record's path is 400
// invalid_request too (PROC-23, Am. 8 19.2): the record's output subtree
// would hold the processes started under it. Returns the prefix, relative to
// host/process/: "" or "a/", "a/b/", ….
func (h *Handler) startTarget(hctx *handler.HandlerContext, op string) (string, *handler.Response) {
	eff := hctx.EffectiveTargets()
	ns := "/" + string(hctx.LocalPeerID) + "/" + HandlerPattern + "/"
	bad := refusal(400, "invalid_request", "host/process: "+op+"'s resource is a prefix: host/process/, or a path under it ending in / (Am. 7 18.2)")
	if len(eff) != 1 {
		return "", bad
	}
	c := capability.Canonicalize(eff[0], hctx.LocalPeerID)
	if !strings.HasPrefix(c, ns) || !strings.HasSuffix(c, "/") {
		return "", bad
	}
	prefix := strings.TrimPrefix(c, ns)
	if strings.Contains(prefix, "//") || strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "*") {
		return "", bad
	}
	segs := strings.Split(strings.TrimSuffix(prefix, "/"), "/")
	for i := range segs {
		if prefix == "" {
			break
		}
		if _, ok := h.readRecord(strings.Join(segs[:i+1], "/")); ok {
			return "", refusal(400, "invalid_request", "host/process: "+op+"'s prefix is, or lies under, a process record's path (Am. 8 19.2)")
		}
	}
	return prefix, nil
}

func refusal(status uint, code, msg string) *handler.Response {
	resp, err := handler.NewErrorResponse(status, code, msg)
	if err != nil {
		return &handler.Response{Status: status}
	}
	return resp
}

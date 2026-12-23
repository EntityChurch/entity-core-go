package hostprocess

import (
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Operations is every operation the bridge serves, in the order a grant
// names them.
var Operations = []string{"run", "spawn", "input", "resize", "signal"}

// OwnerGrant is one `-host-process-grant <PEER_ID>=<PROGRAM>[,<PROGRAM>…][:terminal]`:
// the owner's grant of this bridge to one peer, the form rust's
// `--host-process-grant` takes (rust -13-j; cmd/entity-peer bridges.rs).
type OwnerGrant struct {
	Grantee  crypto.PeerID
	Programs []string
	Terminal bool
}

// ParseOwnerGrant reads one -host-process-grant value. The flag grants one
// peer, so the grantee is a peer id; `default` and `self` are refused (a peer
// that wants every connection to start programs writes that grant itself). A
// program is named by absolute path (§4.3: run directly, so a relative name
// would admit whatever PATH resolves), or is `*`, any program (Am. 5 16.4).
func ParseOwnerGrant(spec string) (OwnerGrant, error) {
	const usage = "expected <PEER_ID>=<PROGRAM>[,<PROGRAM>…][:terminal]"
	grantee, rest, ok := strings.Cut(spec, "=")
	if !ok {
		return OwnerGrant{}, fmt.Errorf("-host-process-grant %q: %s", spec, usage)
	}
	if !crypto.IsCanonicalPeerID(crypto.PeerID(grantee)) {
		return OwnerGrant{}, fmt.Errorf("-host-process-grant %q: %q is not a peer id (a grant to start programs names one peer; default and self are refused)", spec, grantee)
	}
	terminal := false
	if i := strings.LastIndex(rest, ":"); i >= 0 && rest[i+1:] == "terminal" {
		rest, terminal = rest[:i], true
	}
	programs := strings.Split(rest, ",")
	for _, p := range programs {
		if p != "*" && !strings.HasPrefix(p, "/") {
			return OwnerGrant{}, fmt.Errorf("-host-process-grant %q: %q is not an absolute path (%s)", spec, p, usage)
		}
	}
	return OwnerGrant{Grantee: crypto.PeerID(grantee), Programs: programs, Terminal: terminal}, nil
}

// Entries is the grant this peer gives g's grantee: one entry naming this
// bridge, every operation, over host/process/* in this peer's own frame (a
// root this peer mints), with 16.4's allowances on that same entry. It
// reaches every process on this peer (Am. 5 16.3) and covers run's and
// spawn's resource, host/process/ (16.2, core §5.4).
//
// :terminal adds the read of the grantee's OWN terminals, never everyone's
// (Am. 8 19.4's first worked grant; arch -14-j §5): get and subscribe over
// host/process/{grantee}/* and host/process-output/{grantee}/*, so a terminal
// it starts under the prefix that is its peer id is one it can watch. One
// entry per handler, never 19.4's one entry naming both: the handshake mint
// keeps an entry only when a single advertised entry covers it, and this peer
// advertises one per handler, so a two-handler entry reaches the grantee as
// nothing (TestAdvertisementFilterDropsAnEntryNamingTwoHandlers). The same
// entries as rust's flag (rust -15-c R-15c-2), so the flag is one flag.
func (g OwnerGrant) Entries() ([]types.GrantEntry, error) {
	raw, err := ecf.Encode(allowances{Programs: g.Programs, Terminal: g.Terminal})
	if err != nil {
		return nil, err
	}
	entries := []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{HandlerPattern}},
		Resources:  types.CapabilityScope{Include: []string{HandlerPattern + "/*"}},
		Operations: types.CapabilityScope{Include: append([]string(nil), Operations...)},
		Allowances: raw,
	}}
	if g.Terminal {
		own := []string{
			HandlerPattern + "/" + string(g.Grantee) + "/*",
			OutputPattern + "/" + string(g.Grantee) + "/*",
		}
		for _, read := range [][2]string{{"system/tree", "get"}, {"system/subscription", "subscribe"}} {
			entries = append(entries, types.GrantEntry{
				Handlers:   types.CapabilityScope{Include: []string{read[0]}},
				Resources:  types.CapabilityScope{Include: append([]string(nil), own...)},
				Operations: types.CapabilityScope{Include: []string{read[1]}},
			})
		}
	}
	return entries, nil
}

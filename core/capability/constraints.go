package capability

import (
	"sort"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/types"
)

// UndeclaredConstraintKey returns the first key (in sorted order) of a grant
// entry's raw `constraints` map that is not in declared, or "" when every key
// is declared. Constraints that are present but are not a readable map return
// a placeholder key, so the entry is unreadable (present-but-unreadable fails
// closed).
//
// Core rev 4 S-13: `constraints` is a restriction-bearing container — every key
// in it restricts — so the rule is keyed on the container, never on whether a
// field "looks like" a narrowing.
func UndeclaredConstraintKey(constraints cbor.RawMessage, declared []string) string {
	if len(constraints) == 0 {
		return ""
	}
	var m map[string]cbor.RawMessage
	if err := cbor.Unmarshal(constraints, &m); err != nil {
		return "<unreadable constraints>"
	}
	known := make(map[string]bool, len(declared))
	for _, k := range declared {
		known[k] = true
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !known[k] {
			return k
		}
	}
	return ""
}

// UnderstoodConstraintValues reports whether understood accepts the value of
// every key in a grant entry's raw `constraints` (core rev 6 S-13, fail-closed
// all the way down). A nil understood accepts everything; unreadable
// constraints are refused.
func UnderstoodConstraintValues(constraints cbor.RawMessage, understood func(string, cbor.RawMessage) bool) bool {
	if understood == nil || len(constraints) == 0 {
		return true
	}
	var m map[string]cbor.RawMessage
	if err := cbor.Unmarshal(constraints, &m); err != nil {
		return false
	}
	for k, v := range m {
		if !understood(k, v) {
			return false
		}
	}
	return true
}

// SeamsPrefix is the conformance surface (GUIDE-CONFORMANCE §7a; core
// post-0.8.3.25 rev 7 R-3, restated rev 10): system/validate/*. A seam moves
// this peer's clock or aims an outbound dial, so it is reached only by a
// capability covering it, which neither the floor nor the `default` entry may
// (RootNamesSeams).
const SeamsPrefix = "system/validate/"

// RootNamesSeams reports whether root — a chain's root link — grants the
// conformance surface by name: an entry whose handler scope has an include
// under SeamsPrefix (core rev 10 §7, go's reading, routed to arch). A
// wildcard reaches every handler, so a floor or `default` entry of `*` — the
// open-access posture — would otherwise cover the seams; naming them is the
// operator's act, and neither the floor nor `default` does it. Checked at the
// root, because a child is a subset of its parent and so may name what a
// wildcard parent covers. It reads the token alone: no policy lookup, and
// nothing a delegator must copy down the chain.
func RootNamesSeams(root types.CapabilityTokenData) bool {
	for _, g := range root.Grants {
		for _, p := range g.Handlers.Include {
			if strings.HasPrefix(p, SeamsPrefix) {
				return true
			}
		}
	}
	return false
}

// WithoutSeamNames returns grants with every handler include under SeamsPrefix
// removed, and an entry left with no include dropped — the floor's and the
// `default` entry's grants as a handshake mints them (core rev 10 §7). It
// narrows include lists and adds no exclude, so nothing changes for a
// delegator, and a grant set that names no seam is returned as it was.
func WithoutSeamNames(grants []types.GrantEntry) []types.GrantEntry {
	names := false
	for _, g := range grants {
		for _, p := range g.Handlers.Include {
			names = names || strings.HasPrefix(p, SeamsPrefix)
		}
	}
	if !names {
		return grants
	}
	out := make([]types.GrantEntry, 0, len(grants))
	for _, g := range grants {
		var inc []string
		for _, p := range g.Handlers.Include {
			if !strings.HasPrefix(p, SeamsPrefix) {
				inc = append(inc, p)
			}
		}
		if len(inc) == 0 {
			continue
		}
		g.Handlers.Include = inc
		out = append(out, g)
	}
	return out
}

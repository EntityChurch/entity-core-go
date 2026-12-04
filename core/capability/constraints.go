package capability

import (
	"sort"

	"github.com/fxamacker/cbor/v2"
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
// post-0.8.3.25 rev 7 R-3): system/validate/*. A seam moves this peer's clock
// or aims an outbound dial, so the dispatcher admits a call under it only on
// a chain rooted at a party the operator chose — never on the floor's or the
// `default` entry's authority alone.
const SeamsPrefix = "system/validate/"

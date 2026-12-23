package capability

import "go.entitychurch.org/entity-core-go/core/types"

// AuthorizingEntry is core §5.2's authorizing entry as post-0.8.4 -P DRAFT 3
// amends it: a grant grants what each of its entries grants.
//
// passing is the entries check_permission passed, in the capability's order
// (ScopePassingGrantsForHandler). The handler supplies what only it can judge:
//
//   - admits: the entry's allowances and constraints admit everything the
//     request asks for, each unnamed term asking the handler's default.
//   - admitsUnnarrowed: the entry admits everything except the terms the
//     handler narrows by (a limit it clamps, results it filters). nil when
//     the handler narrows by no term, so an access no entry admits is
//     refused.
//
// The result is the first entry that admits the access; when none does, the
// first that admits everything but its narrowing terms, whose terms then
// narrow it (order decides which, -P P-8). ok false is a refusal, and the
// handler answers with what passing[0] would refuse it for. The entry
// returned is always one of passing: a bound the access is also evaluated
// under carries no terms.
//
// Selection only. Terms are never merged across entries (-P §0 item 4): the
// handler applies the returned entry's terms, whole.
func AuthorizingEntry(passing []types.GrantEntry, admits, admitsUnnarrowed func(types.GrantEntry) bool) (types.GrantEntry, bool) {
	for _, e := range passing {
		if admits(e) {
			return e, true
		}
	}
	if admitsUnnarrowed != nil {
		for _, e := range passing {
			if admitsUnnarrowed(e) {
				return e, true
			}
		}
	}
	return types.GrantEntry{}, false
}

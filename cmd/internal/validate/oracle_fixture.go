package validate

import (
	"errors"
	"fmt"
)

// errOracleFixture marks the oracle failing to build its own input: a grind
// that did not reach the order it needs, a construction that ran out of
// nonces. That says nothing about the peer, so a probe reports it as
// unmeasured (fixtureOutcome), never as the peer's FAIL. Every such error
// wraps this sentinel; TestOracleFixtureErrorsWrapTheSentinel
// (cmd/internal/hygiene) refuses one that does not.
var errOracleFixture = errors.New("oracle fixture")

// fixtureOutcome is the outcome for err: unmeasured when the oracle could not
// build its fixture, the peer's FAIL otherwise.
func fixtureOutcome(row string, err error) CheckOutcome {
	if errors.Is(err, errOracleFixture) {
		return SkipCheck(fmt.Sprintf("%s: unmeasured — %v; the peer is not scored", row, err))
	}
	return FailCheck(err.Error())
}

package validate

import "testing"

// Two self-chain mints in the same millisecond must not share a created_at, or
// their links are byte-identical and one row's revocation leaks into the next
// (keystone ROUTING-2026-10-11-b §2). Same now, then an earlier now, must still
// strictly increase.
func TestSelfChainCreatedAtIsStrictlyIncreasing(t *testing.T) {
	now := uint64(10_000_000)
	a := nextSelfChainCreatedAt(now)
	b := nextSelfChainCreatedAt(now)
	c := nextSelfChainCreatedAt(now - 5)
	d := nextSelfChainCreatedAt(now + 1)
	if !(a < b && b < c && c < d) {
		t.Fatalf("created_at not strictly increasing: %d %d %d %d", a, b, c, d)
	}
}

package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// TestOverlap_RootWildcard is core -M §8 Amendment 1 (`after_peer("/*")` is
// `*`), check CORE-OVERLAP-ROOT-WILDCARD. "/*" is one segment and a pattern:
// every path of every peer. Read as "" after the peer, it overlapped nothing,
// and a grant including "/*" and excluding "/*/secret/*" admitted the target
// "/*" over the excluded subtree with no caller exclude.
func TestOverlap_RootWildcard(t *testing.T) {
	pid := testPeerID
	grant := types.CapabilityScope{Include: []string{"/*"}, Exclude: []string{"/*/secret/*"}}

	if !PatternsOverlap("/*", "/*/secret/*") || !PatternsOverlap("/*/secret/*", "/*") {
		t.Error(`PatternsOverlap("/*", "/*/secret/*") must be true in both orders`)
	}
	if CheckResourceScope(&types.ResourceTarget{Targets: []string{"/*"}}, grant, pid, pid) {
		t.Error("target /* spans the grant's exclude /*/secret/* with no caller exclude, and was ADMITTED")
	}
	ok := CheckResourceScope(&types.ResourceTarget{Targets: []string{"/*"}, Exclude: []string{"/*/secret/*"}}, grant, pid, pid)
	if !ok {
		t.Error("control: target /* with caller exclude /*/secret/* must be admitted")
	}
}

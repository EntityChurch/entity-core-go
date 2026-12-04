package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
)

// TestNoAuthority_RevisionAdmitsNothingWithNoPrincipal: core -C Amendment 1
// at REVISION's admission readers. principalMayGet and localReadable read a
// zero capability as "may read everything" until 2026-11-21 (arch -21-r
// §1.1). Unmarked they read nothing; only the peer's own act reads all.
func TestNoAuthority_RevisionAdmitsNothingWithNoPrincipal(t *testing.T) {
	unmarked := &handler.HandlerContext{}
	if principalMayGet(unmarked, "app/x") {
		t.Error("principalMayGet: no principal, not the peer's own act, must read nothing")
	}
	if localReadable(unmarked, "app/", PrefixHash("app/")).all {
		t.Error("localReadable: no principal must not read every node")
	}
	if newPathReader(unmarked, "app/").all {
		t.Error("newPathReader: no principal must not read every path")
	}
	own := &handler.HandlerContext{Origin: handler.OriginPeer}
	if !principalMayGet(own, "app/x") || !localReadable(own, "app/", PrefixHash("app/")).all || !newPathReader(own, "app/").all {
		t.Error("the peer's own act reads everything")
	}
}

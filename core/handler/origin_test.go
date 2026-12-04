package handler

import "testing"

// TestNoAuthority_AZeroCapabilityPassesOnlyAsThePeersOwnAct: core -C
// Amendment 1. A dispatch with no capability is the peer's own act only when
// its origin says so; unmarked, both caller checks refuse. Before 2026-11-21
// both returned nil on any zero capability (arch -21-r §1.1).
func TestNoAuthority_AZeroCapabilityPassesOnlyAsThePeersOwnAct(t *testing.T) {
	unmarked := &HandlerContext{HandlerPattern: "system/tree"}
	if !unmarked.NoAuthority() || unmarked.PeerOwnAct() {
		t.Fatal("an unmarked zero-capability context must have no authority")
	}
	if r := unmarked.CheckCallerPath("get", "app/x"); r == nil || r.Status != 403 {
		t.Fatalf("CheckCallerPath, no principal and not the peer's own act: got %+v, want 403", r)
	}
	if r := unmarked.CheckPathCapability("get", "app/x"); r == nil || r.Status != 403 {
		t.Fatalf("CheckPathCapability, no principal and not the peer's own act: got %+v, want 403", r)
	}

	own := &HandlerContext{Origin: OriginPeer, HandlerPattern: "system/tree"}
	if !own.PeerOwnAct() || own.NoAuthority() {
		t.Fatal("a marked zero-capability context is the peer's own act")
	}
	if r := own.CheckCallerPath("get", "app/x"); r != nil {
		t.Fatalf("CheckCallerPath on the peer's own act: got %+v, want nil", r)
	}
	if r := own.CheckPathCapability("get", "app/x"); r != nil {
		t.Fatalf("CheckPathCapability on the peer's own act: got %+v, want nil", r)
	}
}

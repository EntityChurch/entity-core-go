package handler

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
)

// TestLevel2RefusesAnUndecodablePrincipal: a principal capability that is
// present but is not a system/capability/token refuses both Level 2 path
// checks. Both returned nil (allow) on a decode failure until 2026-11-12, so a
// handler that set the propagated principal to any other entity before
// sub-dispatching switched its callee's Level 2 check off.
func TestLevel2RefusesAnUndecodablePrincipal(t *testing.T) {
	notACap, err := entity.NewEntity("system/text", []byte{0x63, 'a', 'b', 'c'})
	if err != nil {
		t.Fatalf("build entity: %v", err)
	}
	ctx := &HandlerContext{
		LocalPeerID:      rsTestPeer,
		HandlerPattern:   "system/tree",
		CallerCapability: notACap,
	}
	for name, check := range map[string]func(string, string) *Response{
		"CheckPathCapability": ctx.CheckPathCapability,
		"CheckCallerPath":     ctx.CheckCallerPath,
	} {
		resp := check("get", "/"+string(rsTestPeer)+"/served/x")
		if resp == nil || resp.Status != 403 {
			t.Errorf("%s: an undecodable principal must refuse 403, got %+v", name, resp)
		}
	}
}

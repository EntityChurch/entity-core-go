package follow

import (
	"os"
	"sync"
	"testing"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/peer"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Probe for arch -13-n G-13n-3, candidate 1: does REVISION pull run with
// remote = this peer, from one prefix to another? Gated: LINK_PROBE=1.
func TestLinkProbe_PullFromSelf(t *testing.T) {
	if os.Getenv("LINK_PROBE") == "" {
		t.Skip("set LINK_PROBE=1 to run")
	}
	var events []handler.DispatchEvent
	var mu sync.Mutex
	m := newMeshPeer(t, "self", peer.WithDispatchHook("probe", func(e handler.DispatchEvent) {
		if e.Phase == handler.DispatchExit {
			mu.Lock()
			events = append(events, e)
			mu.Unlock()
		}
	}))
	local := "/" + string(m.p.PeerID()) + "/"
	var err error
	m.admin, m.adminSig, err = mintRoot(m.p, m.p.Identity().ContentHash, []types.GrantEntry{
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{local + "files/*"}},
			Operations: types.CapabilityScope{Include: []string{"get", "put"}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
			Resources:  types.CapabilityScope{Include: []string{local + "files/*"}},
			Operations: types.CapabilityScope{Include: []string{"config", "status", "pull"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	m.autoVersion(t) // files/f1/
	on := true
	cfg, _ := types.RevisionConfigParamsData{Name: "copy", Action: "set",
		Config: &types.RevisionConfigData{Prefix: "files/f2/", AutoVersion: &on}}.ToEntity()
	if st, res := m.exec(t, "system/revision", "config", cfg, &types.ResourceTarget{Targets: []string{"files/f2/"}}); st != 200 {
		t.Fatalf("config f2: %d %s", st, errorCode(res))
	}
	a, b := file("alpha"), file("beta")
	m.put(t, "a.txt", &a)
	m.put(t, "b.txt", &b)
	params, _ := types.RevisionPullParamsData{Prefix: "files/f2/", RemotePrefix: "files/f1/", Remote: string(m.p.PeerID()),
		Strategy: "keep-both", DeletionResolution: "preserve-on-conflict"}.ToEntity()
	st, res := m.exec(t, "system/revision", "pull", params, &types.ResourceTarget{Targets: []string{"files/f2/"}})
	var ed types.ErrorData
	_ = ecf.Decode(res, &ed)
	t.Logf("pull from self answered %d %s: %s (remote %v %s)", st, ed.Code, ed.Message, ed.RemoteStatus, ed.RemoteCode)
	mu.Lock()
	for _, e := range events {
		if e.ResponseStatus >= 400 {
			msg := ""
			if r, ok := m.cs.Get(e.ResponseHash); ok {
				msg = r.Type
				if ed, err := types.ErrorDataFromEntity(r); err == nil {
					msg = ed.Code + ": " + ed.Message
				} else if rd, err := types.ExecuteResponseDataFromEntity(r); err == nil {
					var inner entity.Entity
					_ = ecf.Decode(rd.Result, &inner)
					if ed, err := types.ErrorDataFromEntity(inner); err == nil {
						msg = ed.Code + ": " + ed.Message
					}
				}
			}
			_, have := m.cs.Get(e.ResponseHash)
			t.Logf("dispatch %s %s → %d %q (response held %v)", e.TargetURI, e.Operation, e.ResponseStatus, msg, have)
		}
	}
	mu.Unlock()
	for _, e := range m.li.List(local + "files/f2/") {
		t.Logf("f2 holds %s = %s", e.Path, e.Hash)
	}
}

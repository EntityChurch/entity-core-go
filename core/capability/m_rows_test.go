package capability

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// TestMRows is core -M DRAFT 2 §5, row by row, at CheckResourceScope, so the
// rows can be exchanged with another seat by id. M-e (the reach through
// SUBSCRIPTION) is TestHoleM_SubscribeIncludePayload_* in ext/subscription.
func TestMRows(t *testing.T) {
	pid := testPeerID
	P := string(pid)
	Q := "2K7cag36k7QtEtCaD7Ra5haWoJgUrzbAwebxtU2P9CyWa2" // a peer other than P
	if Q == P {
		t.Fatal("rig: Q must differ from P")
	}
	sc := func(inc, exc string) types.CapabilityScope {
		return types.CapabilityScope{Include: []string{inc}, Exclude: []string{exc}}
	}
	rows := []struct {
		id         string
		grant      types.CapabilityScope
		target     string
		callerExcl string
		admit      bool
	}{
		{"M-a", sc("/*/*", "/*/secret/*"), "/" + P + "/secret/*", "", false},
		{"M-b", sc("/*/*", "/"+P+"/secret/*"), "/*/secret/*", "", false},
		{"M-c", sc("/*/*", "/"+P+"/secret/*"), "/*/secret/*", "/" + P + "/secret/*", true},
		{"M-d", sc("/*/*", "/*/secret/*"), "/" + P + "/public/*", "", true},
		{"M-f/1", sc("/*/*", "/*/secret/*"), "/" + P + "/*", "", false},
		{"M-f/2", sc("/*/*", "/"+P+"/secret/*"), "/*/*", "", false},
		{"M-g", sc("/*/*", "/*/secret/*"), "/*/public/*", "", true},
		{"M-h", sc("/*/*", "/*/secret/*"), "secret/*", "", false},
		{"M-i", sc("/*/*", "/"+Q+"/secret/*"), "/" + P + "/secret/*", "", true},
		{"M-j", sc("/"+P+"/*", "/"+P+"/data"), "/" + P + "/data/*", "", true},
	}
	for _, r := range rows {
		rt := &types.ResourceTarget{Targets: []string{r.target}}
		if r.callerExcl != "" {
			rt.Exclude = []string{r.callerExcl}
		}
		if got := CheckResourceScope(rt, r.grant, pid, pid); got != r.admit {
			t.Errorf("%s: grant %v, target %q, caller exclude %q: admitted = %v, want %v",
				r.id, r.grant, r.target, r.callerExcl, got, r.admit)
		}
	}
}

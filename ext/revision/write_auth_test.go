package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// EXTENSION-REVISION §4.3 and §9.5: a pull needs the handler and the prefix,
// and `put` on every path it binds. It needs no grant named `merge`.

func followerCap(t *testing.T, ops []string, putExclude []string) entity.Entity {
	t.Helper()
	capEnt, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
		Operations: types.CapabilityScope{Include: ops},
		Resources:  types.CapabilityScope{Include: []string{"data/", "data/*"}},
	}, {
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
		Resources:  types.CapabilityScope{Include: []string{"data/", "data/*"}},
	}, {
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"put"}},
		Resources:  types.CapabilityScope{Include: []string{"data/*"}, Exclude: putExclude},
	}}, CreatedAt: 2001}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return capEnt
}

// TestPull_APullGrantMergesWithoutAGrantNamedMerge — the pull's merge step
// is the pull's. Before, it was re-checked as `merge`: a pull-only grant
// passed against an empty remote and was refused the first time there was
// anything to merge.
func TestPull_APullGrantMergesWithoutAGrantNamedMerge(t *testing.T) {
	p := newRevPair(t)
	a := storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"c": "a"})
	p.commitRemote(t)

	p.local.CallerCapability = followerCap(t, []string{"pull"}, nil)
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	if resp.Status != 200 {
		t.Fatalf("pull under a pull grant: %d %s, want 200", resp.Status, errCode(t, resp))
	}
	if got, ok := p.local.LocationIndex.Get("data/a"); !ok || got != a {
		t.Error("the pull did not bind data/a")
	}

	// The control: the pull grant is what admits it. Without it, 403.
	p2 := newRevPair(t)
	storeEntity(t, p2.remote, "data/a", "test/document", map[string]string{"c": "a"})
	p2.commitRemote(t)
	p2.local.CallerCapability = followerCap(t, []string{"merge"}, nil)
	if resp := p2.do(t, p2.h, p2.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p2.remoteID()}); resp.Status != 403 {
		t.Fatalf("pull under a merge-only grant: %d, want 403", resp.Status)
	}
}

// TestPull_AMergeThatBindsAPathTheCallerMayNotPutFailsWhole — §9.5: every
// binding a merge writes is `put` on that path under the caller's
// capability, and one denied path fails the whole operation, before any
// write. Before, go bound every path under the prefix on one check of the
// operation: a caller with put only outside data/secret/ wrote data/secret/.
func TestPull_AMergeThatBindsAPathTheCallerMayNotPutFailsWhole(t *testing.T) {
	for _, c := range []struct {
		name   string
		ops    []string
		status uint
	}{{"pull", []string{"pull"}, 403}, {"every revision operation", []string{"*"}, 403}} {
		t.Run(c.name, func(t *testing.T) {
			p := newRevPair(t)
			storeEntity(t, p.remote, "data/pub", "test/document", map[string]string{"c": "public"})
			storeEntity(t, p.remote, "data/secret/x", "test/document", map[string]string{"c": "secret"})
			p.commitRemote(t)

			p.local.CallerCapability = followerCap(t, c.ops, []string{"data/secret/*"})
			resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
			if resp.Status != c.status {
				t.Fatalf("pull binding data/secret/x under a put that excludes it: %d %s, want %d", resp.Status, errCode(t, resp), c.status)
			}
			for _, path := range []string{"data/pub", "data/secret/x"} {
				if _, ok := p.local.LocationIndex.Get(path); ok {
					t.Errorf("%s bound: a denied path must fail the operation before its first write", path)
				}
			}
			if _, ok := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/"))); ok {
				t.Error("head advanced")
			}
		})
	}

	// The control: the same pull with put over the whole prefix binds both.
	p := newRevPair(t)
	storeEntity(t, p.remote, "data/pub", "test/document", map[string]string{"c": "public"})
	secret := storeEntity(t, p.remote, "data/secret/x", "test/document", map[string]string{"c": "secret"})
	p.commitRemote(t)
	p.local.CallerCapability = followerCap(t, []string{"pull"}, nil)
	if resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()}); resp.Status != 200 {
		t.Fatalf("control: %d %s", resp.Status, errCode(t, resp))
	}
	if got, ok := p.local.LocationIndex.Get("data/secret/x"); !ok || got != secret {
		t.Error("control: data/secret/x not bound")
	}
}

// TestCheckout_ACheckoutThatBindsAPathTheCallerMayNotPutFailsWhole — the
// same rule on checkout's own apply road.
func TestCheckout_ACheckoutThatBindsAPathTheCallerMayNotPutFailsWhole(t *testing.T) {
	for _, c := range []struct {
		name    string
		exclude []string
		status  uint
	}{{"put excludes data/secret/", []string{"data/secret/*"}, 403}, {"put covers the prefix", nil, 200}} {
		t.Run(c.name, func(t *testing.T) {
			p := newRevPair(t)
			storeEntity(t, p.local, "data/secret/x", "test/document", map[string]string{"c": "v1"})
			v1 := p.do(t, p.h, p.local, "commit", types.RevisionCommitParamsData{Prefix: "data/"})
			if v1.Status != 200 {
				t.Fatalf("commit v1: %d", v1.Status)
			}
			var cr types.RevisionCommitResultData
			if err := ecf.Decode(v1.Result.Data, &cr); err != nil {
				t.Fatal(err)
			}
			second := storeEntity(t, p.local, "data/secret/x", "test/document", map[string]string{"c": "v2"})
			if r := p.do(t, p.h, p.local, "commit", types.RevisionCommitParamsData{Prefix: "data/"}); r.Status != 200 {
				t.Fatalf("commit v2: %d", r.Status)
			}

			p.local.CallerCapability = followerCap(t, []string{"checkout"}, c.exclude)
			resp := p.do(t, p.h, p.local, "checkout", types.RevisionCheckoutParamsData{Prefix: "data/", Version: cr.Version})
			if resp.Status != c.status {
				t.Fatalf("checkout of v1: %d %s, want %d", resp.Status, errCode(t, resp), c.status)
			}
			got, _ := p.local.LocationIndex.Get("data/secret/x")
			if c.status == 403 && got != second {
				t.Error("a refused checkout rebound data/secret/x")
			}
			if c.status == 200 && got == second {
				t.Error("control: the checkout did not restore v1's data/secret/x")
			}
		})
	}
}

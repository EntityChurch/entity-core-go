package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"
)

// REV-FIRST-SYNC (EXTENSION-REVISION 3.18 §11.2a; §4.4.4, §4.4.8): pull into
// a prefix with no head fast-forwards from the empty trie: head equals the
// remote's version, the live tree binds its paths, no error. In process,
// over two handlers sharing nothing but the transfer. Mutation: transcribe
// nothing from an empty head → head unmoved, nothing bound; red.
func TestREV_FIRST_SYNC(t *testing.T) {
	p := newRevPair(t)
	storeEntity(t, p.remote, "data/x", "test/document", map[string]string{"k": "1"})
	storeEntity(t, p.remote, "data/sub/y", "test/document", map[string]string{"k": "2"})
	remoteHead := p.commitRemote(t)
	if _, ok := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/"))); ok {
		t.Fatal("setup: the local prefix already has a head")
	}

	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	if resp.Status != 200 {
		t.Fatalf("REV-FIRST-SYNC: pull answered %d %s", resp.Status, errCode(t, resp))
	}
	var res types.RevisionMergeResultData
	if err := ecf.Decode(resp.Result.Data, &res); err != nil {
		t.Fatal(err)
	}
	if res.Status != "fast_forward" || res.Version != remoteHead {
		t.Errorf("REV-FIRST-SYNC: pull answered %q at %v, want fast_forward at the remote's version %v", res.Status, res.Version, remoteHead)
	}
	if h, _ := p.local.LocationIndex.Get(headPath(testPH(p.local, "data/"))); h != remoteHead {
		t.Errorf("REV-FIRST-SYNC: head %v, want the remote's version %v", h, remoteHead)
	}
	for _, path := range []string{"data/x", "data/sub/y"} {
		want, _ := p.remote.LocationIndex.Get(path)
		if got, ok := p.local.LocationIndex.Get(path); !ok || got != want {
			t.Errorf("REV-FIRST-SYNC: the live tree binds %s to %v (%v), want %v", path, got, ok, want)
		}
	}
}

package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// REV-FRONTIER-CALLER-404 (EXTENSION-REVISION 3.19 §11.2a; §4.4.6, §4.4.8):
// a client-mode fetch whose CALLER names a frontier the remote does not hold
// is the caller's mistake, relayed as the remote's refusal: 502
// remote_refused, remote_status 404, remote_code version_not_found. Its
// control, a frontier a served version DECLARED answered 404, is the walk's
// failure (502 incomplete_walk): TestPull_ADeclaredFrontierAnswered404IsAnIncompleteWalk.
// Mutation: classify every frontier 404 as incomplete_walk → red here.
func TestRevFrontierCaller404(t *testing.T) {
	p, _ := remoteWithOneVersion(t)
	ne, err := types.RevisionEntryData{Root: hashOf(t, "a root the remote never had")}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	never := ne.ContentHash
	resp := p.do(t, p.h, p.local, "fetch", types.RevisionFetchParamsData{
		Prefix: "data/", RemotePrefix: "/" + p.remoteID() + "/data/", Remote: p.remoteID(),
		Frontier: []hash.Hash{never},
	})
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if resp.Status != 502 || ed.Code != "remote_refused" || ed.RemoteStatus == nil || *ed.RemoteStatus != 404 || ed.RemoteCode != "version_not_found" {
		t.Fatalf("a caller's frontier the remote does not hold: %d %+v, want 502 remote_refused {404, version_not_found}", resp.Status, ed)
	}
	if _, ok := p.remoteRef(t); ok {
		t.Error("a refused fetch wrote a reference")
	}
}

func hashOf(t *testing.T, s string) hash.Hash {
	t.Helper()
	raw, err := ecf.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	e, err := entity.NewEntity("test/x", raw)
	if err != nil {
		t.Fatal(err)
	}
	return e.ContentHash
}

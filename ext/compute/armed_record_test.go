package compute

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestAPlantedSubgraphRecordRunsNothing is binding-admits Am. 7 §20.1 at
// COMPUTE (arch -10-s G-10g-3): only a subgraph record install wrote arms its
// installation. A record bound by tree put over the installed one, naming the
// same retained installation token and root, and a result path of the
// planter's choosing, runs nothing: no write at the planted path, on a trigger
// and after a restart. Control: the installed record runs.
//
// Red before: the reactive road read any active record at the path with a
// live token, so a planted result_path was written on the installer's
// authority. Mutation: make armed always answer true → the planted path is
// written.
func TestAPlantedSubgraphRecordRunsNothing(t *testing.T) {
	r, _ := installedRig(t)
	r.change(2)
	if typ, _, _ := r.result(); typ != types.TypeComputeResult {
		t.Fatalf("control: the installed record did not run: result type %q", typ)
	}

	h, _ := r.li.Get(r.sgPath)
	ent, _ := r.cs.Get(h)
	var sg types.ComputeSubgraphData
	if err := ecf.Decode(ent.Data, &sg); err != nil {
		t.Fatal(err)
	}
	planted := "/" + r.peer + "/app/planted"
	sg.ResultPath = planted
	pe, err := sg.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	r.cs.Put(pe)
	r.li.Set(r.sgPath, pe.ContentHash)

	r.change(3)
	if _, ok := r.li.Get(planted); ok {
		t.Fatal("a planted subgraph record ran: its result path was written on the installer's authority")
	}

	r.engine = NewEngine(r.cs, r.li, nil)
	r.engine.SetLocalPeerID(r.peer)
	computeGrant(t, r.engine, r.cs, r.li)
	r.engine.RebuildDependencyIndex()
	r.change(4)
	if _, ok := r.li.Get(planted); ok {
		t.Fatal("after a restart, a planted subgraph record ran")
	}
}

// TestAResultPathTheTokenDoesNotCoverIsNeverWritten: the result is written on
// the installer's stored authority (core §6.8 row 1, check_caller_path), so
// an armed installation whose token does not cover its result path writes
// nothing there. Control: TestAPlantedSubgraphRecordRunsNothing's first arm.
// Mutation: drop writeResult's coverage check → the uncovered path is written.
func TestAResultPathTheTokenDoesNotCoverIsNeverWritten(t *testing.T) {
	r, tok := installedRig(t)
	h, _ := r.li.Get(r.sgPath)
	ent, _ := r.cs.Get(h)
	var sg types.ComputeSubgraphData
	if err := ecf.Decode(ent.Data, &sg); err != nil {
		t.Fatal(err)
	}
	outside := "/" + r.peer + "/elsewhere/result"
	sg.ResultPath = outside
	pe, err := sg.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	r.cs.Put(pe)
	r.li.Set(r.sgPath, pe.ContentHash)
	armSubgraph(t, r.cs, r.peer, r.sgPath, sg, tok.ContentHash)

	r.change(5)
	if _, ok := r.li.Get(outside); ok {
		t.Fatal("a result path the installation token does not cover was written")
	}
}

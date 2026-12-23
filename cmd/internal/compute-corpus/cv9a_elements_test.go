package main

import (
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// TestCV9aContainsDepthExceededAtTheMiddleElementOnly pins what CV-9a measures:
// map over [1, 60, 1] answers [1, error{depth_exceeded}, 1]. The value-boundary
// check in TestV325CornerOutcomes cannot see what the elements are, and so it
// stayed green while the vector recursed through compute/lookup/tree and every
// element answered not_found (B-474: code read from the tree runs with no
// authority). Red on that form: all three elements are errors, none of them
// depth_exceeded.
func TestCV9aContainsDepthExceededAtTheMiddleElementOnly(t *testing.T) {
	const id = "worked/v325-corner/cv9a-map-depth-exceeded-contains"
	c := buildTestCorpusProfile(t, profileInproc)
	var found bool
	for _, v := range c.Vectors {
		if v.ID != id {
			continue
		}
		found = true
		run, err := evaluateVector(v)
		if err != nil {
			t.Fatalf("set up %s: %v", id, err)
		}
		if run.evalErr != nil {
			t.Fatalf("%s: map short-circuited with %v; depth_exceeded is element-local (§5.1)", id, run.evalErr)
		}
		o, err := boundaryOf(run.result, run.cs)
		if err != nil {
			t.Fatalf("reduce %s: %v", id, err)
		}
		h, err := hash.FromBytes(o.Boundary)
		if err != nil {
			t.Fatalf("%s: boundary is %s, want an entity", id, o)
		}
		probeEnt, ok := run.cs.Get(h)
		if !ok {
			t.Fatalf("%s: boundary %s not in store", id, h)
		}
		var probe struct {
			Value []cbor.RawMessage `cbor:"value"`
		}
		if err := ecf.Decode(probeEnt.Data, &probe); err != nil {
			t.Fatalf("%s: decode probe: %v", id, err)
		}
		if len(probe.Value) != 3 {
			t.Fatalf("%s: %d elements, want 3", id, len(probe.Value))
		}
		for _, i := range []int{0, 2} {
			var n uint64
			if err := ecf.Decode(probe.Value[i], &n); err != nil || n != 1 {
				t.Errorf("%s: element %d is %x, want 1", id, i, []byte(probe.Value[i]))
			}
		}
		var link []byte
		if err := ecf.Decode(probe.Value[1], &link); err != nil {
			t.Fatalf("%s: element 1 is %x, want a link to compute/error", id, []byte(probe.Value[1]))
		}
		eh, err := hash.FromBytes(link)
		if err != nil {
			t.Fatalf("%s: element 1: %v", id, err)
		}
		errEnt, ok := run.cs.Get(eh)
		if !ok || errEnt.Type != "compute/error" {
			t.Fatalf("%s: element 1 resolves to %q (found %v), want compute/error", id, errEnt.Type, ok)
		}
		var ce struct {
			Code string `cbor:"code"`
		}
		if err := ecf.Decode(errEnt.Data, &ce); err != nil || ce.Code != "depth_exceeded" {
			t.Errorf("%s: element 1 code %q, want depth_exceeded", id, ce.Code)
		}
	}
	if !found {
		t.Fatalf("%s is not in the corpus", id)
	}
}

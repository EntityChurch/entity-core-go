package compute

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
)

// R3 (py SA-PY-156): a value a store this evaluation ran wrote is one of its
// own steps, created_by_evaluation, though system/tree:put wrote it.
func TestR3_AStoresWriteIsTheEvaluationsOwnStep(t *testing.T) {
	r := newComputeRig(t)
	apply, sup := r.storeExpr("/" + r.peer + "/app/r3")
	var writes []string
	ctx := r.explicitCtx(r.installToken(), append(sup, apply), &writes)
	if _, err := Evaluate(apply, NewScope(), DefaultBudget(), ctx); err != nil {
		t.Fatal(err)
	}
	if len(writes) != 1 {
		t.Fatalf("store dispatched %v; want one write", writes)
	}
	raw, _ := ecf.Encode(uint64(1))
	written := mustE(entity.NewEntity("primitive/any", raw))
	if !ctx.createdByEvaluation(written.ContentHash) {
		t.Fatal("R3: the value the evaluation's store wrote is not created_by_evaluation")
	}
}

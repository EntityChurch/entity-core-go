package protocol

import (
	"errors"
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestAHandlersStoreFailureAnswersStorageErrorOnTheWire pins the wire end of
// core -K K8: the error a handler returns for a store failure — built with
// ecerrors.Storage, as the tree handler and the store error channels do —
// answers 500 storage_error, or 507 storage_full when the chain carries
// ErrStorageFull; an error that is not a store failure is §3.3's default, internal_error.
func TestAHandlersStoreFailureAnswersStorageErrorOnTheWire(t *testing.T) {
	kp, _ := crypto.Generate()
	d := NewDispatcher(handler.NewRegistry(), store.NewMemoryContentStore(), store.NewMemoryLocationIndex(), kp, nil)

	cases := []struct {
		name   string
		err    error
		status uint
		code   string
	}{
		{"unbind failed", ecerrors.Storage("tree put: unbind /p/x", errors.New("disk I/O error")), 500, "storage_error"},
		{"store full", ecerrors.Storage("tree put: bind", fmt.Errorf("%w: sqlite", ecerrors.ErrStorageFull)), 507, "storage_full"},
		{"not a store failure", errors.New("bug"), 500, "internal_error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env, err := d.makeHandlerErrorResponse("r1", c.err)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := types.ExecuteResponseDataFromEntity(env.Root)
			if err != nil {
				t.Fatal(err)
			}
			var errEnt entity.Entity
			if err := ecf.Decode(resp.Result, &errEnt); err != nil {
				t.Fatal(err)
			}
			ed, err := types.ErrorDataFromEntity(errEnt)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Status != c.status || ed.Code != c.code {
				t.Fatalf("got %d/%q, want %d/%q", resp.Status, ed.Code, c.status, c.code)
			}
		})
	}
}

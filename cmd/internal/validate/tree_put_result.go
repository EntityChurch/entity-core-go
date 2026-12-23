package validate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowPutResult1 = "put_answers_the_bound_hash_as_a_system_hash"
	rowPutResult2 = "put_removal_answers_zero_hash"

	putResult1Ref = "ENTITY-CORE-PROTOCOL §6.3 put, as core PROPOSAL-POST-0.8.4-M DRAFT 1 M4 and §6 row PUT-RESULT-1 state it — a put of an entity → 200, result a system/hash entity whose data is the entity's content_hash (a byte string, never a map carrying it). Control: a following put naming that value as expected_hash → 200"
	putResult2Ref = "ENTITY-CORE-PROTOCOL §6.3 put, §1.2 ZERO_HASH, as core PROPOSAL-POST-0.8.4-M DRAFT 1 M4 and §6 row PUT-RESULT-2 state it — a put removal of a bound path → 200, result data ZERO_HASH. Control: a following put with expected_hash ZERO_HASH → 200 (CAS-create)"
)

// runTreePutResult is -M M4: what a successful put answers.
func runTreePutResult(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catTreeOps)
	r.Declare(rowPutResult1, putResult1Ref)
	r.Declare(rowPutResult2, putResult2Ref)
	if !client.Connected() {
		for _, n := range []string{rowPutResult1, rowPutResult2} {
			r.Run(n, func() CheckOutcome { return SkipCheck("client not connected/handshaked") })
		}
		return r.Results()
	}
	nonce := make([]byte, 6)
	_, _ = rand.Read(nonce)
	path := "system/validate/put-result-" + hex.EncodeToString(nonce)
	defer cleanupPath(path, ctx, client)
	marker := func(tag string) entity.Entity {
		data, _ := ecf.Encode(map[string]string{"v": tag})
		ent, _ := entity.NewEntity("system/validate/put-result", cbor.RawMessage(data))
		return ent
	}
	// put sends a put (nil: a removal) and returns its result's hash.
	put := func(ent *entity.Entity) (hash.Hash, string) {
		params, resource, err := tree.CreatePutRequest(path, ent)
		if err != nil {
			return hash.Hash{}, err.Error()
		}
		env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/tree", client.remotePeerID), "put", params, resource)
		if err != nil {
			return hash.Hash{}, err.Error()
		}
		resp, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err != nil {
			return hash.Hash{}, "decode the answer: " + err.Error()
		}
		if resp.Status != 200 {
			return hash.Hash{}, fmt.Sprintf("answered %d, want 200", resp.Status)
		}
		var res entity.Entity
		if err := ecf.Decode(resp.Result, &res); err != nil {
			return hash.Hash{}, "decode the result: " + err.Error()
		}
		if res.Type != "system/hash" {
			return hash.Hash{}, fmt.Sprintf("result is a %s, want a system/hash entity", res.Type)
		}
		var b []byte
		if err := ecf.Decode(res.Data, &b); err != nil {
			return hash.Hash{}, "result data is not a byte string (a map carrying the hash is not the result): " + err.Error()
		}
		h, err := hash.FromBytes(b)
		if err != nil {
			return hash.Hash{}, fmt.Sprintf("result data %x is not a hash: %v", b, err)
		}
		return h, ""
	}

	r.Run(rowPutResult1, func() CheckOutcome {
		a := marker("a")
		got, msg := put(&a)
		if msg != "" {
			return FailCheck(msg + " (" + putResult1Ref + ")")
		}
		if got != a.ContentHash {
			return FailCheck(fmt.Sprintf("result data %s, want the entity's content_hash %s (%s)", got, a.ContentHash, putResult1Ref))
		}
		st, err := client.TreePutCAS(ctx, path, marker("b"), got)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("control: a put naming the result as expected_hash answered %d (%v), want 200 (%s)", st, err, putResult1Ref))
		}
		return PassCheck("put → 200, a system/hash of the entity's content_hash; the value works as expected_hash")
	})
	r.Run(rowPutResult2, func() CheckOutcome {
		d := marker("d")
		if _, msg := put(&d); msg != "" {
			return FailCheck("setup: " + msg)
		}
		got, msg := put(nil)
		if msg != "" {
			return FailCheck("removal: " + msg + " (" + putResult2Ref + ")")
		}
		if !got.IsZero() {
			return FailCheck(fmt.Sprintf("removal result data %s, want ZERO_HASH (%s)", got, putResult2Ref))
		}
		st, err := client.TreePutCAS(ctx, path, marker("e"), hash.Hash{})
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("control: a put with expected_hash ZERO_HASH at the unbound path answered %d (%v), want 200 (%s)", st, err, putResult2Ref))
		}
		return PassCheck("removal → 200, ZERO_HASH; a CAS-create with it → 200")
	})
	return r.Results()
}

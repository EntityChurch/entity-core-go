package validate

// Core -41-A (PROPOSAL-POST-0.8.3.41-A): ZERO_HASH is the 33 bytes
// 0x00‖0x00×32, recognized by value before any format test, and a present
// expected_hash is always a condition: ZERO_HASH or null is CAS-create, any
// other value that is not a well-formed system/hash is 400 invalid_params
// (DRAFT 3, §5.2: params.data is the handler's to judge), and a well-formed one
// under a format the peer does not run is 400 unsupported_content_hash_format.
//
// The rows test the DRAFT, not 0.8.3.41: at .41 the zero hash has no bytes and
// §1.3 reads a present null as absent, so a peer failing them is not wrong
// against .41. They are what the draft's fold waits on (its §8: two ground-up
// peers pass Z-a to Z-d and a second check set reads the results the same
// way).
//
// Every row sends expected_hash as raw CBOR, so the bytes on the wire are the
// row's, not a typed encoder's. Every "binding unchanged" is read back with a
// get, never inferred from the status.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowZaZeroHashCreates      = "put_zero_hash_creates_at_an_unbound_path"
	rowZbZeroHashRefusesBound = "put_zero_hash_at_a_bound_path_409_binding_unchanged"
	rowZcNullRefusesBound     = "put_null_expected_hash_at_a_bound_path_409_binding_unchanged"
	rowZdOtherSpellings400    = "put_other_zero_spellings_400_invalid_params_binding_unchanged"
	rowZ2UnrunFormat          = "put_expected_hash_unrun_format_400_unsupported_binding_unchanged"
)

func runTreePutZeroHash(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catTreeOps)
	r.Declare(rowZaZeroHashCreates, "ENTITY-CORE-PROTOCOL §1.2, §3.9 as amended by core PROPOSAL-POST-0.8.3.41-A DRAFT 3 Z1/Z2, §5 row Z-a — put at an unbound path with expected_hash ZERO_HASH (0x00‖0x00×32) → 200, and a get answers the entity")
	r.Declare(rowZbZeroHashRefusesBound, "ENTITY-CORE-PROTOCOL §1.2, §3.9 as amended by core PROPOSAL-POST-0.8.3.41-A DRAFT 3 Z1/Z2, §5 row Z-b — the same at a bound path → 409 hash_mismatch, and a get answers the earlier binding")
	r.Declare(rowZcNullRefusesBound, "ENTITY-CORE-PROTOCOL §1.2, §3.9 as amended by core PROPOSAL-POST-0.8.3.41-A DRAFT 3 Z1/Z2, §5 row Z-c (Q1 ruled: null is CAS-create, §3 item 5) — put at a bound path with a present null expected_hash → 409 hash_mismatch, binding unchanged")
	r.Declare(rowZdOtherSpellings400, "ENTITY-CORE-PROTOCOL §1.2, §3.9 as amended by core PROPOSAL-POST-0.8.3.41-A DRAFT 3 Z1/Z2, §5 row Z-d, and PROPOSAL-POST-0.8.3.42-A DRAFT 3 P5-a — expected_hash h'', then h'00', then 0x00‖0x00×31, at a bound path → 400 invalid_params each, named by request (never an unnamed 400 invalid_request), binding unchanged")
	r.Declare(rowZ2UnrunFormat, "ENTITY-CORE-PROTOCOL §1.2, §4.11, §3.9 as amended by core PROPOSAL-POST-0.8.3.41-A DRAFT 3 Z2 — expected_hash 0x02‖0x00×64 (a format no peer runs) at a bound path → 400 unsupported_content_hash_format, binding unchanged")

	if !client.Connected() {
		skip := func() CheckOutcome { return SkipCheck("client not connected/handshaked") }
		for _, n := range []string{rowZaZeroHashCreates, rowZbZeroHashRefusesBound, rowZcNullRefusesBound, rowZdOtherSpellings400, rowZ2UnrunFormat} {
			r.Run(n, skip)
		}
		return r.Results()
	}

	uri := fmt.Sprintf("entity://%s/system/tree", client.remotePeerID)
	nonce := make([]byte, 6)
	_, _ = rand.Read(nonce)
	base := "system/validate/zero-hash-" + hex.EncodeToString(nonce)

	marker := func(tag string) entity.Entity {
		data, _ := ecf.Encode(map[string]string{"v": tag})
		ent, _ := entity.NewEntity("system/validate/zero-hash", cbor.RawMessage(data))
		return ent
	}
	// lastNamed is the request the last putRaw's answer named, and
	// lastRequest the request it sent (-42-A DRAFT 3 P5-a).
	var lastNamed, lastRequest hash.Hash
	// putRaw sends a put whose expected_hash is `expected` encoded as is.
	putRaw := func(path string, ent entity.Entity, expected interface{}) (uint, string, error) {
		raw, err := ecf.Encode(ent)
		if err != nil {
			return 0, "", err
		}
		data, err := ecf.Encode(map[string]interface{}{"entity": cbor.RawMessage(raw), "expected_hash": expected})
		if err != nil {
			return 0, "", err
		}
		params, err := entity.NewEntity(types.TypeTreePutRequest, cbor.RawMessage(data))
		if err != nil {
			return 0, "", err
		}
		requestID := client.NextRequestID()
		req, err := client.BuildAuthenticatedExecute(requestID, uri, "put", params, &types.ResourceTarget{Targets: []string{path}})
		if err != nil {
			return 0, "", err
		}
		rawResp, err := client.sendAndReadResponse(ctx, requestID, req)
		if err != nil {
			return 0, "", err
		}
		var env entity.Envelope
		if err := ecf.Decode(rawResp, &env); err != nil {
			return 0, "", fmt.Errorf("decode response: %w", err)
		}
		status, code, rd, err := extractStatusAndCode(env)
		lastNamed, lastRequest = rd.Request, protocol.RequestName(req)
		return status, code, err
	}
	boundTo := func(path string) (hash.Hash, error) {
		ent, _, err := client.TreeGet(ctx, path)
		if err != nil {
			return hash.Hash{}, err
		}
		return ent.ContentHash, nil
	}
	// seed binds a fresh path unconditionally and returns what a get reads
	// there, so "unchanged" is compared with the peer's own answer.
	seed := func(path string) (hash.Hash, error) {
		if _, err := client.TreePut(ctx, path, marker("seed")); err != nil {
			return hash.Hash{}, fmt.Errorf("seed put: %w", err)
		}
		return boundTo(path)
	}
	// refusedAtBound drives one expected_hash at a freshly seeded path and
	// judges the status, the code and the binding after.
	// The status and code are returned so a row can classify a refusal the
	// draft leaves open (Z-c's 400).
	refusedAtBound := func(label string, expected interface{}, wantStatus uint, wantCode string) (CheckOutcome, bool, uint, string) {
		path := base + "/" + label
		before, err := seed(path)
		if err != nil {
			return SkipCheck("cannot seed a bound path, so the row is unattributable: " + err.Error()), false, 0, ""
		}
		status, code, err := putRaw(path, marker("overwrite-"+label), expected)
		if err != nil {
			return FailCheck(fmt.Sprintf("%s: send/recv: %v", label, err)), false, 0, ""
		}
		after, gerr := boundTo(path)
		if gerr != nil {
			return FailCheck(fmt.Sprintf("%s: answered %d/%q, and a get of the path then failed: %v", label, status, code, gerr)), false, 0, ""
		}
		if after != before {
			return FailCheck(fmt.Sprintf("%s at a bound path answered %d/%q and the binding MOVED: the put overwrote it (the lost update -41-A closes)", label, status, code)), false, 0, ""
		}
		if status != wantStatus || code != wantCode {
			return FailCheck(fmt.Sprintf("%s at a bound path answered %d/%q, want %d/%s (binding unchanged)", label, status, code, wantStatus, wantCode)), false, status, code
		}
		return PassCheck(""), true, status, code
	}

	r.Run(rowZaZeroHashCreates, func() CheckOutcome {
		path := base + "/za"
		ent := marker("za")
		status, code, err := putRaw(path, ent, make([]byte, hash.ZeroHashWireSize))
		if err != nil {
			return FailCheck("send/recv: " + err.Error())
		}
		if status != 200 {
			return FailCheck(fmt.Sprintf("put at an unbound path with expected_hash ZERO_HASH answered %d/%q, want 200 (CAS-create)", status, code))
		}
		got, err := boundTo(path)
		if err != nil {
			return FailCheck("answered 200, then a get of the path failed: " + err.Error())
		}
		if got.IsZero() {
			return FailCheck("answered 200, and a get reads no binding")
		}
		return PassCheck("ZERO_HASH at an unbound path → 200, and the path is bound")
	})
	r.Gate(rowZaZeroHashCreates)

	r.Run(rowZbZeroHashRefusesBound, func() CheckOutcome {
		if out, ok, _, _ := refusedAtBound("zb", make([]byte, hash.ZeroHashWireSize), 409, "hash_mismatch"); !ok {
			return out
		}
		return PassCheck("ZERO_HASH at a bound path → 409 hash_mismatch, binding unchanged")
	})

	r.Run(rowZcNullRefusesBound, func() CheckOutcome {
		// Q1 is ruled (arch -29-l G-29a-1): null is CAS-create, so a 400 here
		// refuses the normative mirror recipe's first write and is a FAIL.
		// Until 2026-11-30 it was a WARN, while Q1 was open.
		out, ok, _, _ := refusedAtBound("zc", nil, 409, "hash_mismatch")
		if ok {
			return PassCheck("a present null expected_hash at a bound path → 409 hash_mismatch, binding unchanged")
		}
		return out
	})

	r.Run(rowZdOtherSpellings400, func() CheckOutcome {
		spellings := []struct {
			label string
			b     []byte
		}{
			{"zd-empty", []byte{}},
			{"zd-one-zero-byte", []byte{0x00}},
			{"zd-zero-format-31-zero-digest", make([]byte, hash.ZeroHashWireSize-1)},
		}
		// Every spelling is driven and reported, so one failing spelling does
		// not hide what the others answer.
		var failed []string
		worst := Pass
		for _, s := range spellings {
			out, ok, _, _ := refusedAtBound(s.label, s.b, 400, "invalid_params")
			if ok && lastNamed != lastRequest {
				out, ok = FailCheck(fmt.Sprintf("%s: 400 invalid_params naming %s, want it named by request = the put (core PROPOSAL-POST-0.8.3.42-A DRAFT 3 P5-a: a hash in params is judged where its operation reads it, and named)", s.label, lastNamed)), false
			}
			if ok {
				continue
			}
			failed = append(failed, out.message)
			if out.Severity() == Fail || worst == Pass {
				worst = out.Severity()
			}
		}
		if len(failed) > 0 {
			msg := strings.Join(failed, "; ")
			if worst == Fail {
				return FailCheck(msg)
			}
			return SkipCheck(msg)
		}
		return PassCheck("h'', h'00' and 0x00‖0x00×31 at a bound path → 400 invalid_params each, named by request, binding unchanged")
	})

	r.Run(rowZ2UnrunFormat, func() CheckOutcome {
		unrun := append([]byte{0x02}, make([]byte, 64)...)
		if out, ok, _, _ := refusedAtBound("z2-unrun-format", unrun, 400, "unsupported_content_hash_format"); !ok {
			return out
		}
		return PassCheck("0x02‖0x00×64 at a bound path → 400 unsupported_content_hash_format, binding unchanged")
	})

	return r.Results()
}

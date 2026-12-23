package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// catTreePutErr cites the EXTENSION-TREE Appendix A (v4.4) `put`/`set` error
// rows this probe gates. `put`/`get` are the two CORE tree operations
// (ENTITY-CORE-PROTOCOL §6.3); §3.3 (line 851) routes their error codes to
// EXTENSION-TREE Appendix A, and v4.4 finally gives them rows.
const catTreePutErr = "V7 §3.3 / EXTENSION-TREE Appendix A (v4.4)"

// catTreeRemoveD cites the removal rows post-0.8.3.30 D §4 makes a check set
// drive (F191): a removal answers for the binding it names.
const catTreeRemoveD = "V7 §6.3, §3.9 as amended by post-0.8.3.30 D §2 item 2 — a removal of an unbound path the caller may write → 404 not_found, tree unchanged; control: bound → 200 and a get then answers 404; a removal the caller may not write → 403, bound or unbound; a non-zero expected_hash on an unbound path → 409 hash_mismatch"

// catTreeRemoveNull cites the removal whose `entity` is present as CBOR null
// (G-09p-1, arch ROUTING-2026-12-09-q §6): core §3.9's put-request says
// "Absent or null: remove binding at path; 404 not_found if none (§6.3)",
// and §1.3 reads a null optional field as absent unless its definition says
// otherwise. Go took the null as a write and refused it 400 invalid_request.
const catTreeRemoveNull = "V7 §3.9, §6.3, §1.3 (G-09p-1) — a put whose entity is null is a removal, as an absent entity is: bound → 200 and a get then answers 404; unbound → 404 not_found, tree unchanged"

// catTreePathFirstD cites D DRAFT 2's order (item 2, §4): after admission, put
// checks the path, then the expected_hash precondition, then the binding, for a
// write and a removal alike. A caller that may not write P gets no answer that
// depends on what is bound at P.
const catTreePathFirstD = "V7 §6.3, §3.9 as amended by post-0.8.3.30 D DRAFT 2 item 2 — put checks the path (§5.4), then expected_hash (§3.9), then the binding, for a write and a removal; a caller that may not write P → 403 whatever expected_hash says and whatever is bound at P"

// catTreeAdmissionD cites D DRAFT 3 item 2: admission comes after the path
// check and before the precondition. Its §4 row "the path check before
// admission" needs a caller whose dispatch grant covers P while the tree
// handler's serve bound does not, which no stock peer exposes on the wire: a
// caller whose capability does not cover P is refused at dispatch, before any
// handler order is reached, so a wire row would pass at every seat. It is
// driven in-process (TestPut_PathCheckThenAdmissionThenPrecondition).
const catTreeAdmissionD = "V7 §6.3, §3.9 as amended by post-0.8.3.30 D DRAFT 3 item 2 — admission before the precondition: a caller that may write a bound P sends a write whose entity does not hash to its content_hash, with a stale expected_hash → 400 hash_mismatch, not 409. Control: a valid entity with the same stale expected_hash → 409 hash_mismatch"

// runTreePutErrorCodes gates the three `put` error rows EXTENSION-TREE v4.4 added
// — the rows core-rust flagged as untested (tree_operations was green about a
// surface it did not exercise). The discriminator is settled (v4.4) and agreed
// three ways (go landed, py conformant, rust landed), so this is a true
// cross-impl signal, not a reading-under-test (the deferred-gate rule is
// cleared). It reads the `code` field, never the status alone — the existing
// cas_mismatch check asserts only the 409 status, which cannot tell
// `hash_mismatch` from any other 409.
//
// Rows (EXTENSION-TREE Appendix A, v4.4):
//   - undecodable entity        → 400 invalid_request  (row 1; §3.3's 400 default)
//   - content-hash mismatch     → 400 hash_mismatch    (row 2; = EXTENSION-CONTENT §923's code)
//   - CAS expected_hash race    → 409 hash_mismatch    (row 3; V7 §3.6 behaviour)
//
// Carry-the-teeth: a valid put MUST land 200 first (the positive control),
// proving the probe reaches the handler — so a 400/409 on the hostile inputs is
// attributable to the input, not to an unreachable handler or a denied cap. If
// the control does not land 200, every row SKIPs (unattributable), never PASSes.
func runTreePutErrorCodes(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catTreeOps)
	r.Declare("put_error_control_valid_200", catTreePutErr)
	r.Declare("put_undecodable_400_invalid_request", catTreePutErr)
	r.Declare("put_absent_content_hash_400_invalid_request", catTreePutErr)
	r.Declare("put_unsupported_content_hash_format_400", catTreePutErr)
	r.Declare("put_hash_mismatch_400_hash_mismatch", catTreePutErr)
	r.Declare("put_cas_race_409_hash_mismatch", catTreePutErr)
	r.Declare("put_remove_unbound_404_not_found", catTreeRemoveD)
	r.Declare("put_remove_bound_200", catTreeRemoveD)
	r.Declare("put_remove_unwritable_403", catTreeRemoveD)
	r.Declare("put_remove_cas_unbound_409", catTreeRemoveD)
	r.Declare("put_remove_null_entity_bound_200", catTreeRemoveNull)
	r.Declare("put_remove_null_entity_unbound_404_not_found", catTreeRemoveNull)
	r.Declare("put_unwritable_zero_hash_403", catTreePathFirstD)
	r.Declare("put_unwritable_guessed_hash_403", catTreePathFirstD)
	r.Declare("put_admission_before_the_precondition", catTreeAdmissionD)

	if !client.Connected() {
		skip := func() CheckOutcome { return SkipCheck("client not connected/handshaked") }
		r.Run("put_error_control_valid_200", skip)
		r.Run("put_undecodable_400_invalid_request", skip)
		r.Run("put_absent_content_hash_400_invalid_request", skip)
		r.Run("put_unsupported_content_hash_format_400", skip)
		r.Run("put_hash_mismatch_400_hash_mismatch", skip)
		r.Run("put_cas_race_409_hash_mismatch", skip)
		r.Run("put_remove_unbound_404_not_found", skip)
		r.Run("put_remove_bound_200", skip)
		r.Run("put_remove_unwritable_403", skip)
		r.Run("put_remove_cas_unbound_409", skip)
		r.Run("put_remove_null_entity_bound_200", skip)
		r.Run("put_remove_null_entity_unbound_404_not_found", skip)
		r.Run("put_unwritable_zero_hash_403", skip)
		r.Run("put_unwritable_guessed_hash_403", skip)
		r.Run("put_admission_before_the_precondition", skip)
		return r.Results()
	}

	uri := fmt.Sprintf("entity://%s/system/tree", client.remotePeerID)
	const base = "system/validate/tree-put-errcodes"

	// sendPut executes a put of pre-built params and returns (status, code).
	sendPut := func(params entity.Entity, resource *types.ResourceTarget) (uint, string, error) {
		env, _, err := client.SendExecute(ctx, uri, "put", params, resource)
		if err != nil {
			return 0, "", err
		}
		status, code, _, derr := extractStatusAndCode(env)
		return status, code, derr
	}

	// Positive control: a well-formed put lands 200. Gates the rest.
	r.Run("put_error_control_valid_200", func() CheckOutcome {
		data, _ := ecf.Encode(map[string]string{"v": "control"})
		ent, err := entity.NewEntity("system/validate/tree-put-err", cbor.RawMessage(data))
		if err != nil {
			return FailCheck("build control entity: " + err.Error())
		}
		params, resource, err := tree.CreatePutRequest(base+"/control", &ent)
		if err != nil {
			return FailCheck("build control put: " + err.Error())
		}
		status, code, err := sendPut(params, resource)
		if err != nil {
			return FailCheck("control put send/recv: " + err.Error())
		}
		if status != 200 {
			return FailCheck(fmt.Sprintf("control put answered %d/%q, want 200 — cannot attribute the error probes", status, code))
		}
		return PassCheck("valid put → 200 (control: the error probes below are attributable to their inputs)")
	})
	r.Gate("put_error_control_valid_200")

	// Row 1: a non-decoding entity (valid CBOR, wrong shape — a bare integer)
	// is the generic structurally-invalid case → 400 invalid_request.
	r.Run("put_undecodable_400_invalid_request", func() CheckOutcome {
		bad, _ := ecf.Encode(42)
		putReq := types.PutRequestData{Entity: cbor.RawMessage(bad)}
		params, err := putReq.ToEntity()
		if err != nil {
			return FailCheck("build undecodable put: " + err.Error())
		}
		status, code, err := sendPut(params, &types.ResourceTarget{Targets: []string{base + "/undecodable"}})
		if err != nil {
			return FailCheck("undecodable put send/recv: " + err.Error())
		}
		if status != 400 || code != "invalid_request" {
			return FailCheck(fmt.Sprintf("non-decoding entity answered %d/%q, want 400/invalid_request (EXTENSION-TREE Appendix A put row 1; §3.3 400 default)", status, code))
		}
		return PassCheck("non-decoding entity → 400/invalid_request")
	})

	// Row 1 (v4.5), the cross-seat arm: a two-key {type, data} entity with
	// content_hash ABSENT — the exact shape rust/py SDKs send. content_hash is
	// a required field of core/entity (ENTITY-NATIVE-TYPE-SYSTEM §8.1), so its
	// absence is a STRUCTURAL defect (step 1 of §6.3) → 400 invalid_request,
	// NOT hash_mismatch (a peer that authors the hash on absence answers 200 —
	// non-conformant SDK-vs-peer split, arch 0.8.2.11). This is the row that is
	// only observable across a seat boundary (a lenient peer + a stripping SDK
	// in one tree round-trips cleanly).
	r.Run("put_absent_content_hash_400_invalid_request", func() CheckOutcome {
		d, _ := ecf.Encode(map[string]string{"v": "noHash"})
		twoKey, err := ecf.Encode(map[string]interface{}{
			"type": "system/validate/tree-put-err",
			"data": cbor.RawMessage(d),
		})
		if err != nil {
			return FailCheck("build absent-hash entity: " + err.Error())
		}
		putReq := types.PutRequestData{Entity: cbor.RawMessage(twoKey)}
		params, err := putReq.ToEntity()
		if err != nil {
			return FailCheck("build absent-hash put: " + err.Error())
		}
		status, code, err := sendPut(params, &types.ResourceTarget{Targets: []string{base + "/absenthash"}})
		if err != nil {
			return FailCheck("absent-hash put send/recv: " + err.Error())
		}
		if status == 200 {
			return FailCheck("absent content_hash was ACCEPTED (200) — the peer authored a hash the submitter did not provide; put is a receipt path, not an authoring one (ENTITY-NATIVE-TYPE-SYSTEM §8.1, EXTENSION-TREE v4.5 row 1)")
		}
		if status != 400 || code != "invalid_request" {
			return FailCheck(fmt.Sprintf("absent content_hash answered %d/%q, want 400/invalid_request (a required field's absence is structural, not a hash mismatch)", status, code))
		}
		return PassCheck("absent content_hash → 400/invalid_request (structural, step 1)")
	})

	// Row 4 (v4.5): a well-formed content_hash byte string whose leading format
	// code the peer does not support → 400 unsupported_content_hash_format (the
	// §1.2 ingest-dispatch case, ENTITY-CORE-PROTOCOL §4.7 row 5). NOT
	// invalid_request — the value is a valid hash, the peer just cannot verify
	// the format. rust + py both drove go into invalid_request here; the arm
	// binds every seat that ingests a put.
	r.Run("put_unsupported_content_hash_format_400", func() CheckOutcome {
		d, _ := ecf.Encode(map[string]string{"v": "badfmt"})
		badHash := make([]byte, 1+64) // format 0x02 (unallocated) + 64-byte digest
		badHash[0] = 0x02
		twoPlus, err := ecf.Encode(map[string]interface{}{
			"type":         "system/validate/tree-put-err",
			"data":         cbor.RawMessage(d),
			"content_hash": badHash,
		})
		if err != nil {
			return FailCheck("build bad-format entity: " + err.Error())
		}
		putReq := types.PutRequestData{Entity: cbor.RawMessage(twoPlus)}
		params, err := putReq.ToEntity()
		if err != nil {
			return FailCheck("build bad-format put: " + err.Error())
		}
		status, code, err := sendPut(params, &types.ResourceTarget{Targets: []string{base + "/badformat"}})
		if err != nil {
			return FailCheck("bad-format put send/recv: " + err.Error())
		}
		if status != 400 || code != "unsupported_content_hash_format" {
			return FailCheck(fmt.Sprintf("unsupported content_hash format answered %d/%q, want 400/unsupported_content_hash_format (EXTENSION-TREE Appendix A put row 4, v4.5; ENTITY-CORE-PROTOCOL §4.7 row 5)", status, code))
		}
		return PassCheck("unsupported content_hash format → 400/unsupported_content_hash_format")
	})

	// Row 2: a decoded entity whose content_hash does not match {type,data}
	// → 400 hash_mismatch (distinct from the 409 CAS race).
	r.Run("put_hash_mismatch_400_hash_mismatch", func() CheckOutcome {
		d1, _ := ecf.Encode(map[string]string{"v": "1"})
		e1, err := entity.NewEntity("system/validate/tree-put-err", cbor.RawMessage(d1))
		if err != nil {
			return FailCheck("build entity: " + err.Error())
		}
		d2, _ := ecf.Encode(map[string]string{"v": "2"})
		e2, _ := entity.NewEntity("system/validate/tree-put-err", cbor.RawMessage(d2))
		e1.ContentHash = e2.ContentHash // now claims a hash that does not match its own {type,data}
		params, resource, err := tree.CreatePutRequest(base+"/hashmismatch", &e1)
		if err != nil {
			return FailCheck("build tampered put: " + err.Error())
		}
		status, code, err := sendPut(params, resource)
		if err != nil {
			return FailCheck("tampered-hash put send/recv: " + err.Error())
		}
		if status != 400 || code != "hash_mismatch" {
			return FailCheck(fmt.Sprintf("content-hash mismatch answered %d/%q, want 400/hash_mismatch (EXTENSION-TREE Appendix A put row 2; = EXTENSION-CONTENT §923)", status, code))
		}
		return PassCheck("content-hash mismatch → 400/hash_mismatch")
	})

	// Row 3: a CAS expected_hash that loses the race → 409 hash_mismatch. The
	// existing cas_mismatch check asserts only the 409 STATUS; this asserts the
	// CODE, which is the row's actual content.
	r.Run("put_cas_race_409_hash_mismatch", func() CheckOutcome {
		// Seed a real binding so a stale expected_hash can lose to it.
		seedData, _ := ecf.Encode(map[string]string{"v": "seed"})
		seed, err := entity.NewEntity("system/validate/tree-put-err", cbor.RawMessage(seedData))
		if err != nil {
			return FailCheck("build seed entity: " + err.Error())
		}
		casPath := base + "/casrace"
		if _, err := client.TreePut(ctx, casPath, seed); err != nil {
			return FailCheck("seed put for CAS race: " + err.Error())
		}
		// A different (stale) expected_hash: the seed's own data hashed under a
		// different value — reuse a second entity's hash as the wrong expectation.
		staleData, _ := ecf.Encode(map[string]string{"v": "stale"})
		stale, _ := entity.NewEntity("system/validate/tree-put-err", cbor.RawMessage(staleData))
		updateData, _ := ecf.Encode(map[string]string{"v": "update"})
		update, _ := entity.NewEntity("system/validate/tree-put-err", cbor.RawMessage(updateData))
		params, resource, err := tree.CreatePutRequestCAS(casPath, &update, &stale.ContentHash)
		if err != nil {
			return FailCheck("build CAS put: " + err.Error())
		}
		status, code, err := sendPut(params, resource)
		if err != nil {
			return FailCheck("CAS-race put send/recv: " + err.Error())
		}
		if status != 409 || code != "hash_mismatch" {
			return FailCheck(fmt.Sprintf("stale expected_hash answered %d/%q, want 409/hash_mismatch (EXTENSION-TREE Appendix A put row 3; V7 §3.6)", status, code))
		}
		return PassCheck("stale expected_hash → 409/hash_mismatch")
	})

	// post-0.8.3.30 D §4 (F191): a removal answers for the binding it names.
	// The control (a bound path → 200, then 404 on get) runs first, so a 404
	// on the unbound path is the binding test and not an unreachable handler.
	removeAt := func(path string, expected *hash.Hash) (uint, string, error) {
		params, resource, err := tree.CreatePutRequestCAS(path, nil, expected)
		if err != nil {
			return 0, "", err
		}
		return sendPut(params, resource)
	}
	marker := func(tag string) (entity.Entity, error) {
		data, _ := ecf.Encode(map[string]string{"v": tag})
		return entity.NewEntity("system/validate/tree-remove-d", cbor.RawMessage(data))
	}
	getStatus := func(path string) (uint, error) {
		params, _ := types.GetRequestData{}.ToEntity()
		env, _, err := client.SendExecute(ctx, uri, "get", params, &types.ResourceTarget{Targets: []string{path}})
		if err != nil {
			return 0, err
		}
		status, _, _, err := extractStatusAndCode(env)
		return status, err
	}
	removeBase := base + "/remove-d"

	r.Run("put_remove_bound_200", func() CheckOutcome {
		path := removeBase + "/bound"
		ent, err := marker("bound")
		if err != nil {
			return FailCheck("build marker: " + err.Error())
		}
		if _, err := client.TreePut(ctx, path, ent); err != nil {
			return FailCheck("bind " + path + ": " + err.Error())
		}
		status, code, err := removeAt(path, nil)
		if err != nil {
			return FailCheck("removal send/recv: " + err.Error())
		}
		if status != 200 {
			return FailCheck(fmt.Sprintf("removal of a bound path answered %d/%q, want 200 (D §2 item 2)", status, code))
		}
		if st, err := getStatus(path); err != nil || st != 404 {
			return FailCheck(fmt.Sprintf("get after the removal answered %d (%v), want 404: the binding is still there", st, err))
		}
		return PassCheck("removal of a bound path → 200, and a get then answers 404")
	})
	r.Gate("put_remove_bound_200")

	r.Run("put_remove_unbound_404_not_found", func() CheckOutcome {
		path := removeBase + "/never-bound"
		status, code, err := removeAt(path, nil)
		if err != nil {
			return FailCheck("removal send/recv: " + err.Error())
		}
		if status != 404 || code != "not_found" {
			return FailCheck(fmt.Sprintf("removal of an unbound path the caller may write answered %d/%q, want 404/not_found (D §2 item 2: §3.3 has no success code for nothing was there)", status, code))
		}
		if st, err := getStatus(path); err != nil || st != 404 {
			return FailCheck(fmt.Sprintf("get after the refused removal answered %d (%v), want 404: the tree changed", st, err))
		}
		return PassCheck("removal of an unbound path → 404/not_found, tree unchanged")
	})

	// G-09p-1: `entity: null` is the removal `entity` absent is (core §3.9).
	// The member is sent present and null, never omitted, so a peer that
	// reads it as a write (and refuses it at admission) fails here.
	removeNullAt := func(path string) (uint, string, error) {
		data, err := ecf.Encode(map[string]cbor.RawMessage{"entity": {0xf6}})
		if err != nil {
			return 0, "", err
		}
		params, err := entity.NewEntity(types.TypeTreePutRequest, cbor.RawMessage(data))
		if err != nil {
			return 0, "", err
		}
		return sendPut(params, &types.ResourceTarget{Targets: []string{path}})
	}
	r.Run("put_remove_null_entity_bound_200", func() CheckOutcome {
		path := removeBase + "/null-bound"
		ent, err := marker("null-bound")
		if err != nil {
			return FailCheck("build marker: " + err.Error())
		}
		if _, err := client.TreePut(ctx, path, ent); err != nil {
			return FailCheck("bind " + path + ": " + err.Error())
		}
		status, code, err := removeNullAt(path)
		if err != nil {
			return FailCheck("null-entity removal send/recv: " + err.Error())
		}
		if status != 200 {
			return FailCheck(fmt.Sprintf("put with entity: null at a bound path answered %d/%q, want 200 (V7 §3.9: absent or null removes the binding)", status, code))
		}
		if st, err := getStatus(path); err != nil || st != 404 {
			return FailCheck(fmt.Sprintf("get after the null-entity removal answered %d (%v), want 404: the binding is still there", st, err))
		}
		return PassCheck("put with entity: null at a bound path → 200, and a get then answers 404")
	})
	r.Run("put_remove_null_entity_unbound_404_not_found", func() CheckOutcome {
		path := removeBase + "/null-never-bound"
		status, code, err := removeNullAt(path)
		if err != nil {
			return FailCheck("null-entity removal send/recv: " + err.Error())
		}
		if status != 404 || code != "not_found" {
			return FailCheck(fmt.Sprintf("put with entity: null at an unbound path answered %d/%q, want 404/not_found (V7 §3.9, §6.3: a removal answers for the binding it names)", status, code))
		}
		if st, err := getStatus(path); err != nil || st != 404 {
			return FailCheck(fmt.Sprintf("get after the refused null-entity removal answered %d (%v), want 404: the tree changed", st, err))
		}
		return PassCheck("put with entity: null at an unbound path → 404/not_found, tree unchanged")
	})

	// A caller that may not write a path: a child cap that writes only under
	// .../writable/, minted once on first use and shared by the path-first
	// rows below.
	var (
		child, childSig entity.Entity
		childErr        error
		childMinted     bool
	)
	putAs := func(path string, ent *entity.Entity, expected *hash.Hash) (uint, string, error) {
		if !childMinted {
			childMinted = true
			remote := string(client.RemotePeerID())
			child, childSig, childErr = buildAttenuatedChildCap(client, types.GrantEntry{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"/" + remote + "/" + removeBase + "/writable/*"}},
				Operations: types.CapabilityScope{Include: []string{"put", "get"}},
			})
		}
		if childErr != nil {
			return 0, "", fmt.Errorf("mint the write-scoped child cap: %w", childErr)
		}
		params, resource, err := tree.CreatePutRequestCAS(path, ent, expected)
		if err != nil {
			return 0, "", err
		}
		env, err := buildDelegatedExecute(client, child, childSig, uri, "put", params, resource)
		if err != nil {
			return 0, "", err
		}
		respEnv, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return 0, "", err
		}
		st, code, _, err := extractStatusAndCode(respEnv)
		return st, code, err
	}
	// The control for every path-first row: the child cap reaches the handler
	// and may remove what it covers, so a 403 is the path and not the cap.
	childReaches := func() (CheckOutcome, bool) {
		if st, code, err := putAs(removeBase+"/writable/never-bound", nil, nil); err != nil || st != 404 {
			return FailCheck(fmt.Sprintf("control: a removal the child cap may write, on an unbound path, answered %d/%q (%v), want 404 — the 403 rows are unattributable", st, code, err)), false
		}
		return CheckOutcome{}, true
	}
	// bindDenied binds a path the child cap may not write, through the
	// connection cap, and returns the bound entity and its cleanup.
	bindDenied := func(path, tag string) (entity.Entity, func(), error) {
		ent, err := marker(tag)
		if err != nil {
			return entity.Entity{}, func() {}, err
		}
		if _, err := client.TreePut(ctx, path, ent); err != nil {
			return entity.Entity{}, func() {}, fmt.Errorf("bind %s: %w", path, err)
		}
		return ent, func() { _, _ = client.TreeRemove(ctx, path) }, nil
	}
	// unchanged reports whether path still binds want after a refused put.
	unchanged := func(path string, want entity.Entity) (CheckOutcome, bool) {
		got, _, err := client.TreeGet(ctx, path)
		if err != nil || got.ContentHash != want.ContentHash {
			return FailCheck(fmt.Sprintf("a refused put changed the tree at %s (%v)", path, err)), false
		}
		return CheckOutcome{}, true
	}
	// Both shapes of put, so each order row drives a write and a removal.
	type putShape struct {
		name string
		ent  *entity.Entity
	}

	// The path check comes before the binding test: a caller that may not
	// write the path gets 403 whether or not it is bound, and learns nothing
	// about the tree.
	r.Run("put_remove_unwritable_403", func() CheckOutcome {
		if out, ok := childReaches(); !ok {
			return out
		}
		boundDenied := removeBase + "/denied/bound"
		ent, cleanup, err := bindDenied(boundDenied, "denied")
		if err != nil {
			return FailCheck(err.Error())
		}
		defer cleanup()
		for _, path := range []string{removeBase + "/denied/never-bound", boundDenied} {
			st, code, err := putAs(path, nil, nil)
			if err != nil {
				return FailCheck("removal send/recv: " + err.Error())
			}
			if st != 403 {
				return FailCheck(fmt.Sprintf("removal at %s by a caller that may not write it answered %d/%q, want 403 bound or not (D §1: the binding test runs after the path check)", path, st, code))
			}
		}
		if out, ok := unchanged(boundDenied, ent); !ok {
			return out
		}
		return PassCheck("removal by a caller that may not write the path → 403, bound and unbound alike; control: unbound and writable → 404")
	})

	// D DRAFT 2 §4, the row that tells the two orders apart. The zero hash
	// expects P unbound, so a precondition-first peer answers 409 on a bound P
	// and has told a caller that may not write P that it is bound.
	r.Run("put_unwritable_zero_hash_403", func() CheckOutcome {
		if out, ok := childReaches(); !ok {
			return out
		}
		boundDenied := removeBase + "/denied/zero-bound"
		bound, cleanup, err := bindDenied(boundDenied, "zero-bound")
		if err != nil {
			return FailCheck(err.Error())
		}
		defer cleanup()
		write, err := marker("zero-write")
		if err != nil {
			return FailCheck("build marker: " + err.Error())
		}
		zero := hash.Hash{}
		for _, path := range []string{boundDenied, removeBase + "/denied/zero-never-bound"} {
			for _, op := range []putShape{{"write", &write}, {"removal", nil}} {
				st, code, err := putAs(path, op.ent, &zero)
				if err != nil {
					return FailCheck(op.name + " send/recv: " + err.Error())
				}
				if st != 403 {
					return FailCheck(fmt.Sprintf("a %s at %s with the zero expected_hash, by a caller that may not write it, answered %d/%q, want 403 (D DRAFT 2 item 2: the path check runs before the precondition; a 409 on the bound path tells the caller it is bound)", op.name, path, st, code))
				}
			}
		}
		if out, ok := unchanged(boundDenied, bound); !ok {
			return out
		}
		return PassCheck("write and removal with the zero expected_hash, by a caller that may not write P → 403, P bound and unbound alike")
	})

	// D DRAFT 2 §4: on a bound P, the right hash and a wrong one both answer
	// 403, so the caller cannot confirm a guess at what is bound there.
	r.Run("put_unwritable_guessed_hash_403", func() CheckOutcome {
		if out, ok := childReaches(); !ok {
			return out
		}
		boundDenied := removeBase + "/denied/guessed-bound"
		bound, cleanup, err := bindDenied(boundDenied, "guessed-bound")
		if err != nil {
			return FailCheck(err.Error())
		}
		defer cleanup()
		other, err := marker("guessed-other")
		if err != nil {
			return FailCheck("build marker: " + err.Error())
		}
		for _, guess := range []struct {
			name string
			h    hash.Hash
		}{{"the bound entity's hash", bound.ContentHash}, {"a different hash", other.ContentHash}} {
			for _, op := range []putShape{{"write", &other}, {"removal", nil}} {
				h := guess.h
				st, code, err := putAs(boundDenied, op.ent, &h)
				if err != nil {
					return FailCheck(op.name + " send/recv: " + err.Error())
				}
				if st != 403 {
					return FailCheck(fmt.Sprintf("a %s on a bound path with %s in expected_hash, by a caller that may not write it, answered %d/%q, want 403 (D DRAFT 2 §1: an answer that varies with the guess confirms it)", op.name, guess.name, st, code))
				}
			}
		}
		if out, ok := unchanged(boundDenied, bound); !ok {
			return out
		}
		return PassCheck("write and removal on a bound P with the right or a wrong expected_hash, by a caller that may not write P → 403 both times")
	})

	// D DRAFT 3 §4 "admission before the precondition": a submission that is
	// not an entity fails on every retry, so it is refused as such before a
	// 409 tells the caller it lost a race it could win by retrying.
	r.Run("put_admission_before_the_precondition", func() CheckOutcome {
		path := base + "/admission-first"
		seed, err := marker("admission-seed")
		if err != nil {
			return FailCheck("build marker: " + err.Error())
		}
		if _, err := client.TreePut(ctx, path, seed); err != nil {
			return FailCheck("bind " + path + ": " + err.Error())
		}
		defer func() { _, _ = client.TreeRemove(ctx, path) }()
		stale, err := marker("admission-stale")
		if err != nil {
			return FailCheck("build marker: " + err.Error())
		}
		valid, err := marker("admission-valid")
		if err != nil {
			return FailCheck("build marker: " + err.Error())
		}
		tampered := valid
		tampered.ContentHash = stale.ContentHash // claims a hash its {type, data} does not have
		for _, c := range []struct {
			name       string
			ent        entity.Entity
			wantStatus uint
		}{{"control: a valid entity", valid, 409}, {"an entity that does not hash to its content_hash", tampered, 400}} {
			ent, expected := c.ent, stale.ContentHash
			params, resource, err := tree.CreatePutRequestCAS(path, &ent, &expected)
			if err != nil {
				return FailCheck("build put: " + err.Error())
			}
			status, code, err := sendPut(params, resource)
			if err != nil {
				return FailCheck(c.name + " send/recv: " + err.Error())
			}
			if status != c.wantStatus || code != "hash_mismatch" {
				return FailCheck(fmt.Sprintf("%s with a stale expected_hash on a bound path the caller may write answered %d/%q, want %d/hash_mismatch (D DRAFT 3 item 2: admission, then the precondition)", c.name, status, code, c.wantStatus))
			}
		}
		if got, _, err := client.TreeGet(ctx, path); err != nil || got.ContentHash != seed.ContentHash {
			return FailCheck(fmt.Sprintf("a refused put changed the tree at %s (%v)", path, err))
		}
		return PassCheck("a tampered entity with a stale expected_hash → 400/hash_mismatch; control: a valid entity with the same → 409/hash_mismatch")
	})

	r.Run("put_remove_cas_unbound_409", func() CheckOutcome {
		ent, err := marker("cas")
		if err != nil {
			return FailCheck("build marker: " + err.Error())
		}
		expected := ent.ContentHash
		status, code, err := removeAt(removeBase+"/cas-never-bound", &expected)
		if err != nil {
			return FailCheck("removal send/recv: " + err.Error())
		}
		if status != 409 || code != "hash_mismatch" {
			return FailCheck(fmt.Sprintf("removal with a non-zero expected_hash on an unbound path answered %d/%q, want 409/hash_mismatch (D §2 item 2: the precondition is checked before the binding test; §3.9)", status, code))
		}
		return PassCheck("removal with a non-zero expected_hash on an unbound path → 409/hash_mismatch")
	})

	return r.Results()
}

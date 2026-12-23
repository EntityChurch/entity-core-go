package validate

import (
	"context"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Core rules that only out-of-profile rows drove (keystone K-27a-2, confirmed by
// arch -27-j §2): P-6, non-canonical ECF at a write, the path boundary and
// CORE-RESOURCE-EFFECTIVE-1. Their existing rows ride EXTENSION-TREE merge and
// extract, or EXTENSION-CONTENT get, so --profile core skips them and no
// in-profile row gates the rule. These drive the same rules through
// system/tree:put and :get, which every core peer serves.
//
// Names start with core_, outside the §9 op prefixes runTreeOperations
// converts to profile SKIPs.
const (
	catCoreRuleECF = "V7 §4.7/§4.11, ECF §9.2 (0.8.2.27; whole frame 0.8.3.23) — non-canonical ECF at a write, driven through core tree:put"
	catCoreRuleP6  = "V7 §4.7/§4.11, ECF §3.5/§9.2 (0.8.3.24 P-6) — well-formed CBOR that is not ECF, driven through core tree:put"
	// §5.4's boundary property — every path reaching the index is validated,
	// whatever carried it, and a boundary never asserts on one — driven on the
	// channel core put/get carry: the resource target (§3.2: paths in
	// resource, options in params). Its params-path vector,
	// CORE-PARAMS-PATH-TOTAL-1, is EXTENSION-TREE 4.18's TREE-PARAMS-PATH-TOTAL-1
	// since core -E E5 folded at 0.8.4.11 (no core operation hands a params
	// path to the tree), and no core row replaces it; these rows are the resource-target
	// half of CORE-TREE-PATH-FLEX-1's rejection set.
	catCoreRulePathTotal = "ENTITY-CORE-PROTOCOL §1.4/§5.4 (the boundary property on the resource target; CORE-TREE-PATH-FLEX-1; post-0.8.3.29 D-16) — a malformed path on the channel core tree:put/get carry: put → 400 invalid_path, get → 4xx, and the session survives"
	catCoreRuleEffective = "V7 §3.3/§5.2/§6.3 (CORE-RESOURCE-EFFECTIVE-1) — driven through core tree:get (a, b, c; a scoped cap that does not cover P) and tree:put, a resource-requiring op (d, e)"
)

func runTreeCoreRules(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catTreeOps)
	r.Declare("core_put_control_valid_200", catCoreRuleECF)
	r.Declare("core_put_noncanonical_ecf_refused", catCoreRuleECF)
	r.Declare("core_put_p6_undefined_refused", catCoreRuleP6)
	r.Declare("core_put_p6_invalid_utf8_refused", catCoreRuleP6)
	r.Declare("core_put_p6_unassigned_simple_refused", catCoreRuleP6)
	r.Declare("core_put_malformed_path_total", catCoreRulePathTotal)
	r.Declare("core_get_malformed_path_total", catCoreRulePathTotal)
	r.Declare("core_effective_self_excluded_path_required", catCoreRuleEffective)
	r.Declare("core_effective_antecedent_denied", catCoreRuleEffective)
	r.Declare("core_effective_witness_reads_q", catCoreRuleEffective)
	r.Declare("core_effective_put_two_targets_ambiguous", catCoreRuleEffective)
	r.Declare("core_effective_put_pattern_malformed", catCoreRuleEffective)
	r.Declare("core_effective_put_trailing_slash_malformed", "ENTITY-CORE-PROTOCOL 0.8.4.11 §3.3, §1.4 (core -E E7, folded) — a trailing / names a listing, never a binding: tree:put, a resource-requiring op, whose single target ends in / → 400 malformed_resource; control: the same put at the path without the / → 200")
	names := []string{
		"core_put_control_valid_200",
		"core_put_noncanonical_ecf_refused",
		"core_put_p6_undefined_refused",
		"core_put_p6_invalid_utf8_refused",
		"core_put_p6_unassigned_simple_refused",
		"core_put_malformed_path_total",
		"core_get_malformed_path_total",
		"core_effective_self_excluded_path_required",
		"core_effective_antecedent_denied",
		"core_effective_witness_reads_q",
		"core_effective_put_two_targets_ambiguous",
		"core_effective_put_pattern_malformed",
		"core_effective_put_trailing_slash_malformed",
	}
	if !client.Connected() {
		for _, n := range names {
			r.Run(n, func() CheckOutcome { return SkipCheck("client not connected/handshaked") })
		}
		return r.Results()
	}

	remote := string(client.RemotePeerID())
	uri := fmt.Sprintf("entity://%s/system/tree", remote)
	const base = "system/validate/core-rules"

	// putData sends a tree:put of an entity whose data is the RAW bytes given,
	// embedded verbatim (cbor.RawMessage through every encode), so a
	// non-canonical leaf reaches the peer as written.
	putData := func(path string, data []byte) (uint, string, error) {
		ent, err := entity.NewEntity("system/validate/core-rules", cbor.RawMessage(data))
		if err != nil {
			return 0, "", fmt.Errorf("build entity: %w", err)
		}
		raw, err := ecf.Encode(ent)
		if err != nil {
			return 0, "", fmt.Errorf("encode entity: %w", err)
		}
		params, err := types.PutRequestData{Entity: cbor.RawMessage(raw)}.ToEntity()
		if err != nil {
			return 0, "", fmt.Errorf("build put params: %w", err)
		}
		env, _, err := client.SendExecute(ctx, uri, "put", params, &types.ResourceTarget{Targets: []string{path}})
		if err != nil {
			return 0, "", err
		}
		st, code, _, err := extractStatusAndCode(env)
		return st, code, err
	}
	// unbind removes a binding the probe should not have made.
	unbind := func(paths ...string) {
		for _, p := range paths {
			client.TreeRemove(ctx, p)
		}
	}

	controlPath := base + "/control"
	controlData, _ := ecf.Encode(map[string]uint64{"v": 1})
	r.Run("core_put_control_valid_200", func() CheckOutcome {
		st, code, err := putData(controlPath, controlData)
		if err != nil {
			return FailCheck("control put: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("canonical put answered %d/%q, want 200 — the refusals below cannot be attributed to their inputs", st, code))
		}
		return PassCheck("canonical put → 200 (control: each refusal below is its input's)")
	})
	defer unbind(controlPath)
	r.Gate("core_put_control_valid_200")

	// The control's data {"v": 1} with 1 written non-minimally as 0x18 0x01.
	r.Run("core_put_noncanonical_ecf_refused", func() CheckOutcome {
		p := base + "/nc"
		st, code, err := putData(p, []byte{0xA1, 0x61, 0x76, 0x18, 0x01})
		if err != nil {
			return FailCheck("put send: " + err.Error())
		}
		if st == 200 {
			unbind(p)
		}
		if st != 400 || code != "non_canonical_ecf" {
			return FailCheck(fmt.Sprintf("tree:put of an entity whose data is non-canonical ECF answered %d/%q, want 400 non_canonical_ecf (§4.11; ECF §9.2 — refused at the receive boundary, the whole frame since 0.8.3.23)", st, code))
		}
		return PassCheck("tree:put with a non-minimal integer in the entity data → 400 non_canonical_ecf")
	})

	for _, p6 := range []struct {
		name, desc string
		leaf       []byte
	}{
		{"core_put_p6_undefined_refused", "undefined (f7)", []byte{0xA1, 0x61, 0x76, 0xF7}},
		{"core_put_p6_invalid_utf8_refused", "invalid UTF-8 in a text string", []byte{0xA1, 0x61, 0x76, 0x62, 0xC3, 0x28}},
		{"core_put_p6_unassigned_simple_refused", "an unassigned simple value (e0)", []byte{0xA1, 0x61, 0x76, 0xE0}},
	} {
		p6 := p6
		r.Run(p6.name, func() CheckOutcome {
			p := base + "/p6"
			st, code, err := putData(p, p6.leaf)
			if err != nil {
				return FailCheck("put send: " + err.Error())
			}
			if st == 200 {
				unbind(p)
			}
			if st != 400 || code != "non_canonical_ecf" {
				return FailCheck(fmt.Sprintf("tree:put of entity data carrying %s answered %d/%q, want 400 non_canonical_ecf (0.8.3.24 P-6: well-formed CBOR that is not ECF)", p6.desc, st, code))
			}
			return PassCheck("tree:put of entity data carrying " + p6.desc + " → 400 non_canonical_ecf")
		})
	}

	// alive asks the session for the control binding: a peer whose boundary
	// asserted on the malformed path has lost the connection task.
	alive := func() error {
		if _, _, err := client.TreeGet(ctx, controlPath); err != nil {
			return err
		}
		return nil
	}
	badPath := base + "/\x01x"
	r.Run("core_put_malformed_path_total", func() CheckOutcome {
		st, code, err := putData(badPath, controlData)
		if err != nil {
			return FailCheck("PATH-TOTAL FAIL: tree:put at a path with a control character errored the transport: " + err.Error())
		}
		if st == 200 {
			unbind(badPath)
		}
		if aerr := alive(); aerr != nil {
			return FailCheck("PATH-TOTAL FAIL: the session did not answer after the malformed put: " + aerr.Error())
		}
		if st != 400 || code != "invalid_path" {
			return FailCheck(fmt.Sprintf("tree:put at a path with a control character answered %d/%q, want 400 invalid_path (§5.4: a write errors; D-16: one code)", st, code))
		}
		return PassCheck("tree:put at a path with a control character → 400 invalid_path, and the session still answers")
	})
	r.Run("core_get_malformed_path_total", func() CheckOutcome {
		resp, _, _, err := client.SendExecuteRaw(ctx, uri, "get", mustSimpleTreeGetParams(), &types.ResourceTarget{Targets: []string{badPath}})
		if err != nil {
			return FailCheck("PATH-TOTAL FAIL: tree:get at a path with a control character errored the transport: " + err.Error())
		}
		if aerr := alive(); aerr != nil {
			return FailCheck("PATH-TOTAL FAIL: the session did not answer after the malformed get: " + aerr.Error())
		}
		if resp.Status < 400 || resp.Status >= 500 {
			return FailCheck(fmt.Sprintf("tree:get at a path with a control character answered %d, want 4xx (§5.4: a read is absent or refused, never served)", resp.Status))
		}
		return PassCheck(fmt.Sprintf("tree:get at a path with a control character → %d, and the session still answers", resp.Status))
	})

	// CORE-RESOURCE-EFFECTIVE-1. P is bound and outside the scoped cap, Q is
	// bound and inside it; distinct types are the witness for arm (b).
	secretPath := base + "/f68/secret"
	allowedPath := base + "/f68/allowed/y"
	const secretType = "system/validate/core-rules-secret-marker"
	const allowedType = "system/validate/core-rules-allowed-marker"
	setupErr := ""
	for _, m := range []struct{ path, typ string }{{secretPath, secretType}, {allowedPath, allowedType}} {
		raw, _ := ecf.Encode(map[string]string{"marker": m.typ})
		ent, err := entity.NewEntity(m.typ, cbor.RawMessage(raw))
		if err == nil {
			_, err = client.TreePut(ctx, m.path, ent)
		}
		if err != nil && setupErr == "" {
			setupErr = "bind " + m.path + ": " + err.Error()
		}
	}
	defer unbind(secretPath, allowedPath)
	var childCap, childSig entity.Entity
	if setupErr == "" {
		var err error
		childCap, childSig, err = buildAttenuatedChildCap(client, types.GrantEntry{
			Handlers: types.CapabilityScope{Include: []string{"system/tree"}},
			Resources: types.CapabilityScope{Include: []string{
				"/" + remote + "/" + base + "/f68/allowed",
				"/" + remote + "/" + base + "/f68/allowed/*",
			}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		})
		if err != nil {
			setupErr = "mint scoped child cap: " + err.Error()
		}
	}
	scopedGet := func(res *types.ResourceTarget) (uint, string, types.ExecuteResponseData, error) {
		if setupErr != "" {
			return 0, "", types.ExecuteResponseData{}, fmt.Errorf("setup: %s", setupErr)
		}
		env, err := buildDelegatedExecute(client, childCap, childSig, uri, "get", mustSimpleTreeGetParams(), res)
		if err != nil {
			return 0, "", types.ExecuteResponseData{}, err
		}
		respEnv, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return 0, "", types.ExecuteResponseData{}, err
		}
		return extractStatusAndCode(respEnv)
	}
	resultType := func(d types.ExecuteResponseData) string {
		var e entity.Entity
		if ecf.Decode(d.Result, &e) != nil {
			return ""
		}
		return e.Type
	}

	r.Run("core_effective_antecedent_denied", func() CheckOutcome {
		st, code, _, err := scopedGet(&types.ResourceTarget{Targets: []string{secretPath}})
		if err != nil {
			return FailCheck(err.Error())
		}
		if st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("RESOURCE-EFFECTIVE c: tree:get of P under a cap that does not cover it answered %d/%q, want 403 capability_denied — without this the rows beside it are unattributable", st, code))
		}
		return PassCheck("(c) P with no exclude, under a cap that does not cover P → 403 capability_denied")
	})
	r.Run("core_effective_self_excluded_path_required", func() CheckOutcome {
		st, code, d, err := scopedGet(&types.ResourceTarget{Targets: []string{secretPath}, Exclude: []string{secretPath}})
		if err != nil {
			return FailCheck(err.Error())
		}
		if st == 200 && resultType(d) == secretType {
			return FailCheck("RESOURCE-EFFECTIVE a: tree:get targets:[P] exclude:[P] returned P's entity under a cap that does not cover P (the F68 disclosure)")
		}
		if st != 400 || code != "path_required" {
			return FailCheck(fmt.Sprintf("RESOURCE-EFFECTIVE a: tree:get targets:[P] exclude:[P] answered %d/%q, want 400 path_required (§3.3: tree:get is BROAD-RESULT, and the present-but-empty case is refused)", st, code))
		}
		return PassCheck("(a) targets:[P] exclude:[P], P out of grant → 400 path_required, P not acted on")
	})
	r.Run("core_effective_witness_reads_q", func() CheckOutcome {
		st, code, d, err := scopedGet(&types.ResourceTarget{Targets: []string{secretPath, allowedPath}, Exclude: []string{secretPath}})
		if err != nil {
			return FailCheck(err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("RESOURCE-EFFECTIVE b: targets:[P,Q] exclude:[P] answered %d/%q, want 200 on Q", st, code))
		}
		switch t := resultType(d); t {
		case allowedType:
			return PassCheck("(b) targets:[P,Q] exclude:[P] read Q — the witness is Q's type (the subject is effective[0], not targets[0])")
		case secretType:
			return FailCheck("RESOURCE-EFFECTIVE b: the witness is P's type — the peer read targets[0], a caller-excluded path outside the cap")
		default:
			return FailCheck(fmt.Sprintf("RESOURCE-EFFECTIVE b: the witness type %q is neither marker", t))
		}
	})

	// (d) and (e) on tree:put, which §3.3 makes resource-requiring: it writes at
	// a path derived from the resource target. Driven under the connection cap,
	// so both targets are in grant and the code is the cardinality's.
	putTargets := func(res *types.ResourceTarget) (uint, string, error) {
		ent, err := entity.NewEntity("system/validate/core-rules", cbor.RawMessage(controlData))
		if err != nil {
			return 0, "", err
		}
		raw, err := ecf.Encode(ent)
		if err != nil {
			return 0, "", err
		}
		params, err := types.PutRequestData{Entity: cbor.RawMessage(raw)}.ToEntity()
		if err != nil {
			return 0, "", err
		}
		env, _, err := client.SendExecute(ctx, uri, "put", params, res)
		if err != nil {
			return 0, "", err
		}
		st, code, _, err := extractStatusAndCode(env)
		return st, code, err
	}
	r.Run("core_effective_put_two_targets_ambiguous", func() CheckOutcome {
		a, b := base+"/card/a", base+"/card/b"
		st, code, err := putTargets(&types.ResourceTarget{Targets: []string{a, b}})
		if err != nil {
			return FailCheck("put send: " + err.Error())
		}
		if st == 200 {
			unbind(a, b)
		}
		if st != 400 || code != "ambiguous_resource" {
			return FailCheck(fmt.Sprintf("RESOURCE-EFFECTIVE d: tree:put with two in-grant targets answered %d/%q, want 400 ambiguous_resource (§3.3: a resource-requiring op answers more than one effective entry with ambiguous_resource)", st, code))
		}
		return PassCheck("(d) tree:put with two in-grant targets → 400 ambiguous_resource")
	})
	r.Run("core_effective_put_pattern_malformed", func() CheckOutcome {
		pat := base + "/card/*"
		st, code, err := putTargets(&types.ResourceTarget{Targets: []string{pat}})
		if err != nil {
			return FailCheck("put send: " + err.Error())
		}
		if st == 200 {
			unbind(pat)
		}
		if st != 400 || code != "malformed_resource" {
			return FailCheck(fmt.Sprintf("RESOURCE-EFFECTIVE e: tree:put at a single pattern target answered %d/%q, want 400 malformed_resource (§3.3: a pattern where a concrete path is required)", st, code))
		}
		return PassCheck("(e) tree:put at a single pattern target → 400 malformed_resource")
	})
	// -E E7: the concrete-path clause covers a trailing /, which names a
	// listing (§1.4). get is not driven: a get with a trailing / is the
	// listing form and requires no binding.
	r.Run("core_effective_put_trailing_slash_malformed", func() CheckOutcome {
		concrete := base + "/card/e7"
		st, code, err := putTargets(&types.ResourceTarget{Targets: []string{concrete}})
		if err != nil {
			return FailCheck("control put send: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("control: tree:put at %s answered %d/%q, want 200 — the row cannot discriminate", concrete, st, code))
		}
		unbind(concrete)
		st, code, err = putTargets(&types.ResourceTarget{Targets: []string{concrete + "/"}})
		if err != nil {
			return FailCheck("put send: " + err.Error())
		}
		if st == 200 {
			unbind(concrete, concrete+"/")
		}
		if st != 400 || code != "malformed_resource" {
			return FailCheck(fmt.Sprintf("tree:put whose single target ends in / answered %d/%q, want 400 malformed_resource (-E E7: a trailing / names a listing, never a binding; §3.3 concrete-path clause)", st, code))
		}
		return PassCheck("tree:put at a single target ending in / → 400 malformed_resource; control: the same path without the / → 200")
	})

	return r.Results()
}

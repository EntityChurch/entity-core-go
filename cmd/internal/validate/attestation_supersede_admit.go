package validate

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// rowAttSupersedePreviousNotHeld: supersede's previous_hash is a hash the
// caller names. It is admitted by supplied or readable, and an inadmissible
// one is answered exactly as one not held, so supersede is not a probe of
// which attestations the peer holds.
const rowAttSupersedePreviousNotHeld = "attestation_supersede_inadmissible_previous_answers_as_not_held"

const attSupersedeAdmitRef = "ENTITY-CORE-PROTOCOL §6.8 (a hash the request names is authority to nothing; an inadmissible hash is answered as a hash not held: the same status, code and body, at the same step), EXTENSION-ATTESTATION §6.2 previous_hash, as arch ROUTING-2026-12-09-q §5 rules it — supersede naming an attestation the peer holds but the request neither carries nor names a path to answers exactly as supersede naming one never held, each arm's own hash and path masked; controls: the held attestation carried in included → 200, and named by its own binding as the resource → 200. The not-held code is undefined in the spec (filed, B-507), so the row compares the two answers and names no code"

// probeAttSupersedePreviousNotHeld drives the row. A is an attestation the
// peer holds, bound at its own path P_A. Two arms, each to a fresh resource
// path the caller may write and with nothing carried:
//
//   - not held: previous_hash names an attestation never sent to the peer;
//   - held, inadmissible: previous_hash names A. The request names one path,
//     its resource, and A is not bound there; the peer never searches for the
//     path A is bound at (§6.8), and that it holds A admits it for no one.
//
// The two answers must be one answer: status, and the whole result entity
// with each arm's own previous_hash and resource path masked. Then the
// controls, so a refusal is the admission rule and not a supersede that
// fails for A in general: A carried in included (supplied) → 200, and A
// named by its own binding as the resource (readable) → 200.
//
// Mutation shown red: go before arch -09-q §5 loaded previous_hash from the
// store, so the held arm answered 200 and the not-held arm 404.
func probeAttSupersedePreviousNotHeld(ctx context.Context, client *PeerClient) CheckOutcome {
	uri := fmt.Sprintf("entity://%s/system/attestation", client.RemotePeerID())
	base := fmt.Sprintf("test/c-attestation/supersede-admit-%d", time.Now().UnixNano())
	pA := base + "/a"

	_, a, err := cAttestation(client, "supersede-admit-held")
	if err != nil {
		return FailCheck(err.Error())
	}
	_, never, err := cAttestation(client, "supersede-admit-never")
	if err != nil {
		return FailCheck(err.Error())
	}
	st, code, err := putEntityAt(ctx, client, pA, a, nil)
	if err != nil {
		return FailCheck("bind A: " + err.Error())
	}
	if uncovered(st, code) {
		return SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — unmeasured", pA, st, code))
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("bind A at %s: tree:put answered %d/%q, want 200", pA, st, code))
	}
	defer cleanupPath(pA, ctx, client)

	supersede := func(path string, previous hash.Hash, inc map[hash.Hash]entity.Entity) (uint, string, cbor.RawMessage, error) {
		params, err := types.AttestationSupersedeRequestData{PreviousHash: previous,
			Properties: map[string]cbor.RawMessage{"c": mustCBOR(path)}}.ToEntity()
		if err != nil {
			return 0, "", nil, err
		}
		env, _, err := client.SendExecuteWithIncluded(ctx, uri, "supersede", params,
			&types.ResourceTarget{Targets: []string{path}}, inc)
		if err != nil {
			return 0, "", nil, err
		}
		st, code, rd, err := extractStatusAndCode(env)
		return st, code, rd.Result, err
	}

	type arm struct {
		name, path string
		previous   hash.Hash
	}
	arms := []arm{
		{"not held", base + "/never", never.ContentHash},
		{"held, not supplied, not bound at the resource", base + "/held", a.ContentHash},
	}
	var answers []string
	for _, x := range arms {
		st, code, result, err := supersede(x.path, x.previous, nil)
		cleanupPath(x.path, ctx, client)
		if err != nil {
			return FailCheck(x.name + ": " + err.Error())
		}
		if uncovered(st, code) {
			return SkipCheck(fmt.Sprintf("the connection cap does not cover attestation:supersede at %s (%d/%q) — unmeasured", x.path, st, code))
		}
		if st == 200 {
			return FailCheck(fmt.Sprintf("%s: supersede naming previous_hash %s at %s answered 200 — the request neither carries it nor names a path it is bound at, so it is not admitted (%s)", x.name, x.previous, x.path, attSupersedeAdmitRef))
		}
		body, err := maskedAnswer(result, x.previous, x.path, string(client.RemotePeerID()))
		if err != nil {
			return FailCheck(x.name + ": " + err.Error())
		}
		answers = append(answers, fmt.Sprintf("%d %s", st, body))
	}
	if answers[0] != answers[1] {
		return FailCheck(fmt.Sprintf("supersede answers a held attestation the request may not read differently from one never held — not held: %s; held: %s. The answer tells the caller what the peer holds (%s)", answers[0], answers[1], attSupersedeAdmitRef))
	}

	// Controls: the same A is admitted when supplied, and when readable.
	supplied := base + "/supplied"
	st, code, _, err = supersede(supplied, a.ContentHash, map[hash.Hash]entity.Entity{a.ContentHash: a})
	cleanupPath(supplied, ctx, client)
	if err != nil {
		return FailCheck("control, supplied: " + err.Error())
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("control: supersede of A carried in included answered %d/%q, want 200 (supplied admits it) — the refusals above are unattributable", st, code))
	}
	st, code, _, err = supersede(pA, a.ContentHash, nil)
	if err != nil {
		return FailCheck("control, readable: " + err.Error())
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("control: supersede of A named by its own binding %s as the resource answered %d/%q, want 200 (readable admits it) — the refusals above are unattributable", pA, st, code))
	}
	return PassCheck(fmt.Sprintf("held-but-inadmissible and never-held previous_hash answer alike (%s); A supplied → 200, A readable at its own binding → 200", answers[0]))
}

// maskedAnswer renders a result entity with the arm's own inputs masked: the
// previous_hash (as bytes and in its hex forms) and the resource path (as
// sent and in its absolute form). What is left is what the two arms must
// agree on.
func maskedAnswer(result cbor.RawMessage, h hash.Hash, path, remotePeer string) (string, error) {
	if len(result) == 0 {
		return "<no result>", nil
	}
	var e entity.Entity
	if err := ecf.Decode(result, &e); err != nil {
		return "", fmt.Errorf("result does not decode as an entity: %w", err)
	}
	var data interface{}
	if len(e.Data) > 0 {
		if err := cbor.Unmarshal(e.Data, &data); err != nil {
			return "", fmt.Errorf("result data does not decode: %w", err)
		}
	}
	strs := []string{hex.EncodeToString(h.Bytes()), hex.EncodeToString(h.EffectiveDigest()), h.String(),
		"/" + remotePeer + "/" + path, path}
	var render func(v interface{}) string
	render = func(v interface{}) string {
		switch t := v.(type) {
		case string:
			for _, s := range strs {
				t = strings.ReplaceAll(t, s, "<own>")
				t = strings.ReplaceAll(t, strings.ToUpper(s), "<own>")
			}
			return fmt.Sprintf("%q", t)
		case []byte:
			if bytes.Equal(t, h.Bytes()) || bytes.Equal(t, h.EffectiveDigest()) {
				return "<own>"
			}
			return hex.EncodeToString(t)
		case map[interface{}]interface{}:
			var parts []string
			for k, val := range t {
				parts = append(parts, render(k)+":"+render(val))
			}
			sort.Strings(parts)
			return "{" + strings.Join(parts, ",") + "}"
		case []interface{}:
			parts := make([]string, len(t))
			for i, val := range t {
				parts[i] = render(val)
			}
			return "[" + strings.Join(parts, ",") + "]"
		default:
			return fmt.Sprintf("%v", t)
		}
	}
	return e.Type + " " + render(data), nil
}

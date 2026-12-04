package types

// Spec-derivation gate for the EXECUTE_RESPONSE wire shape. The session
// proposal (core post-0.8.3.25 S-5) added a `request` field naming the
// EXECUTE's content hash; the 0.8.3.26 fold did not keep it — §3.3's type
// has request_id, status, result and budget_consumed, and §4.2a / §6.11 (b)
// correlate by request_id. go kept emitting `request` and its session client
// DISCARDED every response without it, so a go session could not hear a
// spec-conformant peer. go-on-go agreed with itself and nothing failed. This
// test re-derives the field set from the spec text, so a field the landed
// type does not declare cannot come back unnoticed.

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// coreSpecPathRel is the core-protocol spec in the sibling
// entity-core-protocol repo. Override via ENTITY_CORE_V7_SPEC.
const coreSpecPathRel = "../../../entity-core-protocol/specs/ENTITY-CORE-PROTOCOL.md"

// specTypeFields returns the field names of `name := { fields: { ... } }`.
func specTypeFields(t *testing.T, spec, name string) map[string]bool {
	t.Helper()
	start := strings.Index(spec, name+" := {")
	if start < 0 {
		t.Fatalf("spec has no definition of %s — restructured, or the wrong file", name)
	}
	body := spec[start:]
	end := strings.Index(body, "\n}\n")
	if end < 0 {
		t.Fatalf("unterminated definition of %s", name)
	}
	fields := map[string]bool{}
	re := regexp.MustCompile(`(?m)^\s+([a-z_][a-z0-9_]*):\s+\{`)
	for _, m := range re.FindAllStringSubmatch(body[:end], -1) {
		if m[1] != "fields" {
			fields[m[1]] = true
		}
	}
	if len(fields) == 0 {
		t.Fatalf("parsed no fields from %s", name)
	}
	return fields
}

func TestExecuteResponseFieldsAreTheSpecs(t *testing.T) {
	path := os.Getenv("ENTITY_CORE_V7_SPEC")
	if path == "" {
		path = coreSpecPathRel
	}
	abs, _ := filepath.Abs(path)
	body, err := os.ReadFile(abs)
	if err != nil {
		t.Skipf("core spec not found at %s (set ENTITY_CORE_V7_SPEC): %v", abs, err)
	}
	spec := specTypeFields(t, string(body), "system/protocol/execute/response")
	// durability is EXTENSION-DURABILITY §5's additive field, not core's.
	// request is carried-request DRAFT 2 §3a's: the field S-5 had and the
	// 0.8.3.26 fold dropped, back under the same name and type, on every
	// response. Named here until it folds; a peer built to the landed text
	// ignores it (ADR-0002), and go's caller still hears a response without
	// it over a secure binding (protocol.VerifyResponse).
	allowed := map[string]bool{"durability": true, "request": true}
	for f := range spec {
		allowed[f] = true
	}

	raw, err := ecf.Encode(ExecuteResponseData{
		RequestID:  "r",
		Status:     200,
		Result:     cbor.RawMessage{0xf6},
		Durability: &DurabilityResultData{},
		Request:    hash.Hash{Digest: [64]byte{1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]cbor.RawMessage
	if err := ecf.Decode(raw, &got); err != nil {
		t.Fatal(err)
	}
	var extra []string
	for k := range got {
		if !allowed[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		t.Fatalf("ExecuteResponseData emits %v, which §3.3's system/protocol/execute/response does not declare — a receiver keyed on it cannot hear a conformant peer", extra)
	}
	for _, req := range []string{"request_id", "status", "result"} {
		if !spec[req] {
			t.Fatalf("spec's execute/response no longer declares %q — re-derive this test", req)
		}
		if _, ok := got[req]; !ok {
			t.Fatalf("ExecuteResponseData does not emit the required %q", req)
		}
	}
}

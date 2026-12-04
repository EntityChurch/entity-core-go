package types

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// TestExecuteDataTypesOnlyTheSpecMembers is D-9 (amendment
// PROPOSAL-POST-0.8.3.28 DRAFT 2; §2.10) as a gate: ExecuteDataFromEntity's
// typed decode is core member types, so every member it types must be one
// §3.2's system/protocol/execute declares. An extension's member rides in
// ExecuteData too, and must then be held raw in executeDecode, or the core
// judges it and answers one input with a code that depends on which
// extensions a peer runs. Until 2026-10-18 deliver_token and
// durability_request were typed there. It also checks the converse: every
// member §3.2 declares is one ExecuteData types.
//
// With the spec missing it SKIPs, naming the path, as the response test
// beside it does; the gate's pass 0b reads the same file and fails closed.
func TestExecuteDataTypesOnlyTheSpecMembers(t *testing.T) {
	path := os.Getenv("ENTITY_CORE_V7_SPEC")
	if path == "" {
		path = coreSpecPathRel
	}
	abs, _ := filepath.Abs(path)
	body, err := os.ReadFile(abs)
	if err != nil {
		t.Skipf("core spec not found at %s (set ENTITY_CORE_V7_SPEC): %v", abs, err)
	}
	spec := specTypeFields(t, string(body), "system/protocol/execute")

	tag := func(f reflect.StructField) string {
		return strings.Split(f.Tag.Get("cbor"), ",")[0]
	}
	raw := map[string]bool{}
	rt := reflect.TypeOf(executeDecode{})
	rawMessage := reflect.TypeOf(cbor.RawMessage{})
	for i := 0; i < rt.NumField(); i++ {
		if f := rt.Field(i); !f.Anonymous && f.Type == rawMessage {
			raw[tag(f)] = true
		}
	}

	typed := map[string]bool{}
	var judged []string
	et := reflect.TypeOf(ExecuteData{})
	for i := 0; i < et.NumField(); i++ {
		name := tag(et.Field(i))
		if name == "" || name == "-" {
			continue
		}
		typed[name] = true
		if !spec[name] && !raw[name] {
			judged = append(judged, name)
		}
	}
	sort.Strings(judged)
	if len(judged) > 0 {
		t.Fatalf("ExecuteData types %v, which §3.2's system/protocol/execute does not declare, and executeDecode does not hold them raw — core member types would judge an extension's member (D-9)", judged)
	}
	var untyped []string
	for name := range spec {
		if !typed[name] {
			untyped = append(untyped, name)
		}
	}
	sort.Strings(untyped)
	if len(untyped) > 0 {
		t.Fatalf("§3.2 declares %v and ExecuteData does not type it — member types cannot judge a member go never reads", untyped)
	}
}

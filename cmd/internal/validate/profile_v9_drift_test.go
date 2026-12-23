package validate

// Drift gate for §10.3 of PROPOSAL-V7-V7.74-CORE-EXTENSIBILITY-BOUNDARY:
// re-derive the core-profile category set from V7 §9.0 (the spec's
// authoritative prose enumeration) and fail if the hand-maintained
// `coreProfileCategories` map in profile.go drifts. Kills F26's
// retroactive-drift risk surfaced in v7.72 cohort review.
//
// Until keystone ships a structured spec-data snapshot (called out in
// the proposal as the long-term machine-readable source), the test
// parses the §9.0 prose: it reads the core-protocol spec, finds the
// "Runs the core-profile category set:" sentence in §9.0, extracts the
// back-ticked category names, and diffs the set against
// `coreProfileCategories`.
//
// The spec is in a sibling repo (../entity-core-protocol — the V8 split
// moved the core protocol floor there; the old ../entity-core-architecture
// path pointed at the STALE pre-split repo and this test silently SKIPped
// against it for as long as it did). If it isn't checked out — Go-only
// consumer of this module, vendored release tarball, CI without the sibling
// — the test SKIPs with a pointer rather than failing. The hand-maintained
// map stays the source of truth at runtime; this test is a guard against
// silent drift, not a runtime dependency.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// v7SpecPathRel is the relative path from this package to the core-protocol
// spec in the sibling entity-core-protocol repo (§9.0 lives here post-V8-split).
// Override via ENTITY_CORE_V7_SPEC.
const v7SpecPathRel = "../../../../entity-core-protocol/specs/ENTITY-CORE-PROTOCOL.md"

// coreProfileRuledAheadOfSpec names the categories the map carries on a
// ruling that §9.0's text does not yet say, each with the ruling. The test
// fails the day §9.0 names one, so an entry here cannot outlive its fold.
//
// Empty since 2026-10-16: session_layer (core post-0.8.3.25 B C-11, ruled
// 2026-10-13) folded into §9.0.
var coreProfileRuledAheadOfSpec = map[string]string{}

// TestCoreProfileCategoriesMatchSpec extracts the core-profile category
// set from V7 §9.0 prose and asserts it equals `coreProfileCategories`.
// Drift on either side fails the test; the V7 §9.0 enumeration wins.
func TestCoreProfileCategoriesMatchSpec(t *testing.T) {
	path := os.Getenv("ENTITY_CORE_V7_SPEC")
	if path == "" {
		path = v7SpecPathRel
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Skipf("resolve V7 spec path %q: %v (set ENTITY_CORE_V7_SPEC to override)", path, err)
	}
	body, err := os.ReadFile(abs)
	if err != nil {
		t.Skipf("V7 spec not found at %s (set ENTITY_CORE_V7_SPEC to override): %v", abs, err)
	}

	specSet, err := parseCoreCategoriesFromV9(string(body))
	if err != nil {
		// PROPOSAL-POST-0.8.4-D moved the oracle-side contract out of §9.0
		// into the suite's own document, beside the core spec: its §2.
		suite := filepath.Join(filepath.Dir(abs), "ENTITY-CORE-CONFORMANCE-SUITE.md")
		sb, rerr := os.ReadFile(suite)
		if rerr != nil {
			t.Fatalf("parse §9.0 from spec at %s: %v; and the suite document %s does not read: %v", abs, err, suite, rerr)
		}
		specSet, err = parseCoreCategoriesFromSuite(string(sb))
		if err != nil {
			t.Fatalf("the category set is neither in §9.0 at %s nor in the suite's §2 at %s: %v", abs, suite, err)
		}
		abs = suite
	}
	if len(specSet) == 0 {
		t.Fatalf("parsed zero categories from §9.0 at %s — parser broke or §9.0 was restructured", abs)
	}

	mapSet := make(map[string]bool, len(coreProfileCategories))
	for k := range coreProfileCategories {
		mapSet[k] = true
	}

	var missingFromMap, extraInMap, folded []string
	for k := range specSet {
		if !mapSet[k] {
			missingFromMap = append(missingFromMap, k)
		}
		if _, ahead := coreProfileRuledAheadOfSpec[k]; ahead {
			folded = append(folded, k)
		}
	}
	for k := range mapSet {
		if _, ahead := coreProfileRuledAheadOfSpec[k]; !specSet[k] && !ahead {
			extraInMap = append(extraInMap, k)
		}
	}
	for k := range coreProfileRuledAheadOfSpec {
		if !mapSet[k] {
			extraInMap = append(extraInMap, k+" (ruled ahead of the spec, but missing from the map)")
		}
	}
	sort.Strings(folded)
	if len(folded) > 0 {
		t.Fatalf("§9.0 now names %v: the ruling has folded, so delete it from coreProfileRuledAheadOfSpec", folded)
	}
	sort.Strings(missingFromMap)
	sort.Strings(extraInMap)
	if len(missingFromMap) > 0 || len(extraInMap) > 0 {
		t.Fatalf("coreProfileCategories drifted from V7 §9.0:\n  in spec but missing from map: %v\n  in map but not in spec:     %v",
			missingFromMap, extraInMap)
	}
}

// parseCoreCategoriesFromSuite extracts the same sentence from
// ENTITY-CORE-CONFORMANCE-SUITE.md §2 (Scoring under --profile core), where
// the oracle-side contract lives since PROPOSAL-POST-0.8.4-D.
func parseCoreCategoriesFromSuite(spec string) (map[string]bool, error) {
	start := strings.Index(spec, "## 2. Scoring under `--profile core`")
	if start < 0 {
		return nil, &parseErr{"the suite's §2 heading not found"}
	}
	end := strings.Index(spec[start:], "\n## 3.")
	if end < 0 {
		return nil, &parseErr{"the suite's §3 heading not found (could not bound §2)"}
	}
	return categorySentence(spec[start : start+end])
}

// categorySentence reads the back-ticked names of the "Runs the core-profile
// category set" sentence in section, to the parenthetical that closes it.
func categorySentence(section string) (map[string]bool, error) {
	sentenceStart := strings.Index(section, "Runs the core-profile category set")
	if sentenceStart < 0 {
		return nil, &parseErr{`"Runs the core-profile category set" sentence not found`}
	}
	sentenceEnd := strings.Index(section[sentenceStart:], ")")
	if sentenceEnd < 0 {
		return nil, &parseErr{"could not find end of the category-set sentence"}
	}
	sentence := section[sentenceStart : sentenceStart+sentenceEnd]
	re := regexp.MustCompile("`([a-z_][a-z0-9_]*)`")
	out := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(sentence, -1) {
		out[m[1]] = true
	}
	return out, nil
}

// parseCoreCategoriesFromV9 extracts the back-ticked category names from
// the "Runs the core-profile category set:" sentence in V7 §9.0. The
// sentence appears once, immediately after the "Oracle-side contract."
// heading. Parser is intentionally conservative — fails loudly if the
// surrounding prose is restructured, so the drift gate can't silently
// pass against a spec section that moved.
func parseCoreCategoriesFromV9(spec string) (map[string]bool, error) {
	// Bound the search to §9.0 to avoid picking up unrelated back-ticked
	// names elsewhere in the spec.
	start := strings.Index(spec, "### 9.0 Conformance Profiles")
	if start < 0 {
		return nil, &parseErr{"§9.0 heading not found"}
	}
	end := strings.Index(spec[start:], "### 9.1")
	if end < 0 {
		return nil, &parseErr{"§9.1 heading not found (could not bound §9.0)"}
	}
	section := spec[start : start+end]

	// Locate the sentence. It's the prose-level enumeration, distinct
	// from any other back-ticked references in the section.
	sentenceStart := strings.Index(section, "Runs the core-profile category set")
	if sentenceStart < 0 {
		return nil, &parseErr{`"Runs the core-profile category set" sentence not found in §9.0`}
	}
	// Take until the parenthetical close that ends the sentence.
	sentenceEnd := strings.Index(section[sentenceStart:], ")")
	if sentenceEnd < 0 {
		return nil, &parseErr{"could not find end of §9.0 category-set sentence"}
	}
	sentence := section[sentenceStart : sentenceStart+sentenceEnd]

	re := regexp.MustCompile("`([a-z_][a-z0-9_]*)`")
	matches := re.FindAllStringSubmatch(sentence, -1)
	out := make(map[string]bool, len(matches))
	for _, m := range matches {
		out[m[1]] = true
	}
	return out, nil
}

// TestCoreTypeFloorMatchesSpec re-derives the Core Type Floor from §9.5's
// fenced type blocks and asserts it equals `coreTypeFloor` in profile.go,
// less the types carried ahead of the spec (coreTypeFloorRuledAheadOfSpec). Same guard as the category drift test, one axis over: the
// type floor was hand-maintained with no spec check (S5 guardrail gap), so
// a spec edit to §9.5 or a hand-edit to the map could silently diverge.
func TestCoreTypeFloorMatchesSpec(t *testing.T) {
	path := os.Getenv("ENTITY_CORE_V7_SPEC")
	if path == "" {
		path = v7SpecPathRel
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Skipf("resolve V7 spec path %q: %v (set ENTITY_CORE_V7_SPEC to override)", path, err)
	}
	body, err := os.ReadFile(abs)
	if err != nil {
		t.Skipf("V7 spec not found at %s (set ENTITY_CORE_V7_SPEC to override): %v", abs, err)
	}

	specSet, specCond, err := parseCoreTypeFloorFromV95(string(body))
	if err != nil {
		t.Fatalf("parse §9.5 from spec at %s: %v", abs, err)
	}
	// §9.5 states its own count ("Total: N types"); the parse must agree with
	// it before the diff runs, or the parser broke. Read from the spec, not
	// pinned here: the count was 53 until 0.8.3.26 added session-proof.
	m := regexp.MustCompile(`\*\*Total: (\d+) types\.\*\*`).FindStringSubmatch(string(body))
	if m == nil {
		t.Fatalf("§9.5's \"Total: N types.\" line not found at %s — §9.5 was restructured", abs)
	}
	want, _ := strconv.Atoi(m[1])
	if len(specSet) != want {
		t.Fatalf("parsed %d types from §9.5 at %s, want the %d it states — parser broke or §9.5 was restructured", len(specSet), abs, want)
	}

	var missingFromMap, extraInMap, folded []string
	for k := range specSet {
		if !coreTypeFloor[k] {
			missingFromMap = append(missingFromMap, k)
		}
		if _, ahead := coreTypeFloorRuledAheadOfSpec[k]; ahead {
			folded = append(folded, k)
		}
	}
	for k := range coreTypeFloor {
		if _, ahead := coreTypeFloorRuledAheadOfSpec[k]; !specSet[k] && !ahead {
			extraInMap = append(extraInMap, k)
		}
	}
	for k := range coreTypeFloorRuledAheadOfSpec {
		if !coreTypeFloor[k] {
			extraInMap = append(extraInMap, k+" (ruled ahead of the spec, but missing from the map)")
		}
	}
	sort.Strings(folded)
	if len(folded) > 0 {
		t.Fatalf("§9.5 now names %v: the proposal has folded, so delete it from coreTypeFloorRuledAheadOfSpec", folded)
	}
	sort.Strings(missingFromMap)
	sort.Strings(extraInMap)
	if len(missingFromMap) > 0 || len(extraInMap) > 0 {
		t.Fatalf("coreTypeFloor drifted from V7 §9.5:\n  in spec but missing from map: %v\n  in map but not in spec:     %v",
			missingFromMap, extraInMap)
	}
	if len(specCond) == 0 {
		t.Fatalf("§9.5 at %s names no conditional class: the parser broke, or the class left the text", abs)
	}
	for n, h := range specCond {
		if coreTypeFloorConditional[n] != h {
			t.Errorf("§9.5's conditional class owes %s on %s; coreTypeFloorConditional says %q", n, h, coreTypeFloorConditional[n])
		}
		if coreTypeFloor[n] {
			t.Errorf("%s is conditional in §9.5 and in the unconditional floor", n)
		}
	}
	for n, h := range coreTypeFloorConditional {
		if specCond[n] != h {
			t.Errorf("coreTypeFloorConditional owes %s on %s; §9.5 says %q", n, h, specCond[n])
		}
	}
}

// parseCoreTypeFloorFromV95 reads V7 §9.5 (bounded by the §9.5 and §9.5a
// headings) group by group. Each group opens with a bold header naming its
// count, "**Primitives (8)**", and a conditional group names its handler,
// "**Type handler (3), when `system/type` is registered**" (0.8.4.11). A
// group's names are its first fenced block, or, where it has none, the names
// in single back-ticks up to the next header; every group must hold exactly
// the count its header states. Unconditional names go in floor, conditional
// ones in cond with their handler.
func parseCoreTypeFloorFromV95(spec string) (floor map[string]bool, cond map[string]string, err error) {
	start := strings.Index(spec, "### 9.5 Core Type Floor Manifest")
	if start < 0 {
		return nil, nil, &parseErr{"§9.5 heading not found"}
	}
	end := strings.Index(spec[start:], "### 9.5a")
	if end < 0 {
		return nil, nil, &parseErr{"§9.5a heading not found (could not bound §9.5)"}
	}
	section := spec[start : start+end]

	const fence = "```"
	tok := regexp.MustCompile(`^[a-z][a-z0-9/_-]*$`)
	ticked := regexp.MustCompile("`([a-z][a-z0-9/_-]*)`")
	header := regexp.MustCompile("\\*\\*([A-Za-z][A-Za-z /-]*) \\((\\d+)\\)(?:, when `([a-z][a-z0-9/_-]*)` is registered)?\\*\\*")
	hdrs := header.FindAllStringSubmatchIndex(section, -1)
	if len(hdrs) == 0 {
		return nil, nil, &parseErr{"no \"**Group (N)**\" headers in §9.5"}
	}
	floor, cond = map[string]bool{}, map[string]string{}
	for i, h := range hdrs {
		label := section[h[2]:h[3]]
		want, _ := strconv.Atoi(section[h[4]:h[5]])
		handler := ""
		if h[6] >= 0 {
			handler = section[h[6]:h[7]]
		}
		body := section[h[1]:]
		if i+1 < len(hdrs) {
			body = section[h[1]:hdrs[i+1][0]]
		}
		var names []string
		if a := strings.Index(body, fence); a >= 0 {
			rest := body[a+len(fence):]
			b := strings.Index(rest, fence)
			if b < 0 {
				return nil, nil, &parseErr{"unterminated code fence in §9.5 group " + label}
			}
			for _, f := range strings.Fields(rest[:b]) {
				if tok.MatchString(f) {
					names = append(names, f)
				}
			}
		} else {
			for _, m := range ticked.FindAllStringSubmatch(body, -1) {
				names = append(names, m[1])
			}
		}
		if len(names) != want {
			return nil, nil, &parseErr{fmt.Sprintf("§9.5 group %q states %d types and lists %d: %v", label, want, len(names), names)}
		}
		for _, n := range names {
			if handler != "" {
				cond[n] = handler
			} else {
				floor[n] = true
			}
		}
	}
	return floor, cond, nil
}

type parseErr struct{ msg string }

func (e *parseErr) Error() string { return e.msg }

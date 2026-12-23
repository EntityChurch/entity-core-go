package validate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// specRootRel is the directory holding the two spec repos, from this package.
const specRootRel = "../../../.."

func loadSpecDocs(t *testing.T) map[string]string {
	t.Helper()
	root := os.Getenv("ENTITY_SPEC_ROOT")
	if root == "" {
		root = specRootRel
	}
	docs := map[string]string{}
	for _, g := range []string{"entity-core-protocol/specs/*.md", "entity-system-architecture/specs/extensions/*.md",
		"entity-system-architecture/specs/bridge-extensions/*.md", "entity-system-architecture/specs/extra-extensions/*.md", "entity-system-architecture/specs/sdk/*.md",
		"entity-system-architecture/specs/applications/*.md"} {
		ms, _ := filepath.Glob(filepath.Join(root, g))
		for _, m := range ms {
			b, err := os.ReadFile(m)
			if err != nil {
				t.Fatal(err)
			}
			docs[filepath.Base(m)] = string(b)
		}
	}
	if docs["ENTITY-CORE-PROTOCOL.md"] == "" || len(docs) < 10 {
		t.Skipf("spec trees not found under %s (%d documents; set ENTITY_SPEC_ROOT to the directory holding entity-core-protocol and entity-system-architecture)", root, len(docs))
	}
	return docs
}

// specBlocksOwed is every spec block the committed reference deliberately
// holds at its previous form because go has not built what the spec text
// now says: the test stays red naming it, and UPDATE_SPEC_BLOCKS=1 keeps
// the committed form of these blocks, so a re-derive cannot hide the
// debt. A re-derive DID hide this one twice (9ca91c64 and bc504631), each
// time by a session fixing what looked like a stale fixture. Build it,
// then remove the entry and re-derive.
var specBlocksOwed = map[string]string{}

// TestSpecTypeBlocksMatchTheSpec: the committed census reference is what the
// spec text says today, except the blocks specBlocksOwed holds.
// UPDATE_SPEC_BLOCKS=1 rewrites it, keeping those.
func TestSpecTypeBlocksMatchTheSpec(t *testing.T) {
	p := parseSpecTypeBlocks(loadSpecDocs(t))
	if len(p.Blocks) < 200 {
		t.Fatalf("parsed only %d type blocks: the parser broke or the spec changed notation", len(p.Blocks))
	}
	if len(p.ExtensionsMissing) > 0 {
		t.Fatalf("specFieldExtensions names fields the spec no longer carries on that line: %v", p.ExtensionsMissing)
	}
	want := specReferenceFile{Blocks: p.Blocks, Conflicts: p.Conflicts, Unreadable: p.Unreadable, Surface: p.Surface, Restated: p.Restated}
	for _, v := range want.Conflicts {
		sort.Strings(v)
	}
	if os.Getenv("UPDATE_SPEC_BLOCKS") == "1" {
		var committed specReferenceFile
		if err := json.Unmarshal(specTypeBlocksJSON, &committed); err != nil {
			t.Fatalf("committed reference does not decode: %v", err)
		}
		for n := range specBlocksOwed {
			if bl, ok := committed.Blocks[n]; ok {
				want.Blocks[n] = bl
			} else {
				delete(want.Blocks, n)
			}
			t.Logf("kept %s at its committed form: owed (%s)", n, specBlocksOwed[n])
		}
		b, err := json.MarshalIndent(want, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("spec_type_blocks.json", append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	var got specReferenceFile
	if err := json.Unmarshal(specTypeBlocksJSON, &got); err != nil {
		t.Fatalf("committed reference does not decode: %v", err)
	}
	// Round-trip want through JSON so both sides have the same zero forms.
	b, _ := json.Marshal(want)
	var wantRT specReferenceFile
	_ = json.Unmarshal(b, &wantRT)
	if !reflect.DeepEqual(got, wantRT) {
		var moved []string
		for n, bl := range wantRT.Blocks {
			if g, ok := got.Blocks[n]; !ok || !reflect.DeepEqual(g, bl) {
				moved = append(moved, n)
			}
		}
		for n := range got.Blocks {
			if _, ok := wantRT.Blocks[n]; !ok {
				moved = append(moved, n+" (gone)")
			}
		}
		sort.Strings(moved)
		var owed, stale []string
		for _, n := range moved {
			if why, ok := specBlocksOwed[n]; ok {
				owed = append(owed, n+": "+why)
			} else {
				stale = append(stale, n)
			}
		}
		if len(stale) > 0 {
			t.Errorf("spec_type_blocks.json is stale against the spec (%d blocks moved: %v); re-derive with UPDATE_SPEC_BLOCKS=1 go test -run TestSpecTypeBlocksMatchTheSpec ./cmd/internal/validate/", len(stale), stale)
		}
		if len(owed) > 0 {
			t.Errorf("RED ON PURPOSE, do not re-derive: the spec moved past what go has built (specBlocksOwed): %v", owed)
		}
	}
}

// goDescriptorDrift pins every type where go's own published descriptor
// differs from the spec's block, with its disposition. The test fails on a
// new drift AND on a pinned one that no longer drifts, so the list is the
// truth and shrinks by commit. arch -26-i R2 / G-26i-3; the census rows for
// sibling peers measure against the same reference.
var goDescriptorDrift = map[string]string{
	// Every entry is held in specOpenTypes with its proposal or question
	// (arch -27-a §3.1, §3.2); go moves when the proposal folds, not before.
	"system/continuation/advance-request": "go carries round_id; CONTINUATION's prose requires it and the block lacks it (A-25z-2 (a), arch's)",
	"system/continuation/join":            "go carries received_status and round_started_ms, which have no spec home (A-25z-2 (b), arch's)",
	"system/peer/published-root":          "go publishes seq and published_at uint; the block's int is to change (arch T-4)",
	"system/subscription":                 "go carries disclosure and subscriber_capability from the active A-67 draft",
	"system/subscription/notification":    "go publishes uri optional, per the active A-67 draft",
	"system/compute/subgraph":             "go carries authorized_data_hashes, absent when empty; the block is to gain it (arch T-4); and content_store_access, install's ask for a re-evaluation (go's reading of companion DRAFT 3, routed)",
	"system/encrypted":                    "go carries the six per-mode fields the block lacks (arch T-3)",
	"system/compute/install-request":      "go carries content_store_access, from the active companion to core -P (COMPUTE 3.42 §2, DRAFT 3)",
	"system/query/allowances":             "go carries content_store_types, from the active companion to core -P (QUERY 1.13 §5.5.1, DRAFT 3)",
	"system/query/expression":             "go carries scope, from the active companion to core -P (QUERY 1.13 §1.1)",
}

// TestProposedBlocksAreNotRuledOrOpen: a type held to a proposal's block is
// neither ruled (it cannot FAIL before its fold) nor open (the proposal
// decides it).
func TestProposedBlocksAreNotRuledOrOpen(t *testing.T) {
	for n, p := range specProposedBlocks {
		if p.def.Name != n || p.proposal == "" {
			t.Errorf("%s: proposed block names %q, proposal %q", n, p.def.Name, p.proposal)
		}
		if _, ok := specRuledTypes[n]; ok {
			t.Errorf("%s is held to a proposal and ruled", n)
		}
		if _, ok := specOpenTypes[n]; ok {
			t.Errorf("%s is held to a proposal and open", n)
		}
	}
}

// TestRuledTypesAreNotGoDrift: a ruled type FAILs at every seat, so go's own
// descriptor never drifts on one.
func TestRuledTypesAreNotGoDrift(t *testing.T) {
	for n := range specRuledTypes {
		if _, ok := goDescriptorDrift[n]; ok {
			t.Errorf("%s is ruled and still pinned as go's drift: fix go's descriptor", n)
		}
		if _, ok := specOpenTypes[n]; ok {
			t.Errorf("%s is both ruled and held open", n)
		}
	}
}

func goTypeRegistry() *types.TypeRegistry {
	r := types.NewTypeRegistry()
	types.RegisterCoreTypes(r)
	(&protocol.ConnectHandler{}).RegisterTypes(r)
	return r
}

// TestSpecOpenTypesArePinnedDrift: a type held as spec-open is one go's own
// descriptor drifts on, so the hold is never wider than the drift it covers.
func TestSpecOpenTypesArePinnedDrift(t *testing.T) {
	for n := range specOpenTypes {
		if _, ok := goDescriptorDrift[n]; !ok {
			t.Errorf("%s is held as spec-open but is not pinned drift: drop the hold", n)
		}
	}
}

func TestGoDescriptorsAgainstTheSpec(t *testing.T) {
	r := goTypeRegistry()
	drift := map[string]string{}
	for _, d := range r.All() {
		ref, src := censusReference(d, r)
		if len(src) < 15 || src[:15] != "the spec's bloc" {
			continue
		}
		if o := compareTypeDefsOutcome(ref, flattenRemote(d, r)); o.severity != Pass {
			drift[d.Name] = src + ": " + o.message
		}
	}
	var fresh, cured []string
	for n, why := range drift {
		if _, ok := goDescriptorDrift[n]; !ok {
			fresh = append(fresh, n+" — "+why)
		}
	}
	for n := range goDescriptorDrift {
		if _, ok := drift[n]; !ok {
			cured = append(cured, n)
		}
	}
	sort.Strings(fresh)
	sort.Strings(cured)
	for _, f := range fresh {
		t.Errorf("go's descriptor drifts from the spec, unpinned: %s", f)
	}
	for _, c := range cured {
		t.Errorf("%s no longer drifts: remove it from goDescriptorDrift", c)
	}
}

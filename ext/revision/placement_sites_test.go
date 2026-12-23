package revision

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The gate for "a version whose parents are a set is placed by the content
// versions under it, never by ancestry" (FOLLOWING §26.3; per-file §12.4,
// §13.3). A cross-link's or a derived version's parents are its cover, so it
// is no ancestor of the version that replaces it, and every site that places
// a version in history by walking parent links met that: fetch of a derived
// tree, `since`, the relationship (arch's three sites), and at go a harness
// claim (K4), a pull's admission of its own head after a concurrent pull
// moved the reference, the fetch walk's stop condition (a replaced set-node
// re-served), and the harness's K5 supersession read. Arch's site lists were
// enumerated twice and missed sites both times; this is the enumeration as a
// check. Every function in this package that reads a version's parents is
// named here with the reason it is right about set-nodes. A new one fails
// until it is classified; an entry whose function is gone fails too.
var parentReaders = map[string]string{
	// Placement by ancestry, each with its set-node answer.
	"admit.go reachableFrom":                    "admission from references; a set-node reached by none is supplied by the transfer that computed or received it (supplyTree, tr.readable: go -17-a)",
	"admit.go rootAdmitted":                     "fetch-entities: a cross-link's root is its parents' root, always admitted; a derived tree is computed, never fetched (§12.4 site 1)",
	"behind.go behindSet.has":                   "since: its members are content versions (pointerCover, §26.3); a replaced set-node is re-served, not lost (go -17-a G-17a-3). The same set behindSince was, bounded by generation (A5; TestBehind_AgreesWithTheWholeSet)",
	"behind.go gens.of":                         "a version's generation, one more than its highest parent's: orders the walk, places nothing",
	"dag.go walkHistoryFrom":                    "the served walk, from the head; stops at what is behind since",
	"merge_base.go findVersion":                 "ancestry between content versions, after relationshipByCover answered set-nodes (§26.3)",
	"merge_base.go heldAncestry":                "a merge base's walk: passes through a set-node to the content versions under it, which is the answer it needs",
	"merge_base.go maximalCommon":               "3.21 merge base (§3.3): through set-nodes to content versions; retired for going in by per-file §6.1",
	"pull.go historySet":                        "what a transfer need not fetch again: a set-node it misses is fetched, never trusted",
	"pull.go pageFrontier":                      "the next page's cursor: parents named by served versions, which the remote holds",
	"pull.go versionsToAdmit":                   "what a transfer admits: everything received under the head that history lacks, set-nodes included",
	"pull.go unheldParents":                     "a shallow boundary's unheld parents: structure of one version",
	"pull.go parentDeclarer":                    "declared_by for incomplete_walk: structure",
	"same_root.go coverWalk.load":               "§21.3 under(): reads parents to classify a cross-link",
	"same_root.go coverWalk.under":              "§21.3 under(): the content versions under a version",
	"since.go contentUnder":                     "the content versions under a version (§26.3): the one placement rule",
	"fetchcount.go init":                        "a counting build's diagnostic only",
	"cherry_pick.go Handler.handleCherryPick":   "the picked version's own parent: structure; more than one parent is refused",
	"revert.go Handler.handleRevert":            "the reverted version's own parent: structure; more than one parent is refused",
	"perfile_receive.go Handler.receiveDerived": "computes a derived version from its parents (its cover, §10.4)",
	"perfile_debug.go PathHistory":              "diagnostic listing",
	"perfile_debug.go pathHistoryLines":         "diagnostic listing",
	// The per-file walk: over writing versions by design (§2), every derived
	// version replaced by its cover before any ancestry question.
	"perfile.go pfWalk.baseRoot":     "a version's base state: its parents' (§2.1)",
	"perfile.go pfWalk.checkHistory": "checks every derived version in a history, oldest first (§9.2, §13.1)",
	"perfile.go pfWalk.checkOne":     "recomputes a derived version from its parents (§9.2)",
	"perfile.go pfWalk.checkRecords": "a writing version's records against its base state (§12.3)",
	"perfile.go pfWalk.descent":      "descent between writes (§3.2, per-file Am. 14 §23.2's test); the walk never asks it of a replaced derived version",
	"perfile.go pfWalk.heldPath":     "the descent test's stop: descent through held versions only (§23.2)",
	"perfile.go pfWalk.directWrites": "the writes to a path directly under a write (§9.3)",
	"perfile.go pfWalk.entAt":        "whether a write has a base state, to read what it holds at a path it omits (DRAFT 8 §15.3); places nothing",
	"perfile.go pfWalk.frontier":     "a path's frontier (§2.2)",
	"perfile.go pfWalk.genOf":        "generation, which bounds descent",
	"perfile.go pfWalk.boundary":     "whether a parent is held: the edge of a shallow history",
	"perfile.go pfWalk.writingUnder": "the cover: writing versions under a version (§9.2)",

	"perfile_pick.go pfWrittenSince": "the mutation mut_pfpickhistorywalk only (§19.1's retired reading); the default build never calls it",
}

func TestEveryParentReaderIsClassified(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources found (%v): the gate read nothing, so it checked nothing", err)
	}
	found := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				rt := fd.Recv.List[0].Type
				if st, ok := rt.(*ast.StarExpr); ok {
					rt = st.X
				}
				if id, ok := rt.(*ast.Ident); ok {
					name = id.Name + "." + name
				}
			}
			reads := false
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if se, ok := n.(*ast.SelectorExpr); ok && se.Sel.Name == "Parents" {
					reads = true
				}
				return !reads
			})
			if reads {
				found[f+" "+name] = true
			}
		}
	}
	if len(found) == 0 {
		t.Fatal("no function reads .Parents: the gate matched nothing, so it checked nothing")
	}
	var unclassified, stale []string
	for k := range found {
		if _, ok := parentReaders[k]; !ok {
			unclassified = append(unclassified, k)
		}
	}
	for k := range parentReaders {
		if !found[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(unclassified)
	sort.Strings(stale)
	for _, k := range unclassified {
		t.Errorf("%s reads a version's parents and is not classified: if it places a version in history, a cross-link or a derived version is placed by the content versions under it (contentUnder), never by ancestry; then add it to parentReaders with the reason", k)
	}
	for _, k := range stale {
		t.Errorf("parentReaders names %s, which no longer reads parents (or is gone): remove the entry", k)
	}
}

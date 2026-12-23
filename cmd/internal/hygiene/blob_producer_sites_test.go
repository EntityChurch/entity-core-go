package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// blobProducerCall matches every way go code turns bytes into a blob outside
// the canonical builder: the general builder, the store-only builder, either
// chunker, or a blob written out field by field (a non-empty
// ContentBlobData literal; the empty `ContentBlobData{}` is a zero value).
var blobProducerCall = regexp.MustCompile(`\bBuildBlob\(|\bStoreBlob\(|\bChunkFixed\(|\bChunkFastCDC\(|ContentBlobData\{[^}]`)

// blobProducerSites is every production file that matches, with how many and
// why it is not a producer bypassing the one chunker. EXTENSION-CONTENT 3.9
// §1.3 (folded from PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-SO-THE-SAME-BYTES-
// ARE-ONE-BLOB-WHOEVER-WROTE-THEM OC1/OC2): every producer writes FastCDC at 1 MiB, so a
// producer calls content.BuildCanonical / StoreCanonical and nothing here.
// What remains is the canonical builder itself, the chunkers' definitions,
// the reader that chunks again at a blob's OWN declared pair to compare
// (CONTENT 3.9 §3.3, LOCAL-FILES 1.6 §5.3 and §5.5 — folded from the chunk-size proposal's C3/C4), and
// validator rows that send a non-canonical or malformed blob on purpose.
//
// A new site fails this test until it is reviewed against that rule.
var blobProducerSites = map[string]struct {
	n    int
	what string
}{
	"ext/content/builder.go":            {8, "BuildBlob and StoreBlob (definitions, and StoreBlob's call of BuildBlob), the blob literal BuildBlob writes, BuildCanonical's ChunkFastCDC + BuildBlob at the one target, and CanonicalBlobHashIn's ChunkFastCDC + blob literal: the same canonical blob hashed in a named format and stored nowhere (FILES A14-2's floor key; a reader checking W6)"},
	"ext/content/chunker/fixed.go":      {1, "ChunkFixed's definition: §3.2, kept so a reader can reproduce a declared chunking 0"},
	"ext/content/chunker/fastcdc.go":    {1, "ChunkFastCDC's definition"},
	"ext/hostfilesystem/record.go":      {4, "chunkRanges/blobHashOf: the L-2/§5.5 recompute at the bound blob's OWN declared pair (a reader comparing, never a writer), and boundBlob's default pair holder"},
	"ext/hostfilesystem/get_request.go": {1, "reindex: re-chunks the disk at the NAMED blob's declared pair to compare it with the request (§3.2 item 3), and serves only what equals it"},
	// ext/localfiles is the frozen copy kept for entity-workbench-go (frozen.go): the same two sites, unchanged.
	"ext/localfiles/record.go":                         {4, "frozen copy of ext/hostfilesystem/record.go's sites (ext/localfiles/frozen.go)"},
	"ext/localfiles/get_request.go":                    {1, "frozen copy of ext/hostfilesystem/get_request.go's site (ext/localfiles/frozen.go)"},
	"cmd/internal/validate/content_chunker_oc.go":      {1, "ocExpectedBlob: rebuilds the expected canonical blob from the pinned sizes with no chunker (the OC oracle)"},
	"cmd/internal/validate/local_files_content_v39.go": {1, "CS-5: sends a blob declaring chunk_size 0 on purpose (the reader must accept any pair); CT-SIZES' malformed blobs are written as maps"},
	"cmd/internal/validate/local_files_chunk_size.go":  {1, "CS-3/CS-4/CS-6: the chunk-size proposal's rows send a blob declaring a pair no producer writes, on purpose"},
}

func TestBlobProducersAreCanonical(t *testing.T) {
	root := repoRoot(t)
	got := map[string]int{}
	scanned := 0
	for _, top := range []string{"core", "ext", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			scanned++
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if n := len(blobProducerCall.FindAll(b, -1)); n > 0 {
				rel, _ := filepath.Rel(root, p)
				got[filepath.ToSlash(rel)] = n
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	// Fail closed on its own input: a scan of nothing is not a pass, and a
	// pattern that finds not even the builder's own definition is broken.
	if scanned < 200 {
		t.Fatalf("scanned only %d Go files under core/, ext/ and cmd/ — the guard is not looking at the tree", scanned)
	}
	if got["ext/content/builder.go"] == 0 {
		t.Fatal("the pattern does not match BuildBlob's own definition — the guard is blind")
	}
	var problems []string
	for f, n := range got {
		want, ok := blobProducerSites[f]
		switch {
		case !ok:
			problems = append(problems, f+": a new blob producer or chunker call — a producer calls content.BuildCanonical (CONTENT 3.9 §1.3); if this one chunks again at a declared pair to compare, or sends a non-canonical blob on purpose, list it with why")
		case n != want.n:
			problems = append(problems, f+": "+strconv.Itoa(n)+" sites, "+strconv.Itoa(want.n)+" reviewed — review the new one and update the count")
		}
	}
	for f := range blobProducerSites {
		if _, ok := got[f]; !ok {
			problems = append(problems, f+": listed but no longer builds a blob — drop it from blobProducerSites")
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("blob producer sites changed:\n  %s", strings.Join(problems, "\n  "))
	}
}

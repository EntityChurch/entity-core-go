//go:build spike_perfile || fetchcount || srcdigest

package revision

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// The package's own sources, as compiled into this binary. A many-peer run
// logs their digest beside the worktree's, so a run that compiled a file
// different from the one on disk says so (arch -17-a §2: lead 1 had to be
// reconstructed from a reflog). Embedded only in the experimental builds.
//
//go:embed *.go
var compiledSources embed.FS

// CompiledSourceDigest is sha256 over this package's non-test sources as
// compiled, in name order. The follow harness takes the same digest of the
// directory on disk (follow's buildStamp); the two must agree.
func CompiledSourceDigest() string {
	ents, err := compiledSources.ReadDir(".")
	if err != nil {
		return "unreadable: " + err.Error()
	}
	files := map[string][]byte{}
	for _, e := range ents {
		b, err := compiledSources.ReadFile(e.Name())
		if err != nil {
			return "unreadable: " + err.Error()
		}
		files[e.Name()] = b
	}
	return sourceDigest(files)
}

func sourceDigest(files map[string][]byte) string {
	var names []string
	for n := range files {
		if strings.HasSuffix(n, ".go") && !strings.HasSuffix(n, "_test.go") {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return "unreadable: no sources"
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s\x00%d\x00", n, len(files[n]))
		h.Write(files[n])
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

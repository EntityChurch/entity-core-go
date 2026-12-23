package hostfilesystem

import (
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
)

// TestParseOwnerGrant: a grant names one canonical peer and roots §2.5
// admits; the entry it writes names each root and its subtree.
func TestParseOwnerGrant(t *testing.T) {
	kp, _ := crypto.Generate()
	pid := string(kp.PeerID())
	g, err := ParseOwnerGrant(pid + "=docs,music")
	if err != nil {
		t.Fatal(err)
	}
	e := g.Entries()
	if len(e) != 1 || strings.Join(e[0].Resources.Include, " ") != "host/filesystem/docs host/filesystem/docs/* host/filesystem/music host/filesystem/music/*" {
		t.Fatalf("entries %+v", e)
	}
	if strings.Join(e[0].Operations.Include, " ") != strings.Join(Operations, " ") {
		t.Fatalf("operations %v, want every operation, watch included (its resource is the root, §4.5)", e[0].Operations.Include)
	}
	for _, bad := range []string{"docs", pid + "=", pid + "=Docs", pid + "=a/b", "default=docs", "self=docs"} {
		if _, err := ParseOwnerGrant(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

// TestWatchNamesExactlyOneRoot is §4.5 as Am. 3 14.4 has it: watch's
// resource is host/filesystem/{root}, so the core scopes it like every other
// operation (HFS-8 is that scoping on the wire). The namespace itself, a path
// beneath a root, and another peer's root are 400 invalid_request.
func TestWatchNamesExactlyOneRoot(t *testing.T) {
	for target, want := range map[string]string{
		"host/filesystem/docs":           "docs",
		"/LOCAL/host/filesystem/docs":    "docs",
		"host/filesystem":                "",
		"host/filesystem/":               "",
		"host/filesystem/docs/sub":       "",
		"/OTHER/host/filesystem/docs":    "",
		"files/abc/host/filesystem/docs": "",
	} {
		got, ok := watchedRoot(target, "LOCAL")
		if got != want || ok != (want != "") {
			t.Errorf("watchedRoot(%q) = %q, %v; want %q", target, got, ok, want)
		}
	}
}

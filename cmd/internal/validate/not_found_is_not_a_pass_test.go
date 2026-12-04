package validate

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Core §9.0's oracle-side contract: a check that routes through an
// extension's handler is skipped on the profile the peer CLAIMS, never on a
// 404 or 501 from the check's own setup (keystone G-K-09a-1, arch
// ROUTING-2026-11-10-a §7). A not-found read as "not hosted" also passes a
// full peer whose extension is broken, and a core peer whose MUST operation
// is missing. Until 2026-11-10 six rows did exactly that: four COMPUTE keep
// rows and two over the core's own register and configure.
//
// The gate: no branch on a 404 or 501 status returns PassCheck. A row whose
// extension may be absent gates on extensionCarveOut (the claimed profile) or
// on the peer's declaration, as runSignatureKeepRows does.
var notFoundPass = regexp.MustCompile(`if [^\n{]*== 40[14][^\n{]*== 501[^\n{]*\{\s*\n(?:\s*//[^\n]*\n)*\s*return PassCheck|if [^\n{]*== 501[^\n{]*== 404[^\n{]*\{\s*\n(?:\s*//[^\n]*\n)*\s*return PassCheck|if [^\n{]*== 404 \{\s*\n(?:\s*//[^\n]*\n)*\s*return PassCheck\([^\n]*(hosts no|not hosted|does not host|not declared)`)

func TestNoRowPassesOnANotFound(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	scanned := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		scanned++
		for _, loc := range notFoundPass.FindAllIndex(b, -1) {
			line := 1 + strings.Count(string(b[:loc[0]]), "\n")
			t.Errorf("%s:%d: a 404/501 branch returns PassCheck; gate an extension row on extensionCarveOut (the claimed profile) or on the peer's declaration, never on a not-found (core §9.0)", f, line)
		}
	}
	// What it prints with its inputs missing: a scan of nothing is not a pass.
	if scanned < 50 {
		t.Fatalf("scanned %d validate sources; the package has hundreds, so the glob ran in the wrong directory and the gate is switched off", scanned)
	}
}

// The scan's own teeth: each shape it exists for is matched, and a FAIL in
// the same branch is not.
func TestNoRowPassesOnANotFound_MatchesTheShapes(t *testing.T) {
	for _, src := range []string{
		"\tif st == 404 || st == 501 {\n\t\treturn PassCheck(\"x\")",
		"\tif status == 501 || status == 404 {\n\t\treturn PassCheck(\"x\")",
		"\tif st == 404 {\n\t\treturn PassCheck(\"the target hosts no compute\")",
		"\tif st == 404 || st == 501 {\n\t\t// a comment between\n\t\treturn PassCheck(\"x\")",
	} {
		if !notFoundPass.MatchString(src) {
			t.Errorf("the gate does not match %q", src)
		}
	}
	if notFoundPass.MatchString("\tif st == 404 || st == 501 {\n\t\treturn FailCheck(\"x\")") {
		t.Error("the gate matches a FAIL in a not-found branch")
	}
}

// extensionCarveOut's skip is one the FAIL gate exempts under --profile core,
// and is no skip at all under full. Its first build said "core §9.0", which
// isProfileKeyedSkip does not recognise, and pass 1b counted its ten skips as
// FAILs.
func TestExtensionCarveOutIsProfileKeyed(t *testing.T) {
	c := &PeerClient{}
	c.SetProfile(ProfileCore)
	o, ok := extensionCarveOut(c, "EXTENSION-X")
	if !ok || o.severity != Skip {
		t.Fatalf("under --profile core the carve-out is %v/%v; want a skip", ok, o.severity)
	}
	if !isProfileKeyedSkip(CheckResult{Severity: Skip, Message: o.message}) {
		t.Errorf("the carve-out's skip %q is not profile-keyed: pass 1b counts it as a FAIL", o.message)
	}
	c.SetProfile(ProfileFull)
	if _, ok := extensionCarveOut(c, "EXTENSION-X"); ok {
		t.Error("under --profile full the carve-out skipped; the row must run")
	}
}

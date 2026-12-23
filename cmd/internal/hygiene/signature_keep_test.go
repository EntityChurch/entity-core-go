package hygiene

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Companion DRAFT 4 item 6 (core C DRAFT 4 item 3c): an extension keeps a
// signature through system/signature:keep, declares no scope that writes
// under any system/signature/ path, and never binds carried signatures
// itself. Core C DRAFT 7 widens the first half to the peer's own handlers: a
// peer SHOULD NOT grant tree write under any system/signature/ path, to its
// own handlers included, because they keep through keep as well. Two shapes
// are swept in core/, ext/ and cmd/entity-peer/ (non-test files):
//
//   - a CapabilityScope resource literal under system/signature/ — a declared
//     path grant into the signature space;
//   - a call to protocol.BindPlannedSignatures / PlanEnvelopeSignatures — the
//     verify-then-bind path continuation used before item 20 gave it keep.
//
// A peer's own signature written at its own pointer (core §6.5, who keeps a
// signature; companion item 21) is the peer's own write and not swept.
var (
	signatureScopeLiteral = regexp.MustCompile(`Include:\s*\[\]string\{[^}]*"(/\*/|/[^"]*/)?system/signature/`)
)

// directSignatureBind is a call of the verify-then-bind path through whatever
// name the file imports core/protocol under (imports_test.go; until
// 2026-12-09 the spelling `protocol.` only).
const directSignatureBind = `(BindPlannedSignatures|PlanEnvelopeSignatures)\(`

// heldSignatureScopes are the hits this gate knows about and holds, each with
// its reason. An entry that no longer matches FAILS, so the list cannot rot.
// R-1 (companion DRAFT 6 item 11) removed the registrant grant; what is held
// now is a read.
var heldSignatureScopes = map[string]string{
	"ext/relay/relay.go:Manifest": "a read, never a write: the entry's one operation is system/tree get, at a registry (another peer), of the signature on a §3.5 inbox-relay declaration (peerwiring's remote resolver, under RELAY's grant since 2026-12-11)",
}

func TestNoExtensionWritesASignaturePath(t *testing.T) {
	root := repoRoot(t)
	var hits []string
	seenHeld := map[string]bool{}
	scanned, importers := 0, 0
	walk := func(p string, d os.DirEntry, err error) error {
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
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		bind := qualifiedRef(importNamesOf(t, p, b, "core/protocol"), directSignatureBind)
		if bind != nil {
			importers++
		}
		fn := ""
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "func ") {
				fn = line
			}
			if !signatureScopeLiteral.MatchString(line) && (bind == nil || !bind.MatchString(line)) {
				continue
			}
			held := false
			for key := range heldSignatureScopes {
				file, name, _ := strings.Cut(key, ":")
				if rel == file && strings.Contains(fn, " "+name+"(") {
					seenHeld[key], held = true, true
				}
			}
			if !held {
				hits = append(hits, rel+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
			}
		}
		return nil
	}
	for _, dir := range []string{"core", "ext", filepath.Join("cmd", "entity-peer")} {
		if err := filepath.WalkDir(filepath.Join(root, dir), walk); err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	if scanned < 300 {
		t.Fatalf("scanned only %d Go files under core/, ext/ and cmd/entity-peer/ — the guard is not looking at the tree", scanned)
	}
	// The bind half expects no match, so its input floor is the files it
	// could see a call in: 22 import core/protocol when written. Fewer means
	// the import resolution, not the tree, went quiet.
	if importers < 10 {
		t.Fatalf("resolved core/protocol in only %d files (22 when written) — the bind census cannot see a call", importers)
	}
	for key := range heldSignatureScopes {
		if !seenHeld[key] {
			t.Errorf("held entry %q no longer matches: remove it from heldSignatureScopes", key)
		}
	}
	if len(hits) > 0 {
		t.Fatalf("a handler, the peer's own included, keeps a signature through system/signature:keep (HandlerContext.KeepSignature / KeepChain), never a path grant or a direct bind:\n  %s",
			strings.Join(hits, "\n  "))
	}
}

// directSignaturePathWrite is a write — a tree bind or a put — whose path is a
// signature pointer. Companion DRAFT 8 items 6, 21 and 25: an extension, and a
// handler of the peer's own, stores a signature at a pointer only through
// system/signature:keep (HandlerContext.KeepSignature, or handler.Keep /
// KeepAhead for a writer of the peer's own outside a request).
var directSignaturePathWrite = regexp.MustCompile(`(TreeSet|\.Set|SetWithContext|\bput|putAt|bind)\([^)]*(SignaturePath\(|[sS]igPath\b|sigInvariantPath|signaturePath\b|p\.Path)`)

// heldSignaturePathWrites are the direct writes this gate knows and holds,
// each keyed file:function, with its reason. An entry that no longer matches
// FAILS, so the list cannot rot.
var heldSignaturePathWrites = map[string]string{
	"core/peer/peer.go:InstallHandlerGrant":                   "core §6.5 (C item 3a): the peer keeps the signatures over its own handler grants at its own pointers, at startup",
	"core/protocol/connect.go:issueConnectionGrant":           "core §6.5 (C item 3a): the peer's own signature over the connection grant it mints",
	"core/protocol/envelope_ingest.go:BindPlannedSignatures":  "core §3.5 (C item 3b): a dialer keeps the connection grant's signature it will present, verified first (IsSignatureBy); owed: move onto handler.Keep",
	"ext/handlers/handler.go:handleRegister":                  "core §6.2: a registered handler's grant is the peer's own grant (C item 3a)",
	"ext/identity/configure.go:issueLocalPeerToControllerCap": "the local peer's own capability to its controller; no companion item names this site — asked of arch",
}

func TestTheNamedKeepersKeepThroughKeep(t *testing.T) {
	root := repoRoot(t)
	var hits []string
	seenHeld := map[string]bool{}
	scanned := 0
	walk := func(p string, d os.DirEntry, err error) error {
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
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		fn := ""
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "func ") {
				fn = line
			}
			if !directSignaturePathWrite.MatchString(line) {
				continue
			}
			held := false
			for key := range heldSignaturePathWrites {
				file, name, _ := strings.Cut(key, ":")
				if rel == file && strings.Contains(fn, " "+name+"(") {
					seenHeld[key], held = true, true
				}
			}
			if !held {
				hits = append(hits, rel+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
			}
		}
		return nil
	}
	for _, dir := range []string{"core", "ext", filepath.Join("cmd", "entity-peer")} {
		if err := filepath.WalkDir(filepath.Join(root, dir), walk); err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	if scanned < 300 {
		t.Fatalf("scanned only %d Go files under core/, ext/ and cmd/entity-peer/ — the guard is not looking at the tree", scanned)
	}
	for key := range heldSignaturePathWrites {
		if !seenHeld[key] {
			t.Errorf("held entry %q no longer matches: remove it from heldSignaturePathWrites", key)
		}
	}
	if len(hits) > 0 {
		t.Fatalf("a signature reaches a pointer only through system/signature:keep (companion DRAFT 8 items 6, 21, 25):\n  %s",
			strings.Join(hits, "\n  "))
	}
}

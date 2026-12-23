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

// signCall matches a call of a key's Sign method.
var signCall = regexp.MustCompile(`\.Sign\(`)

// signingSites is every production file under core/ and ext/ that calls a
// key's Sign, with how many calls and what each signs. Core rev 3 S-11: a key
// signs only as its holder's own decision — over the content hash of an
// entity it BUILT and decoded, or a domain-tagged input a specification names
// — never a bare hash handed to it, and never a hash read from a tree path.
//
// A new signing site fails this test until it is reviewed against that rule
// and listed here. Two sites were removed when this list was made
// (2026-10-06): subscription delivery and the network handler each re-signed
// whatever capability hash sat at a handler-grant tree path — a signing oracle
// for any party able to bind one there. Both now read the signature bound at
// the grant's invariant pointer (capability.LocalBoundSignature).
var signingSites = map[string]struct {
	n    int
	what string
}{
	"core/crypto/keypair.go":              {2, "the Sign method itself (ed25519, ed448)"},
	"core/internal/testutil/testutil.go":  {1, "test fixtures (internal package, test-only callers)"},
	"core/capability/mint.go":             {1, "a capability this peer mints from its own policy"},
	"core/peer/peer.go":                   {1, "a handler grant this peer mints at install"},
	"core/protocol/connect.go":            {2, "the connection grant it mints; its own authenticate entity"},
	"core/protocol/deliver_token.go":      {1, "a deliver token it mints"},
	"core/protocol/session_connect.go":    {1, "its own session-proof over its own session's h (S-2; signed only for a live session whose binding is its own)"},
	"core/protocol/helpers.go":            {1, "an EXECUTE it authors"},
	"core/protocol/signed_response.go":    {1, "a response it re-encodes itself with request set, then signs (carried-request DRAFT 2 §3a); never a hash it was handed"},
	"core/protocol/reentry_grant.go":      {1, "a re-entry grant it mints"},
	"ext/capability/handler.go":           {1, "a capability it mints (request/delegate) from its policy"},
	"ext/handlers/handler.go":             {1, "a handler grant it mints at register"},
	"ext/identity/configure.go":           {1, "an identity statement it builds at configure"},
	"ext/identity/sdk/client.go":          {1, "an attestation it encodes for the caller to create, signed with the caller's own keys so the signatures travel with the request (companion DRAFT 15 item 52)"},
	"ext/network/wiring.go":               {1, "a deliver token it mints"},
	"ext/publishedroot/publisher.go":      {1, "a published root it builds"},
	"ext/registry/peerissued/register.go": {3, "a binding, revocation and renewal it issues"},
	"ext/relay/carried.go":                {1, "the system/inbox/carried it builds, as the author of the EXECUTE it names (INBOX §2.4)"},
	"ext/relay/peerwiring/advertise.go":   {1, "its own relay advertisement"},
	"ext/revision/apply.go":               {1, "the standing capability a peer-root apply arms for its own completion, a token it builds there (KEPT §3n.1)"},
	"ext/repos/attribution.go":            {2, "a commit or listing record it encodes (mint), signed over that record's own hash; the second call is PeerSigner, the adapter mint signs through"},
	"ext/revision/follow/follow.go":       {1, "the two roots of a standing follow it builds (the follow capability, the deliver token)"},
	"ext/role/helpers.go":                 {1, "a role-derived capability it mints"},
	"ext/signaling/envelope.go":           {1, "EXTENSION-SIGNALING's domain-tagged signing input"},
}

func TestSigningSitesAreReviewed(t *testing.T) {
	root := repoRoot(t)
	got := map[string]int{}
	scanned := 0
	for _, top := range []string{"core", "ext"} {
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
			if n := len(signCall.FindAll(b, -1)); n > 0 {
				rel, _ := filepath.Rel(root, p)
				got[filepath.ToSlash(rel)] = n
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	// Fail closed on its own input: a scan of nothing is not a pass.
	if scanned < 100 {
		t.Fatalf("scanned only %d Go files under core/ and ext/ — the guard is not looking at the tree", scanned)
	}
	var problems []string
	for f, n := range got {
		want, ok := signingSites[f]
		switch {
		case !ok:
			problems = append(problems, f+": a new signing site — review it against core rev 3 S-11 (signs only an entity it built; never a bare or tree-read hash) and list it")
		case n != want.n:
			problems = append(problems, f+": "+strconv.Itoa(n)+" Sign calls, "+strconv.Itoa(want.n)+" reviewed — review the new one and update the count")
		}
	}
	for f := range signingSites {
		if _, ok := got[f]; !ok {
			problems = append(problems, f+": listed but no longer signs — drop it from signingSites")
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("signing sites changed:\n  %s", strings.Join(problems, "\n  "))
	}
}

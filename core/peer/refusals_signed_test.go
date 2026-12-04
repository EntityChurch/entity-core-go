package peer

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestEveryReaderRefusalIsSigned is the sweep for reply sites that bypass
// SignWireResponse (carried-request DRAFT 3 §3a: every response is signed,
// §4.11's uncorrelated refusal included). DispatchEnvelope signs what it
// returns; the reader builds five refusals of its own outside it, and until
// 2026-10-15 every one went out unsigned — over plain a go caller discards
// an unsigned response, so each was a wait run out to its deadline.
//
// Each builder may be called only inside the wrapper that signs it. A new
// call site that sends a builder's result raw fails here.
//
// Mutation: replace c.signRefusal(hash.Hash{})(buildPayloadTooLargeResponse()) with the
// bare builder → this fails naming connection.go.
func TestEveryReaderRefusalIsSigned(t *testing.T) {
	// What a refusal may name (carried-request DRAFT 6 §3a): nothing, or the
	// envelope's name once the frame passed the receive boundary.
	const refusalName = `(hash\.Hash\{\}|protocol\.RequestName\(env\))`
	builders := map[string]*regexp.Regexp{
		// builder → the line its call must sit on
		"buildInvalidRequestResponse(":  regexp.MustCompile(`c\.signRefusal\(` + refusalName + `\)\(buildInvalidRequestResponse\(`),
		"buildPayloadTooLargeResponse(": regexp.MustCompile(`c\.signRefusal\(` + refusalName + `\)\(buildPayloadTooLargeResponse\(`),
		"buildDecodeRefusalResponse(":   regexp.MustCompile(`c\.signRefusal\(hash\.Hash\{\}\)\(buildDecodeRefusalResponse\(`), // inside decodeRefusal
		"buildSessionClosingResponse(":  regexp.MustCompile(`resp, err := buildSessionClosingResponse\(`),                     // inside sessionClosing
	}
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, f := range files {
		name := f.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "func ") {
				continue
			}
			for b, ok := range builders {
				if !strings.Contains(line, b) {
					continue
				}
				seen[b]++
				if !ok.MatchString(line) {
					t.Errorf("%s:%d: %s outside its signing wrapper — its frame would go out unsigned: %s", name, i+1, b, trimmed)
				}
			}
		}
	}
	// Fail closed on our own inputs: a renamed builder must not read as clean.
	for b := range builders {
		if seen[b] == 0 {
			t.Errorf("no call to %s found: the builder was renamed or removed, and this sweep is checking nothing for it", b)
		}
	}
}

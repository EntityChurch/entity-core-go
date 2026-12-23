package peer

import (
	"go.entitychurch.org/entity-core-go/core/ecf"
	"os"
	"path/filepath"
	"testing"
)

// TestWithSeedPolicyFromFile_KeystoneCanonical locks go's seed-policy reader to
// the keystone-owned canonical §6.9a format
// (protocol-generator/shared/seed-policy/seed-policy.schema.json):
//
//	{"version":1,"entries":[{"grantee":"<self|default|hex|base58>",
//	                         "grants":[<§3.6 grant-entry, lowercase fields>...]}]}
//
// It replaced go's earlier non-canonical shape ([{pattern,grants}] with
// capitalized Go grant fields). If this fails, go has drifted off the cross-impl
// format again — the exact divergence routed to the peers on 2026-08-14.
func TestWithSeedPolicyFromFile_KeystoneCanonical(t *testing.T) {
	doc := `{
	  "version": 1,
	  "entries": [
	    { "grantee": "self", "grants": [] },
	    { "grantee": "0098ddb68a95829a86dd50f328062fadb1926c3667866e4b389b161dfcf3c2a556",
	      "grants": [
	        { "handlers": {"include": ["*"]},
	          "resources": {"include": ["*", "/*/*"]},
	          "operations": {"include": ["*"]} }
	      ] },
	    { "grantee": "default",
	      "grants": [
	        { "handlers": {"include": ["system/tree"]},
	          "resources": {"include": ["system/type/*", "system/handler/*"]},
	          "operations": {"include": ["get"]} }
	      ] }
	  ]
	}`
	p := filepath.Join(t.TempDir(), "seed.json")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	c := &config{}
	WithSeedPolicyFromFile(p)(c)

	// "self" is materialized from the owner identity, not the file, so it is
	// skipped: 3 entries in → 2 seeded.
	if len(c.seedPolicy) != 2 {
		t.Fatalf("expected 2 seed entries (self skipped), got %d", len(c.seedPolicy))
	}

	// grantee → Pattern, and the lowercase §3.6 grant fields must have parsed.
	admin := c.seedPolicy[0]
	if admin.Pattern != "0098ddb68a95829a86dd50f328062fadb1926c3667866e4b389b161dfcf3c2a556" {
		t.Fatalf("admin grantee not mapped to Pattern: %q", admin.Pattern)
	}
	if len(admin.Grants) != 1 ||
		len(admin.Grants[0].Handlers.Include) != 1 || admin.Grants[0].Handlers.Include[0] != "*" ||
		len(admin.Grants[0].Operations.Include) != 1 || admin.Grants[0].Operations.Include[0] != "*" {
		t.Fatalf("admin grant did not parse from lowercase §3.6 fields: %+v", admin.Grants)
	}
	if c.seedPolicy[1].Pattern != "default" {
		t.Fatalf("second entry should be the default floor, got %q", c.seedPolicy[1].Pattern)
	}
}

// TestWithSeedPolicyFromFile_RejectsWrongVersion asserts the schema's version
// gate: a non-1 version is refused rather than silently mis-read.
func TestWithSeedPolicyFromFile_RejectsWrongVersion(t *testing.T) {
	p := filepath.Join(t.TempDir(), "seed.json")
	if err := os.WriteFile(p, []byte(`{"version":2,"entries":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic on unsupported schema version, got none")
		}
	}()
	WithSeedPolicyFromFile(p)(&config{})
}

// TestWithSeedPolicyFromFile_ReadsGrantDataAsKeystoneShapesIt is keystone's
// grant_data (seed-policy README §3, K-13h-1): a grant's allowances and
// constraints are objects whose values are a string, an array of strings or
// a boolean, read onto the CBOR map one to one. Anything else refuses the
// file, null included: never coerced, never dropped. Until 2026-12-13 go read
// both keys with no error and dropped them, so a host/process grant naming
// programs started a peer whose grant named none.
//
// Mutations: drop the grant_data read → the allowances arm reads an empty
// map, red; read null as absent → the null arm parses, red.
func TestWithSeedPolicyFromFile_ReadsGrantDataAsKeystoneShapesIt(t *testing.T) {
	grant := func(extra string) string {
		return `{"version":1,"entries":[{"grantee":"default","grants":[{"handlers":{"include":["host/process"]},"resources":{"include":["host/process/*"]},"operations":{"include":["run"]}` + extra + `}]}]}`
	}
	read := func(doc string) (c *config, panicked any) {
		p := filepath.Join(t.TempDir(), "seed.json")
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		c = &config{}
		defer func() { panicked = recover() }()
		WithSeedPolicyFromFile(p)(c)
		return c, nil
	}
	c, bad := read(grant(`,"allowances":{"programs":["/bin/sh","/bin/cat"],"terminal":true,"none":[]},"constraints":{"mode":"ro"}`))
	if bad != nil {
		t.Fatalf("a grant_data the shape admits was refused: %v", bad)
	}
	var allow struct {
		Programs []string `cbor:"programs"`
		Terminal bool     `cbor:"terminal"`
		None     []string `cbor:"none"`
	}
	if err := ecf.Decode(c.seedPolicy[0].Grants[0].Allowances, &allow); err != nil || len(allow.Programs) != 2 || !allow.Terminal || allow.None == nil {
		t.Fatalf("allowances read as %+v (%v), want both programs, terminal, an empty array", allow, err)
	}
	var cons map[string]string
	if err := ecf.Decode(c.seedPolicy[0].Grants[0].Constraints, &cons); err != nil || cons["mode"] != "ro" {
		t.Fatalf("constraints read as %v (%v)", cons, err)
	}
	for name, extra := range map[string]string{
		"null allowances":         `,"allowances":null`,
		"a null value":            `,"allowances":{"terminal":null}`,
		"a number":                `,"constraints":{"max_bytes":1}`,
		"a nested object":         `,"allowances":{"x":{"y":"z"}}`,
		"an array holding a bool": `,"allowances":{"programs":["/bin/sh",true]}`,
		"not an object":           `,"allowances":["/bin/sh"]`,
	} {
		if _, bad := read(grant(extra)); bad == nil {
			t.Errorf("%s was read; keystone's grant_data refuses it", name)
		}
	}
}

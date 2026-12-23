package hostprocess

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/types"
)

// -host-process-grant: a grant to one peer, naming programs by absolute path
// (or `*`); :terminal sets allowances.terminal on the same entry.
// Mutations: accept `default` → red; accept a relative program → red.
func TestParseOwnerGrant(t *testing.T) {
	kp, _ := crypto.Generate()
	id := string(kp.PeerID())
	g, err := ParseOwnerGrant(id + "=/bin/sh,/bin/echo:terminal")
	if err != nil || g.Grantee != kp.PeerID() || len(g.Programs) != 2 || !g.Terminal {
		t.Fatalf("parsed %+v, %v", g, err)
	}
	entries, err := g.Entries()
	if err != nil || len(entries) != 3 {
		t.Fatalf("entries %v, %v, want the start entry and :terminal's two reads", entries, err)
	}
	e := entries[0]
	if e.Handlers.Include[0] != HandlerPattern || e.Resources.Include[0] != HandlerPattern+"/*" || len(e.Operations.Include) != len(Operations) {
		t.Errorf("entry %+v is not one host/process entry over the namespace", e)
	}
	var a allowances
	if err := ecf.Decode(e.Allowances, &a); err != nil || !a.Terminal || !a.admits("/bin/echo") || a.admits("/bin/cat") {
		t.Errorf("allowances %+v, %v", a, err)
	}
	if g, _ := ParseOwnerGrant(id + "=/bin/sh"); g.Terminal {
		t.Error("no :terminal set terminal")
	} else if e, _ := g.Entries(); len(e) != 1 {
		t.Errorf("a grant without :terminal minted %d entries, want 1 (no read)", len(e))
	}
	for _, bad := range []string{"default=/bin/sh", "self=/bin/sh", id + "=sh", id + "=", id, "x=/bin/sh"} {
		if _, err := ParseOwnerGrant(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// Am. 5 16.4: `"*"` in allowances.programs admits any program; any other
// entry is the exact string, with no path resolution; none starts nothing.
// -host-process-grant takes `*` as its program list. Mutation: drop the
// `"*"` arm of admits → red.
func TestAllowancesProgramsStar(t *testing.T) {
	if !(allowances{Programs: []string{"*"}}).admits("/usr/bin/anything") {
		t.Error(`programs ["*"] refused a program`)
	}
	if (allowances{Programs: []string{"/bin/sh"}}).admits("sh") || (allowances{}).admits("/bin/sh") {
		t.Error("a program the entry does not name exactly was admitted")
	}
	kp, _ := crypto.Generate()
	g, err := ParseOwnerGrant(string(kp.PeerID()) + "=*")
	if err != nil || len(g.Programs) != 1 || g.Programs[0] != "*" {
		t.Fatalf("-host-process-grant <id>=* parsed %+v, %v", g, err)
	}
}

// P-11 (core -P DRAFT 4 Am. 1): an allowance host/process cannot read is
// absent for that key only. {programs: ["/bin/sh"], terminal: "yes"} still
// starts /bin/sh and binds no terminal. Mutation: decode the allowances
// whole (go's reading until Am. 1) → programs is lost too; red.
func TestP11_AnUnreadableAllowanceIsAbsentForItsKey(t *testing.T) {
	raw, err := ecf.Encode(map[string]any{"programs": []string{"/bin/sh"}, "terminal": "yes"})
	if err != nil {
		t.Fatal(err)
	}
	a := readAllowances(types.GrantEntry{Allowances: raw})
	if !a.admits("/bin/sh") || a.Terminal {
		t.Errorf("P-11: read %+v, want programs [/bin/sh] and no terminal", a)
	}
	raw, _ = ecf.Encode(map[string]any{"programs": "/bin/sh", "terminal": true})
	if a := readAllowances(types.GrantEntry{Allowances: raw}); a.admits("/bin/sh") || !a.Terminal {
		t.Errorf("P-11: read %+v, want no program and a terminal", a)
	}
}

// Am. 8 19.4's first worked grant (arch -14-j §5; rust -15-c R-15c-2):
// :terminal mints get on system/tree and subscribe on system/subscription,
// one entry each, over the grantee's own record and output subtrees and
// nobody else's. Mutations, run 2026-12-15: one entry naming both handlers →
// red (the handshake mint drops it); the output read over host/process-output/*
// → red (another grantee's terminal is read).
func TestTerminalGrantReadsItsOwnTerminalsAndNoOneElses(t *testing.T) {
	kp, _ := crypto.Generate()
	other, _ := crypto.Generate()
	g, err := ParseOwnerGrant(string(kp.PeerID()) + "=/bin/sh:terminal")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := g.Entries()
	if err != nil || len(entries) != 3 {
		t.Fatalf("entries %v, %v", entries, err)
	}
	want := map[string]string{"system/tree": "get", "system/subscription": "subscribe"}
	for _, e := range entries[1:] {
		if len(e.Handlers.Include) != 1 {
			t.Fatalf("a read entry names handlers %v, want one", e.Handlers.Include)
		}
		h := e.Handlers.Include[0]
		if op, ok := want[h]; !ok || len(e.Operations.Include) != 1 || e.Operations.Include[0] != op {
			t.Errorf("read entry %s %v, want one of %v", h, e.Operations.Include, want)
		}
		delete(want, h)
		covers := func(path string) bool {
			for _, r := range e.Resources.Include {
				if capability.MatchesPattern(path, r) {
					return true
				}
			}
			return false
		}
		own, theirs := string(kp.PeerID())+"/x1", string(other.PeerID())+"/x1"
		for _, base := range []string{HandlerPattern, OutputPattern} {
			if !covers(base + "/" + own) {
				t.Errorf("%s does not cover the grantee's own %s/%s", h, base, own)
			}
			if covers(base+"/"+theirs) || covers(base+"/x1") {
				t.Errorf("%s covers a terminal outside the grantee's prefix under %s", h, base)
			}
		}
	}
	if len(want) != 0 {
		t.Errorf("no read entry for %v", want)
	}
}

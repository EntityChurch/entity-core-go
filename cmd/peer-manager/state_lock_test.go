package main

import (
	"fmt"
	"reflect"
	"sync"
	"testing"
)

// TestUpdateStateLosesNoEntryUnderConcurrentWriters is the 2026-10-16 leak as
// a test: concurrent starts each wrote back the copy they had loaded, so a
// run's entries were erased by another's and its peers kept running with no
// record. Every writer here registers one name; all of them must survive.
func TestUpdateStateLosesNoEntryUnderConcurrentWriters(t *testing.T) {
	t.Setenv("ENTITY_STATE_DIR", t.TempDir())
	const n = 32
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- updateState(func(s *State) error {
				s.Peers[fmt.Sprintf("p%02d", i)] = &PeerEntry{Name: fmt.Sprintf("p%02d", i)}
				return nil
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	s, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Peers) != n {
		t.Fatalf("%d of %d entries survived concurrent registration", len(s.Peers), n)
	}
}

// TestOwnerFallsBackToTheAgentSession: with no ENTITY_PEER_OWNER, every entry
// was unattributed and `stop --all` stopped nothing.
func TestOwnerFallsBackToTheAgentSession(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	cases := []struct {
		m    map[string]string
		want string
	}{
		{map[string]string{"ENTITY_PEER_OWNER": "go", "CLAUDE_CODE_SESSION_ID": "abc"}, "go"},
		{map[string]string{"CLAUDE_CODE_SESSION_ID": "abc"}, "session:abc"},
		{map[string]string{}, ""},
	}
	for _, c := range cases {
		if got := ownerFrom(env(c.m)); got != c.want {
			t.Errorf("ownerFrom(%v) = %q, want %q", c.m, got, c.want)
		}
	}
}

// TestSuffixSelectsEveryPeerOfARun: a run's teardown by stamp reaches every
// peer it started, including one whose entry is gone but whose container is
// up, and nothing of another run's.
func TestSuffixSelectsEveryPeerOfARun(t *testing.T) {
	state := &State{Peers: map[string]*PeerEntry{
		"vc-c100": {}, "vcref-c100": {}, "vcns-c100": {}, "vctlref-c100": {},
		"vc-c1000": {}, "r26c": {},
	}}
	containers := []string{"entity-pm-vc-c100", "entity-pm-vcreg-c100", "entity-pm-vc-c1000", "unrelated-c100"}
	got := namesWithSuffix(state, "-c100", containers)
	want := []string{"vc-c100", "vcns-c100", "vcref-c100", "vcreg-c100", "vctlref-c100"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestManagedPeerName(t *testing.T) {
	cases := []struct {
		argv []string
		name string
		ok   bool
	}{
		{[]string{"/home/u/.entity/bin/c262045f0347/entity-peer", "-addr", "127.0.0.1:0", "-ready-file", "/tmp/entity-peer-vcmpb-c2400470-1792103956027299761.ready"}, "vcmpb-c2400470", true},
		{[]string{"/home/u/.entity/bin/entity-peer", "-ready-file", "/tmp/entity-peer-bpb-pre1-17921.ready"}, "bpb-pre1", true},
		{[]string{"/tmp/entity-peer-go", "-addr", "127.0.0.1:19805", "-open-access"}, "", false}, // started by hand
		{[]string{"/home/u/.entity/bin/entity-peer", "-addr", "127.0.0.1:9404"}, "", false},      // no ready file
		{[]string{"/usr/bin/vim", "-ready-file", "/tmp/entity-peer-x-1.ready"}, "", false},
	}
	for _, c := range cases {
		name, ok := managedPeerName(c.argv)
		if name != c.name || ok != c.ok {
			t.Errorf("managedPeerName(%v) = %q,%v want %q,%v", c.argv, name, ok, c.name, c.ok)
		}
	}
}

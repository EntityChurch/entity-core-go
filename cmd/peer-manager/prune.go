package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// cmdPrune reconciles the state file with the host.
//
// It REMOVES entries whose peer is gone (no process, no container). It
// REPORTS, and never stops, peers that are running with no entry: a go peer
// launched by `start` (its -ready-file names it) or an entity-pm- container.
// Those are left by a run that was killed before its teardown, or by the
// unlocked state file that lost entries before 2026-10-16. Ending a process
// nothing has a record of is the operator's call, so prune prints the command
// that would do it and stops there.
//
// Exit 0 when the host is clean after the pass, 1 when orphans remain, 2 when
// it could not look (podman present but failing), so a caller can tell
// "nothing left" from "something left that I did not touch" from "unknown".
func cmdPrune(args []string) {
	if len(args) != 0 {
		fmt.Fprintf(os.Stderr, "Usage: peer-manager prune\n")
		os.Exit(2)
	}
	containers, cerr := listEntityContainers()
	if cerr != nil {
		// Could not look is not nothing to see: without the container list
		// every rust/py entry would read as gone and be dropped, and no
		// orphan container could be reported.
		fmt.Fprintf(os.Stderr, "Cannot list containers (%v): refusing to prune; a clean report here would be a guess\n", cerr)
		os.Exit(2)
	}
	up := map[string]bool{}
	for _, c := range containers {
		up[c] = true
	}

	var dropped []string
	var registered map[string]*PeerEntry
	if err := updateState(func(s *State) error {
		for name, e := range s.Peers {
			if isAlive(e.PID) || (e.Container != "" && up[e.Container]) {
				continue
			}
			delete(s.Peers, name)
			dropped = append(dropped, name)
		}
		registered = s.Peers
		return nil
	}); err != nil {
		fmt.Fprintf(os.Stderr, "Error saving state: %v\n", err)
		os.Exit(1)
	}
	sort.Strings(dropped)
	fmt.Printf("Removed %d entr(ies) whose peer is gone", len(dropped))
	if len(dropped) > 0 {
		fmt.Printf(": %s", strings.Join(dropped, " "))
	}
	fmt.Println()

	known := map[string]bool{}
	pids := map[int]bool{}
	for name, e := range registered {
		pids[e.PID] = true
		if e.Container != "" {
			known[e.Container] = true
		}
		known[containerName(name)] = true
	}

	var orphanC []string
	for _, c := range containers {
		if !known[c] {
			orphanC = append(orphanC, c)
		}
	}
	orphanP := orphanGoPeers(pids)

	if len(orphanC) == 0 && len(orphanP) == 0 {
		fmt.Println("No unregistered peers running.")
		return
	}
	fmt.Println()
	fmt.Println("Running with NO entry — not stopped (no session can claim them; the operator ends them):")
	for _, c := range orphanC {
		fmt.Printf("  container %s\n", c)
	}
	for _, p := range orphanP {
		fmt.Printf("  go peer   %-24s pid %-8d up %s\n", p.name, p.pid, p.age.Round(time.Minute))
	}
	fmt.Println()
	fmt.Println("To end them:")
	if len(orphanC) > 0 {
		fmt.Printf("  podman rm -f %s\n", strings.Join(orphanC, " "))
	}
	if len(orphanP) > 0 {
		var ids []string
		for _, p := range orphanP {
			ids = append(ids, strconv.Itoa(p.pid))
		}
		fmt.Printf("  kill %s\n", strings.Join(ids, " "))
	}
	fmt.Println("(A peer under a minute old may be a start still in flight; it is not listed.)")
	os.Exit(1)
}

// listEntityContainers lists the running or stopped containers peer-manager
// names (entity-pm-*). No podman on PATH is a host with no containers, and
// says so with a nil error; podman present but failing is an error.
func listEntityContainers() ([]string, error) {
	if _, err := exec.LookPath("podman"); err != nil {
		return nil, nil
	}
	out, err := exec.Command("podman", "ps", "-a", "--format", "{{.Names}}").Output()
	if err != nil {
		return nil, fmt.Errorf("podman ps: %w", err)
	}
	var cs []string
	for _, n := range strings.Fields(string(out)) {
		if strings.HasPrefix(n, containerName("")) {
			cs = append(cs, n)
		}
	}
	sort.Strings(cs)
	return cs, nil
}

type orphanPeer struct {
	pid  int
	name string
	age  time.Duration
}

// orphanGoPeers finds go peers that `start` launched — argv names an
// entity-peer binary and a -ready-file of start's shape — whose pid no entry
// holds. A peer started by hand (no -ready-file) is not peer-manager's and is
// not reported.
func orphanGoPeers(registered map[int]bool) []orphanPeer {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	uptime := procUptime()
	var out []orphanPeer
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || registered[pid] {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		argv := strings.Split(string(bytes.TrimRight(raw, "\x00")), "\x00")
		name, ok := managedPeerName(argv)
		if !ok {
			continue
		}
		age := procAge(e.Name(), uptime)
		if age < time.Minute {
			continue
		}
		out = append(out, orphanPeer{pid: pid, name: name, age: age})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// managedPeerName reports whether argv is a go peer `start` launched, and the
// peer name its ready file carries (entity-peer-<name>-<nanos>.ready).
func managedPeerName(argv []string) (string, bool) {
	if len(argv) == 0 || filepath.Base(argv[0]) != "entity-peer" {
		return "", false
	}
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] != "-ready-file" {
			continue
		}
		base := filepath.Base(argv[i+1])
		if !strings.HasPrefix(base, "entity-peer-") || !strings.HasSuffix(base, ".ready") {
			return "", false
		}
		mid := strings.TrimSuffix(strings.TrimPrefix(base, "entity-peer-"), ".ready")
		if k := strings.LastIndex(mid, "-"); k > 0 {
			mid = mid[:k]
		}
		return mid, true
	}
	return "", false
}

func procUptime() float64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	return f
}

// procAge is how long pid has run, from /proc/<pid>/stat field 22 (start time
// in clock ticks since boot; 100 Hz on every Linux this runs on).
func procAge(pid string, uptime float64) time.Duration {
	b, err := os.ReadFile(filepath.Join("/proc", pid, "stat"))
	if err != nil {
		return 0
	}
	s := string(b)
	if k := strings.LastIndexByte(s, ')'); k >= 0 {
		s = s[k+1:]
	}
	f := strings.Fields(s)
	if len(f) < 20 {
		return 0
	}
	ticks, err := strconv.ParseFloat(f[19], 64)
	if err != nil {
		return 0
	}
	return time.Duration((uptime - ticks/100) * float64(time.Second))
}

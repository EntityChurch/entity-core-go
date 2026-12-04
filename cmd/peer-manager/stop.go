package main

import (
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"
)

func cmdStop(args []string) {
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "Usage: peer-manager stop <name> | --all [--any-owner]\n")
		os.Exit(2)
	}

	state, err := loadState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading state: %v\n", err)
		os.Exit(1)
	}

	before := make(map[string]bool, len(state.Peers))
	for n := range state.Peers {
		before[n] = true
	}

	switch args[0] {
	case "--all":
		anyOwner := len(args) > 1 && args[1] == "--any-owner"
		if !stopAll(state, anyOwner) {
			return // refused; nothing changed, so do not rewrite state
		}
	case "--suffix":
		if len(args) != 2 || args[1] == "" {
			fmt.Fprintf(os.Stderr, "Usage: peer-manager stop --suffix SUFFIX\n")
			os.Exit(2)
		}
		stopSuffix(state, args[1])
	default:
		stopPeer(state, args[0])
	}

	// Stopping is slow and runs on a snapshot; the file gets only the names
	// this call removed, against whatever it holds now (updateState).
	var removed []string
	for n := range before {
		if _, ok := state.Peers[n]; !ok {
			removed = append(removed, n)
		}
	}
	if err := updateState(func(s *State) error {
		for _, n := range removed {
			delete(s.Peers, n)
		}
		return nil
	}); err != nil {
		fmt.Fprintf(os.Stderr, "Error saving state: %v\n", err)
		os.Exit(1)
	}
}

// stopSuffix stops every peer whose name ends in suffix, and every container
// named for one whose entry is gone. It is a run's teardown: a harness names
// each peer it starts <role>-<run stamp> and stops them all by the stamp, so
// a peer added to the harness later is not one its cleanup forgot. Until
// 2026-10-16 validate-complete.sh's EXIT trap listed names by hand and missed
// six of the twelve it starts.
func stopSuffix(state *State, suffix string) {
	containers, err := listEntityContainers()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: %v — stopping registered peers only; an unregistered container ending in %q is not reached\n", err, suffix)
	}
	for _, name := range namesWithSuffix(state, suffix, containers) {
		stopPeer(state, name)
	}
}

// namesWithSuffix is stopSuffix's selection, pure so it is testable: the
// registered names ending in suffix, plus the peer name of any entity-pm-
// container ending in it that has no entry.
func namesWithSuffix(state *State, suffix string, containers []string) []string {
	seen := map[string]bool{}
	var out []string
	for name := range state.Peers {
		if strings.HasSuffix(name, suffix) {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, c := range containers {
		name := strings.TrimPrefix(c, containerName(""))
		if name != c && strings.HasSuffix(name, suffix) && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// stopAll stops the peers this session owns. Returns false if it refused,
// in which case nothing was touched.
//
// THE INCIDENT THIS EXISTS FOR (2026-08-12). The state file is one file per
// HOST (~/.entity/peer-manager.json), and the go, rust and py sessions all
// drive this same binary against it. `--all` used to iterate every entry, so
// any session's teardown killed every other session's peers — a core-rust
// session stopped core-py's `pyf1` mid-run and had to report it, which is the
// only reason anyone found out. The peers are cheap to restart; a validation
// run that silently lost its counterpart halfway is not, because it fails as
// a conformance result rather than as an error.
//
// The rule: `--all` stops only peers whose Owner matches ENTITY_PEER_OWNER,
// and REFUSES (touching nothing) rather than guessing when it cannot attribute
// them. `--any-owner` is the explicit override, because "tear down everything
// on this host" is a legitimate thing to want — it just has to be said out
// loud rather than being the default meaning of "all".
func stopAll(state *State, anyOwner bool) bool {
	me := currentOwner()
	mine, theirs := partitionByOwner(state, me, anyOwner)

	if len(theirs) > 0 {
		fmt.Fprintf(os.Stderr, "Not stopping %d peer(s) this session cannot claim:\n", len(theirs))
		for _, name := range theirs {
			e := state.Peers[name]
			owner := e.Owner
			if owner == "" {
				owner = "<unattributed>"
			}
			fmt.Fprintf(os.Stderr, "  %-15s type=%-7s owner=%-12s started=%s\n", name, e.Type, owner, e.StartedAt)
		}
		if me == "" {
			fmt.Fprintf(os.Stderr, "This session set no ENTITY_PEER_OWNER, so it owns nothing and --all can claim nothing.\n")
		}
		fmt.Fprintf(os.Stderr, "Stop them by name, or pass --any-owner to stop every peer on this host.\n")
	}

	if len(mine) == 0 {
		fmt.Fprintf(os.Stderr, "No peers owned by this session; nothing stopped.\n")
		return len(theirs) == 0 // nothing to save either way, but distinguish refusal from empty
	}
	for _, name := range mine {
		stopPeer(state, name)
	}
	return true
}

// partitionByOwner splits the state's peers into the ones this caller may
// stop under `--all` and the ones it may not. Pure, so the attribution rule
// is testable without starting or killing anything — the rule is the whole
// point of the fix, and a rule with no test is how it comes back.
func partitionByOwner(state *State, me string, anyOwner bool) (mine, theirs []string) {
	for name, entry := range state.Peers {
		switch {
		case anyOwner:
			mine = append(mine, name)
		case me != "" && entry.Owner == me:
			mine = append(mine, name)
		default:
			theirs = append(theirs, name)
		}
	}
	sort.Strings(mine)
	sort.Strings(theirs)
	return mine, theirs
}

func stopPeer(state *State, name string) {
	entry, ok := state.Peers[name]
	if !ok {
		// A container peer whose state entry is already gone (a failed run's
		// cleanup drops the entry, and the container can outlive it) still has
		// its deterministic name, so it is still stoppable by name. Without
		// this an agent seat, which may not kill, cannot reap its own peer.
		if cname := containerName(name); containerExists(cname) {
			stopContainerPeer(state, name, &PeerEntry{Name: name, Container: cname})
			return
		}
		fmt.Fprintf(os.Stderr, "Peer %q not found\n", name)
		return
	}

	// Containerized peers (rust/python) are torn down through podman: the peers
	// ignore SIGTERM, so SIGKILLing the attached `podman run` client would
	// orphan the container. `podman stop` cleanly stops the container (which the
	// --rm then removes and the attached client follows out).
	if entry.Container != "" {
		stopContainerPeer(state, name, entry)
		return
	}

	if !isAlive(entry.PID) {
		fmt.Printf("Peer %q (pid %d) already dead, cleaning up\n", name, entry.PID)
		delete(state.Peers, name)
		return
	}

	// Send SIGTERM.
	proc, err := os.FindProcess(entry.PID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Cannot find process %d: %v\n", entry.PID, err)
		delete(state.Peers, name)
		return
	}

	fmt.Printf("Stopping peer %q (pid %d)...\n", name, entry.PID)
	proc.Signal(syscall.SIGTERM)

	// Managed peers are detached (peer-manager start exits after launching
	// them), so they are NOT children of this `stop` invocation. proc.Wait()
	// returns immediately with "no child processes" for a non-child — relying
	// on it made the SIGKILL escalation dead code and leaked any peer that
	// ignored SIGTERM (dropped from state but left running, holding its port).
	// Poll isAlive (signal-0 existence check, works for non-children) instead.
	if waitGone(entry.PID, 5*time.Second) {
		fmt.Printf("Peer %q stopped\n", name)
	} else {
		fmt.Printf("Peer %q didn't stop in 5s, sending SIGKILL\n", name)
		proc.Kill()
		if !waitGone(entry.PID, 3*time.Second) {
			fmt.Fprintf(os.Stderr, "Warning: peer %q (pid %d) still alive after SIGKILL — manual cleanup may be needed\n", name, entry.PID)
		}
	}

	delete(state.Peers, name)
}

// stopContainerPeer tears down a containerized peer via podman. `podman stop`
// sends the container's StopSignal (SIGTERM) then SIGKILLs after the timeout;
// the peers ignore SIGTERM, so a short --time keeps teardown brisk. The
// container ran with --rm, so it's removed on stop; rm -f mops up if it somehow
// lingered. The attached `podman run` client exits once the container is gone.
func stopContainerPeer(state *State, name string, entry *PeerEntry) {
	fmt.Printf("Stopping peer %q (container %s)...\n", name, entry.Container)
	stop := exec.Command("podman", "stop", "--time", "3", entry.Container)
	stop.Stdout = os.Stderr
	stop.Stderr = os.Stderr
	if err := stop.Run(); err != nil {
		// Already gone, or stop failed — force-remove as cleanup.
		exec.Command("podman", "rm", "-f", entry.Container).Run()
	}

	if entry.PID > 0 {
		waitGone(entry.PID, 5*time.Second)
	}

	fmt.Printf("Peer %q stopped\n", name)
	delete(state.Peers, name)
}

// containerExists reports whether podman has a container named cname. No
// podman on PATH: it has none.
func containerExists(cname string) bool {
	if _, err := exec.LookPath("podman"); err != nil {
		return false
	}
	return exec.Command("podman", "container", "exists", cname).Run() == nil
}

// waitGone polls until the process is no longer alive or the timeout elapses.
// Returns true if the process is gone. Works for non-child processes (uses
// the signal-0 existence check via isAlive), unlike proc.Wait().
func waitGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !isAlive(pid) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return !isAlive(pid)
}

package vt

import (
	"testing"

	"go.entitychurch.org/entity-core-go/ext/hostprocess/internal/tmuxread"
)

// rebuilds is §23.4 at the emulator: a fresh tmux pane given every byte, and
// one given the screen's bytes and then what followed, show the same cells,
// cursor and modes; and the probe, written to both after that, draws the
// same in both, so what no cell shows (charsets, tab stops, the saved
// cursor, the normal buffer beneath the alternate) is checked too.
func rebuilds(t *testing.T, tm *tmuxread.Server, cols, rows int, before, after [][]byte, probe string) {
	t.Helper()
	snap := screenAfter(t, cols, rows, before)
	if err := inNamedSet(snap.Bytes[:len(snap.Bytes)-snap.Cut]); err != nil {
		t.Fatalf("the screen's bytes leave §23.1's set: %v\n%q", err, snap.Bytes)
	}
	var every, fromScreen []byte
	for _, b := range before {
		every = append(every, b...)
	}
	fromScreen = append(fromScreen, snap.Bytes...)
	for _, b := range after {
		every = append(every, b...)
		fromScreen = append(fromScreen, b...)
	}
	want := tm.Read(cols, rows, every, []byte(probe))
	got := tm.Read(cols, rows, fromScreen, []byte(probe))
	// tmux answers the questions in the bytes; given every byte it may
	// answer ones the screen's reader never saw. Not a cell, not compared.
	want.Answers, got.Answers = "", ""
	if want != got {
		t.Errorf("a fresh tmux pane given the screen and then the items after it differs from one given every byte\n%s\nscreen bytes: %q", tmuxread.Diff(want, got), snap.Bytes)
	}
}

func screenAfter(t *testing.T, cols, rows int, chunks [][]byte) Snapshot {
	t.Helper()
	term := New(cols, rows, 1000, nil)
	for _, b := range chunks {
		term.Feed(b)
	}
	return term.Snapshot()
}

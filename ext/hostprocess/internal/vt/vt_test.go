package vt

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/ext/hostprocess/internal/tmuxread"
)

func bs(s ...string) [][]byte {
	out := make([][]byte, len(s))
	for i, x := range s {
		out[i] = []byte(x)
	}
	return out
}

// The cases §22.5 and §23.3 list, each set before the screen and exercised
// after it, rebuilt in tmux (§23.4). A case's name says the item.
//
// Mutations (§23.4): mut_privatesequences (the screen leaves §23.1's set) →
// every case red at the set check; mut_wholepenerase → "an erase under a pen"
// red; mut_droppendingwrap → both pending-wrap cases red.
func TestScreenRebuildsInAnotherTerminal(t *testing.T) {
	tm := tmuxread.New(t)
	lines := func(n int, f string) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, f, i)
		}
		return b.String()
	}
	cases := []struct {
		name       string
		cols, rows int
		before     [][]byte
		after      [][]byte
		probe      string
	}{
		{name: "cells and pens", cols: 40, rows: 8,
			before: bs("plain \x1b[1;31mbold red\x1b[0m \x1b[4;44munder blue\x1b[0m\r\n\x1b[38;5;200m256\x1b[38;2;10;20;30m rgb\x1b[7m inverse\x1b[0m\r\n\x1b[3;9mitalic strike\x1b[0m"),
			probe:  "\x1b[3;1Hafter"},
		{name: "the pen in effect", cols: 40, rows: 6,
			before: bs("x\x1b[1;32;45m"), probe: "pen"},
		{name: "an erase under a pen (23.2)", cols: 30, rows: 6,
			before: bs("keep this line\r\n\x1b[4;7;41mtext\x1b[K\r\n\x1b[2J\x1b[0mback"),
			probe:  "!"},
		{name: "scroll region and scrolling inside it", cols: 30, rows: 10,
			before: bs(lines(10, "row %d\r\n")[:60], "\x1b[3;7r\x1b[7;1H"),
			probe:  "\n\n\nX"},
		{name: "origin mode", cols: 30, rows: 10,
			before: bs("\x1b[4;8r\x1b[?6h\x1b[2;3Hin"),
			probe:  "\x1b[1;1Ho\x1b[6n"},
		{name: "insert mode", cols: 30, rows: 4,
			before: bs("abcdef\x1b[1;3H\x1b[4h"),
			probe:  "XY"},
		{name: "cursor keys, keypad, mouse, bracketed paste, title", cols: 30, rows: 4,
			before: bs("\x1b[?1h\x1b=\x1b[?1002h\x1b[?1006h\x1b[?2004h\x1b]2;a title\x1b\\t"),
			probe:  "p"},
		{name: "cursor hidden", cols: 30, rows: 4,
			before: bs("h\x1b[?25l"), probe: "i"},
		{name: "charsets: the drawing set in G1, shifted out", cols: 30, rows: 4,
			before: bs("\x1b)0\x0elqk\x0f ascii \x0e"),
			probe:  "qx\x0fq"},
		{name: "charsets: the drawing set in G0", cols: 30, rows: 4,
			before: bs("\x1b(0lqqk"),
			probe:  "x\x1b(Bx"},
		{name: "tab stops", cols: 40, rows: 4,
			before: bs("\x1b[3g\x1b[1;5H\x1bH\x1b[1;13H\x1bH\x1b[1;30H\x1bH\x1b[1;1H"),
			probe:  "\ta\tb\tc"},
		{name: "the saved cursor", cols: 30, rows: 6,
			before: bs("\x1b)0\x0e\x1b[33m\x1b[3;5H\x1b7\x0f\x1b[0m\x1b[1;1Hmoved"),
			probe:  "\x1b8q"},
		{name: "a pending wrap", cols: 20, rows: 4,
			before: bs(strings.Repeat("w", 20)),
			probe:  "N"},
		{name: "a pending wrap on the last row", cols: 20, rows: 3,
			before: bs("\x1b[3;1H" + strings.Repeat("z", 20)),
			probe:  "N"},
		{name: "a wide character ending a row", cols: 20, rows: 4,
			before: bs(strings.Repeat("a", 18) + "中"),
			probe:  "N"},
		{name: "a wide character that wrapped", cols: 20, rows: 4,
			before: bs(strings.Repeat("a", 19) + "中x"),
			probe:  "N"},
		{name: "the alternate screen, the normal one beneath it", cols: 30, rows: 6,
			before: bs("normal 1\r\nnormal 2", "\x1b[?1049h\x1b[2;2Halternate\x1b[3;3H"),
			probe:  "A\x1b[?1049lB"},
		{name: "scrollback with a wrapped line", cols: 20, rows: 5,
			before: bs(lines(8, "line %d\r\n"), strings.Repeat("long", 12)+"\r\n", lines(4, "tail %d\r\n")),
			probe:  "end"},
		{name: "autowrap off", cols: 20, rows: 4,
			before: bs("\x1b[?7l" + strings.Repeat("o", 25)),
			probe:  "XY"},
		{name: "REP", cols: 30, rows: 4,
			before: bs("-\x1b[9b|"),
			probe:  "r"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rebuilds(t, tm, c.cols, c.rows, c.before, c.after, c.probe)
		})
	}
}

// §23.1: a sequence or character a read cut ends the screen's bytes, and the
// log's next bytes complete it in the fresh terminal.
func TestScreenEndsWithWhatAReadCut(t *testing.T) {
	tm := tmuxread.New(t)
	e := []byte("é")
	for _, c := range []struct {
		name          string
		before, after [][]byte
	}{
		{"a sequence", bs("cut \x1b[3"), bs("1mred\x1b[0m done")},
		{"a character", [][]byte{[]byte("cut "), e[:1]}, [][]byte{e[1:], []byte(" whole")}},
		{"an OSC", bs("t\x1b]2;ti"), bs("tle\x1b\\x")},
	} {
		t.Run(c.name, func(t *testing.T) {
			rebuilds(t, tm, 30, 4, c.before, c.after, "p")
		})
	}
}

// §22.3: the four questions, answered from the state after the byte that
// asked, once each, a question a read cut once it completes.
func TestTheBridgeAnswersTheProgramsQuestions(t *testing.T) {
	var got []string
	term := New(80, 24, 10, func(b []byte) { got = append(got, string(b)) })
	term.Feed([]byte("\x1b[c\x1b[0c\x1b[>c\x1b[5n\x1b[3;5H\x1b[6n"))
	term.Feed([]byte("\x1b[4;10r\x1b[?6h\x1b[2;7H\x1b[6"))
	term.Feed([]byte("n"))
	want := []string{"\x1b[?6c", "\x1b[?6c", "\x1b[>0;0;0c", "\x1b[0n", "\x1b[3;5R", "\x1b[2;7R"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("answers %q, want %q (CPR relative to the region in origin mode)", got, want)
	}
	// A question the emulator does not answer goes unanswered.
	got = nil
	term.Feed([]byte("\x1b[18t\x1b[?996n"))
	if len(got) != 0 {
		t.Fatalf("answered %q to questions it does not answer", got)
	}
}

// §22.2: a resize is taken between two bytes; cells keep their place, and the
// screen written after it is of the new size.
func TestResizeTakesTheNewSize(t *testing.T) {
	term := New(20, 5, 10, nil)
	term.Feed([]byte("one\r\ntwo\r\nthree\r\nfour\r\nfive"))
	term.Resize(30, 3)
	if c, r := term.Size(); c != 30 || r != 3 {
		t.Fatalf("size %d×%d, want 30×3", c, r)
	}
	if got := term.CellAt(0, 2).Text; got != "f" {
		t.Fatalf("the cursor's row moved: bottom row starts %q, want the row with the cursor (five)", got)
	}
	if term.Scrollback() != 2 {
		t.Fatalf("scrollback %d, want the 2 rows the screen lost above the cursor", term.Scrollback())
	}
	snap := term.Snapshot()
	if snap.Cols != 30 || snap.Rows != 3 || snap.Scrollback != 2 {
		t.Fatalf("snapshot %d×%d scrollback %d", snap.Cols, snap.Rows, snap.Scrollback)
	}
	if !bytes.Contains(snap.Bytes, []byte("five")) {
		t.Fatalf("the screen lost its cells: %q", snap.Bytes)
	}
}

// §23.2: switching buffers fills with the background alone, xterm's and
// xterm.js's reading. tmux clears the alternate buffer with the default
// background whatever the pen (measured, tmux 3.5a), so it cannot judge this
// case and the emulator is held to the text directly. The screen still
// writes every row of such a buffer, so a reader that clears at 1049 under
// the saved pen's background shows what this one does.
func TestEnteringTheAlternateBufferFillsWithTheBackground(t *testing.T) {
	term := New(30, 5, 10, nil)
	term.Feed([]byte("n\x1b[44m\x1b[?1049h\x1b[0mon alt"))
	blue := Color{Kind: ColorIndexed, Index: 4}
	if c := term.CellAt(0, 0); c.Pen != (Pen{BG: blue}) || c.Text != "" {
		t.Fatalf("the alternate buffer's first cell is %+v, want a blank on the background the pen had at 1049", c)
	}
	if c := term.CellAt(29, 4); c.Pen != (Pen{BG: blue}) {
		t.Fatalf("the alternate buffer's last cell is %+v, want the background alone", c)
	}
	snap := term.Snapshot()
	if err := inNamedSet(snap.Bytes); err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(snap.Bytes, []byte("\x1b[0;44m")); n < 2 {
		t.Fatalf("the screen does not write the alternate buffer's blank rows on their background: %q", snap.Bytes)
	}
}

// New-line mode (LNM, SM 20; Am. 13 §24, rust -20-g R-20g-2) moves a cell: a
// line feed also returns the carriage. The emulator keeps it, and the screen
// writes it, last of the modes, and omits nothing. tmux 3.5a ignores LNM
// (measured: given "one CSI 20 h LF two" it draws two at column 3), so it
// cannot judge this case, and the emulator is held to the text here: a reader
// without LNM, given every byte, lays the lines out otherwise than the screen
// it is given shows, so "it ignores it in both streams alike" does not hold.
func TestNewLineModeIsKeptAndWritten(t *testing.T) {
	term := New(20, 4, 10, nil)
	term.Feed([]byte("\x1b[20hab\ncd"))
	if c := term.CellAt(0, 1); c.Text != "c" {
		t.Fatalf("under LNM a line feed returns the carriage: row 2 starts %q, want c", c.Text)
	}
	snap := term.Snapshot()
	if err := inNamedSet(snap.Bytes); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(snap.Bytes, []byte("\x1b[20h")) {
		t.Fatalf("the screen does not end its modes with SM 20 while LNM is on: %q", snap.Bytes)
	}
	term.Feed([]byte("\x1b[20l"))
	if s := term.Snapshot(); bytes.Contains(s.Bytes, []byte("\x1b[20h")) {
		t.Fatalf("SM 20 written after LNM was reset: %q", s.Bytes)
	}
}

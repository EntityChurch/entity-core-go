// Package tmuxread is PROC-31's reader over the wire (the process draft,
// Am. 12 section 23.4): a terminal other than the bridge's own, whichever
// bridge that is. It gives a fresh tmux pane bytes, on a private server only
// its caller uses, and reads back what tmux shows: cells with their
// renditions, the cursor, the modes, the region, the title, whether a paste
// arrives bracketed, and what a probe written afterwards draws. tmux erases
// with the background alone, section 23.2's reading.
//
// ext/hostprocess/internal/tmuxread is the same reader for go's own tests;
// a module boundary keeps them apart, so a change to one is made to both.
package tmuxread

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Seen is what a pane showed.
type Seen struct {
	Screen string // the pane's cells, history first, with their renditions
	Hidden string // with the alternate screen showing, the normal one beneath it
	State  string // cursor, modes, region, title
	Paste  bool   // a paste arrives bracketed
	Probe  string // what the pane drew after the probe bytes
}

// Server is one private tmux server, on a socket in its own directory.
type Server struct {
	dir  string
	sock string
	conf string
	n    int
}

// ErrNoTmux is a host with no reader: the row it serves fails, never passes.
var ErrNoTmux = errors.New("no tmux on this host: PROC-31 rebuilds in a terminal other than the bridge's own (section 23.4), and this validator's is tmux")

// New makes a server under dir (removed by Close). It starts no process
// until the first Read.
func New(dir string) (*Server, error) {
	if _, err := exec.LookPath("tmux"); err != nil {
		return nil, ErrNoTmux
	}
	d, err := os.MkdirTemp(dir, "tmuxread-")
	if err != nil {
		return nil, err
	}
	s := &Server{dir: d, sock: filepath.Join(d, "s"), conf: filepath.Join(d, "tmux.conf")}
	// scroll-on-clear is tmux's own choice to keep a cleared screen in its
	// history, not a reading of the bytes: off, a clear erases as a
	// terminal's does.
	if err := os.WriteFile(s.conf, []byte("set -g history-limit 5000\nset -g scroll-on-clear off\n"), 0o600); err != nil {
		return nil, err
	}
	return s, nil
}

// Close ends this server, the one process this package starts, and removes
// its directory.
func (s *Server) Close() {
	_ = exec.Command("tmux", "-S", s.sock, "kill-server").Run()
	_ = os.RemoveAll(s.dir)
}

// capture is a capture-pane, read as seen.
func (s *Server) capture(args ...string) (string, error) {
	out, err := s.tmux(append([]string{"capture-pane"}, args...)...)
	return asSeenLines(out), err
}

func (s *Server) tmux(args ...string) (string, error) {
	out, err := exec.Command("tmux", append([]string{"-S", s.sock, "-f", s.conf}, args...)...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("tmux %v: %v %s", args, err, out)
	}
	return asSeen(string(out)), nil
}

// Read gives a fresh cols × rows pane the bytes and reads it back; then it
// writes probe, reads what it drew, and pastes once.
func (s *Server) Read(cols, rows int, b, probe []byte) (Seen, error) {
	s.n++
	name := fmt.Sprintf("p%d", s.n)
	in := filepath.Join(s.dir, name+".bytes")
	probeFile := filepath.Join(s.dir, name+".probe")
	done := filepath.Join(s.dir, name+".done")
	probed := filepath.Join(s.dir, name+".probed")
	input := filepath.Join(s.dir, name+".in")
	if err := os.WriteFile(in, b, 0o600); err != nil {
		return Seen{}, err
	}
	if err := os.WriteFile(probeFile, probe, 0o600); err != nil {
		return Seen{}, err
	}
	// raw: no output processing, so a LF is a LF; the pane's input is kept.
	cmd := fmt.Sprintf("stty raw -echo; cat %q; : > %q; while [ ! -e %q.go ]; do sleep 0.02; done; cat %q; : > %q; exec cat > %q",
		in, done, probeFile, probeFile, probed, input)
	if _, err := s.tmux("new-session", "-d", "-x", fmt.Sprint(cols), "-y", fmt.Sprint(rows), "-s", name, "sh -c '"+strings.ReplaceAll(cmd, "'", `'\''`)+"'"); err != nil {
		return Seen{}, err
	}
	defer func() { _, _ = s.tmux("kill-session", "-t", name) }()
	target := name + ":0.0"
	if err := s.wait(done, target); err != nil {
		return Seen{}, err
	}
	var seen Seen
	var err error
	if seen.Screen, err = s.capture("-p", "-e", "-N", "-S", "-", "-t", target); err != nil {
		return seen, err
	}
	if seen.State, err = s.tmux("display", "-p", "-t", target, "#{cursor_x},#{cursor_y} cursor=#{cursor_flag} alt=#{alternate_on} insert=#{insert_flag} ckeys=#{keypad_cursor_flag} keypad=#{keypad_flag} wrap=#{wrap_flag} origin=#{origin_flag} mouse=#{mouse_standard_flag}#{mouse_button_flag}#{mouse_all_flag}#{mouse_any_flag} sgr=#{mouse_sgr_flag} utf8=#{mouse_utf8_flag} region=#{scroll_region_upper}-#{scroll_region_lower} title=#{pane_title} history=#{history_size}"); err != nil {
		return seen, err
	}
	if strings.Contains(seen.State, "alt=1") {
		if seen.Hidden, err = s.capture("-p", "-e", "-N", "-a", "-t", target); err != nil {
			return seen, err
		}
	}
	if err := os.WriteFile(probeFile+".go", nil, 0o600); err != nil {
		return seen, err
	}
	if err := s.wait(probed, target); err != nil {
		return seen, err
	}
	cells, err := s.capture("-p", "-e", "-N", "-t", target)
	if err != nil {
		return seen, err
	}
	cur, err := s.tmux("display", "-p", "-t", target, "#{cursor_x},#{cursor_y} alt=#{alternate_on}")
	if err != nil {
		return seen, err
	}
	seen.Probe = cells + "\n" + cur
	time.Sleep(50 * time.Millisecond)
	if _, err := s.tmux("set-buffer", "-b", "x", "PASTE"); err != nil {
		return seen, err
	}
	if _, err := s.tmux("paste-buffer", "-p", "-b", "x", "-t", target); err != nil {
		return seen, err
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		got, _ := os.ReadFile(input)
		if bytes.Contains(got, []byte("PASTE")) {
			seen.Paste = bytes.Contains(got, []byte("\x1b[200~PASTE\x1b[201~"))
			return seen, nil
		}
		if time.Now().After(deadline) {
			return seen, errors.New("the paste did not reach the tmux pane")
		}
	}
}

// wait waits for f, then until the pane reads the same twice: tmux has
// drawn every byte the pane's program wrote.
func (s *Server) wait(f, target string) error {
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(f); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the tmux pane did not finish reading %s", filepath.Base(f))
		}
	}
	prev := ""
	for i := 0; i < 50; i++ {
		time.Sleep(40 * time.Millisecond)
		a, err := s.capture("-p", "-e", "-N", "-S", "-", "-t", target)
		if err != nil {
			return err
		}
		b, err := s.tmux("display", "-p", "-t", target, "#{cursor_x},#{cursor_y},#{pane_title}")
		if err != nil {
			return err
		}
		if a+b == prev {
			return nil
		}
		prev = a + b
	}
	return nil
}

var decGraphics = map[rune]rune{
	'`': '◆', 'a': '▒', 'b': '␉', 'c': '␌', 'd': '␍', 'e': '␊', 'f': '°', 'g': '±',
	'h': '␤', 'i': '␋', 'j': '┘', 'k': '┐', 'l': '┌', 'm': '└', 'n': '┼', 'o': '⎺',
	'p': '⎻', 'q': '─', 'r': '⎼', 's': '⎽', 't': '├', 'u': '┤', 'v': '┴', 'w': '┬',
	'x': '│', 'y': '≤', 'z': '≥', '{': 'π', '|': '≠', '}': '£', '~': '·', '_': ' ',
}

// asSeen writes a capture's drawing-set cells as the glyphs they draw: tmux
// captures one as SO, its ASCII byte, SI, where a screen writes the glyph.
func asSeen(capture string) string {
	var b strings.Builder
	shifted := false
	for _, r := range capture {
		switch {
		case r == 0x0e:
			shifted = true
		case r == 0x0f:
			shifted = false
		case shifted:
			if m, ok := decGraphics[r]; ok {
				r = m
			}
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Diff says how two reads differ, line by line; "" when they agree.
func Diff(want, got Seen) string {
	var b strings.Builder
	field := func(name, w, g string) {
		if w == g {
			return
		}
		wl, gl := strings.Split(w, "\n"), strings.Split(g, "\n")
		for i := 0; i < len(wl) || i < len(gl); i++ {
			var a, c string
			if i < len(wl) {
				a = wl[i]
			}
			if i < len(gl) {
				c = gl[i]
			}
			if a != c {
				fmt.Fprintf(&b, "%s line %d: every byte %q, from the screen %q; ", name, i, a, c)
			}
		}
	}
	field("cells", want.Screen, got.Screen)
	field("beneath", want.Hidden, got.Hidden)
	field("state", want.State, got.State)
	field("probe", want.Probe, got.Probe)
	if want.Paste != got.Paste {
		fmt.Fprintf(&b, "bracketed paste: every byte %v, from the screen %v", want.Paste, got.Paste)
	}
	return b.String()
}

// asSeenLines writes each line of a capture as its cells are seen (Am. 12
// 23.4): "a character by its glyph, colours and attributes; a blank by its
// background and whatever is drawn across it". Two bridges may write the
// same cells by different sequences (a blank as a space or not at all, a
// colour reset or left implied), and tmux's capture repeats that difference;
// this form does not. Each run of cells is written once with its rendition,
// a blank's rendition is its background and what draws across it
// (underline, strike, overline, and with inverse its foreground), and blanks
// at a line's end that show nothing are dropped.
func asSeenLines(capture string) string {
	lines := strings.Split(capture, "\n")
	for i, l := range lines {
		lines[i] = asSeenLine(l)
	}
	return strings.Join(lines, "\n")
}

type rendition struct {
	fg, bg, ul string
	attrs      map[int]bool
}

func (r rendition) key(blank bool) string {
	var on []int
	for a, set := range r.attrs {
		if !set {
			continue
		}
		if blank && a != 4 && a != 7 && a != 9 && a != 53 {
			continue // bold, faint, italic, blink and hidden show nothing on a blank
		}
		on = append(on, a)
	}
	sort.Ints(on)
	k := "bg=" + r.bg + fmt.Sprint(on)
	if !blank || r.attrs[7] {
		k += " fg=" + r.fg
	}
	if r.attrs[4] {
		k += " ul=" + r.ul
	}
	return k
}

func asSeenLine(l string) string {
	type cell struct {
		r   rune
		key string
	}
	var cells []cell
	cur := rendition{attrs: map[int]bool{}}
	rs := []rune(l)
	for i := 0; i < len(rs); i++ {
		if rs[i] == 0x1b && i+1 < len(rs) && rs[i+1] == '[' {
			j := i + 2
			for j < len(rs) && (rs[j] < 0x40 || rs[j] > 0x7e) {
				j++
			}
			if j < len(rs) && rs[j] == 'm' {
				cur = applySGR(cur, string(rs[i+2:j]))
			}
			i = j
			continue
		}
		if rs[i] == 0x1b { // another sequence: no cell
			i++
			continue
		}
		cells = append(cells, cell{rs[i], cur.key(rs[i] == ' ')})
	}
	plain := rendition{attrs: map[int]bool{}}.key(true)
	for len(cells) > 0 && cells[len(cells)-1].r == ' ' && cells[len(cells)-1].key == plain {
		cells = cells[:len(cells)-1]
	}
	var b strings.Builder
	last := plain
	for _, c := range cells {
		if c.key != last {
			b.WriteString("[" + c.key + "]")
			last = c.key
		}
		b.WriteRune(c.r)
	}
	return b.String()
}

func applySGR(r rendition, params string) rendition {
	attrs := map[int]bool{}
	for k, v := range r.attrs {
		attrs[k] = v
	}
	r.attrs = attrs
	if params == "" {
		params = "0"
	}
	ps := strings.Split(params, ";")
	for i := 0; i < len(ps); i++ {
		sub := strings.Split(ps[i], ":")
		n, _ := strconv.Atoi(sub[0])
		switch {
		case n == 0:
			r = rendition{attrs: map[int]bool{}}
		case n == 4 && len(sub) > 1 && sub[1] == "0":
			r.attrs[4] = false
		case n == 4 && len(sub) > 1:
			r.attrs[4], r.ul = true, sub[1]
		case n == 21:
			r.attrs[4], r.ul = true, "2"
		case (n >= 1 && n <= 9) || n == 53:
			r.attrs[n] = true
		case n == 22:
			r.attrs[1], r.attrs[2] = false, false
		case n >= 23 && n <= 29:
			r.attrs[n-20] = false
		case n == 55:
			r.attrs[53] = false
		case n >= 30 && n <= 37, n >= 90 && n <= 97:
			r.fg = strconv.Itoa(n)
		case n == 39:
			r.fg = ""
		case n >= 40 && n <= 47, n >= 100 && n <= 107:
			r.bg = strconv.Itoa(n)
		case n == 49:
			r.bg = ""
		case n == 59:
			// the underline's colour is not compared: a reader may not draw it
		case n == 38 || n == 48 || n == 58:
			var v string
			if len(sub) > 1 {
				v = strings.Join(sub[1:], ":")
			} else if i+1 < len(ps) && ps[i+1] == "5" && i+2 < len(ps) {
				v, i = "5:"+ps[i+2], i+2
			} else if i+1 < len(ps) && ps[i+1] == "2" && i+4 < len(ps) {
				v, i = "2:"+ps[i+2]+":"+ps[i+3]+":"+ps[i+4], i+4
			}
			switch n {
			case 38:
				r.fg = v
			case 48:
				r.bg = v
			}
		}
	}
	return r
}

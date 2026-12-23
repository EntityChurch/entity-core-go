package vt

import (
	"bytes"
	"strconv"
)

// Snapshot is a screen as §22.4 binds it.
type Snapshot struct {
	Cols, Rows int
	Bytes      []byte // VT bytes that rebuild the screen in a fresh terminal of Cols × Rows
	Scrollback int    // lines above the screen the bytes carry
	Cut        int    // the bytes' last Cut are a sequence or character a read cut (§23.1)
}

// Snapshot writes the terminal's state as VT bytes (§22.4, §22.5), drawn only
// from §23.1's set: text in UTF-8; C0 CR and LF; ESC SCS, SI, SO, HTS, DECSC,
// DECKPAM; CSI CUP, DECSTBM, SGR (';'), SM/RM 4 and 20, TBC, REP and DECSET of 1, 6,
// 7, 25, 1049, 2004 and the mouse modes; OSC 2 ended by ESC \. A fresh
// terminal of the same size, given them, shows every item of §22.5's list and
// §23.3's, new-line mode among the modes (Am. 13): nothing is omitted.
//
// The order is what keeps each step from undoing one before it: the cells
// first (written at the defaults, so no mode moves them), the saved cursors,
// the tab stops, the region and origin (both home the cursor), then the
// cursor, then what changes no cell. The bytes end with any sequence or
// character a read cut, which the log's next bytes complete (§23.1).
func (t *Terminal) Snapshot() Snapshot {
	var w writer
	w.cols = t.cols

	// 1. The normal buffer, scrollback first, written down a whole-screen
	// region so the lines past the screen's height scroll into the
	// scrollback of the terminal reading them.
	all := make([]line, 0, len(t.scrollback)+t.rows)
	all = append(all, t.scrollback...)
	all = append(all, t.primary.lines...)
	for i, l := range all {
		last := i == len(all)-1
		wraps := l.wrapped && !last
		written := w.cells(l.cells, wraps)
		if last {
			break
		}
		if wraps {
			if written == len(l.cells) && !w.lineEmpty(all[i+1].cells) {
				continue // the next character wraps, as it did
			}
		}
		w.pen(Pen{})
		w.raw("\r\n")
	}

	// 2. With the alternate buffer showing: the normal buffer's saved cursor
	// is where 1049 saved it, so set it and enter by 1049, which saves it
	// again and clears the alternate buffer; then the alternate's cells.
	// Some terminals clear it with the pen in effect at 1049, which is the
	// saved one: under a coloured background every row is written whole.
	if t.altOn {
		w.savedState(t.primary.saved)
		if mutPrivateSequences {
			w.raw("\x1b[?1047h")
		} else {
			w.raw("\x1b[?1049h")
		}
		whole := t.primary.saved.cur.pen.BG != (Color{})
		w.defaults()
		for y, l := range t.alt.lines {
			if !whole && w.lineEmpty(l.cells) {
				continue
			}
			w.cup(0, y)
			w.cells(l.cells, whole)
		}
	}

	// 3. The saved cursor of the buffer showing (§23.3 `saved-cursor`).
	if s := t.buf().saved; s.set {
		w.savedState(s)
		w.raw("\x1b7")
		w.defaults()
	}

	// 4. Tab stops, when they are not a fresh terminal's.
	if !equalTabs(t.tabs, defaultTabs(t.cols)) {
		w.raw("\x1b[3g")
		for x, on := range t.tabs {
			if on {
				w.cup(x, 0)
				w.raw("\x1bH")
			}
		}
	}

	// 5. The scroll region, then origin mode: each homes the cursor.
	if t.top != 0 || t.bottom != t.rows-1 {
		w.csi(strconv.Itoa(t.top+1) + ";" + strconv.Itoa(t.bottom+1) + "r")
	}
	if t.origin {
		w.raw("\x1b[?6h")
	}

	// 6. The cursor. One waiting to wrap is made by printing its row's last
	// cell again (§23.1), never by a sequence placing it past the last column.
	row := t.lines()[t.cur.y].cells
	y := t.cur.y
	if t.origin {
		y -= t.top
	}
	if t.cur.wrap && t.autowrap && !mutDropPendingWrap {
		x := t.cols - 1
		if x > 0 && row[x].Width == 0 {
			x--
		}
		w.cup(x, y)
		w.cell(row[x])
	} else {
		w.cup(t.cur.x, y)
	}

	// 7. What moves no cell.
	if t.g[0] != csASCII {
		w.raw("\x1b(" + string(byte(t.g[0])))
	}
	if t.g[1] != csASCII {
		w.raw("\x1b)" + string(byte(t.g[1])))
	}
	if t.gl == 1 {
		w.raw("\x0e")
	}
	if t.cursorKeys {
		w.raw("\x1b[?1h")
	}
	if t.keypad {
		w.raw("\x1b=")
	}
	if !t.autowrap {
		w.raw("\x1b[?7l")
	}
	if t.mouseTrack != 0 {
		w.csi("?" + strconv.Itoa(t.mouseTrack) + "h")
	}
	if t.mouseEnc != 0 {
		w.csi("?" + strconv.Itoa(t.mouseEnc) + "h")
	}
	if t.paste {
		w.raw("\x1b[?2004h")
	}
	if t.title != "" {
		w.raw("\x1b]2;" + t.title + "\x1b\\")
	}
	w.pen(t.cur.pen)
	if t.insert {
		w.raw("\x1b[4h")
	}
	// New-line mode (Am. 13 §24, 23.1's set and 22.5's modes), last of the
	// modes: the line feeds that laid out the cells above were read without it.
	if t.newline && !mutNoNewLineMode {
		w.raw("\x1b[20h")
	}
	if !t.visible {
		w.raw("\x1b[?25l")
	}

	// 8. A sequence or character a read cut.
	w.b.Write(t.p.raw)

	return Snapshot{Cols: t.cols, Rows: t.rows, Bytes: w.b.Bytes(), Scrollback: len(t.scrollback), Cut: len(t.p.raw)}
}

func equalTabs(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// writer writes the dump, tracking the pen it last set so SGR is written
// only when the pen changes.
type writer struct {
	b    bytes.Buffer
	cols int
	cur  Pen
}

func (w *writer) raw(s string) { w.b.WriteString(s) }
func (w *writer) csi(s string) { w.b.WriteString("\x1b[" + s) }

func (w *writer) cup(x, y int) {
	if mutPrivateSequences {
		w.raw("\x9b" + strconv.Itoa(y+1) + ";" + strconv.Itoa(x+1) + "H")
		return
	}
	w.csi(strconv.Itoa(y+1) + ";" + strconv.Itoa(x+1) + "H")
}

// defaults returns the writer's terminal to a fresh one's pen, charsets and
// origin, so the cells after it are written as at the start.
func (w *writer) defaults() {
	w.pen(Pen{})
	w.raw("\x1b(B\x1b)B\x0f\x1b[?6l")
}

// savedState sets what DECSC saves (§23.3): position, pen, charsets, origin
// mode. The region is still the whole screen, so the position is absolute
// with origin set or not.
func (w *writer) savedState(s saved) {
	if !s.set {
		s = saved{g: [2]charset{csASCII, csASCII}}
	}
	w.raw("\x1b(" + string(byte(s.g[0])) + "\x1b)" + string(byte(s.g[1])))
	if s.gl == 1 {
		w.raw("\x0e")
	} else {
		w.raw("\x0f")
	}
	if s.origin {
		w.raw("\x1b[?6h")
	}
	w.cup(s.cur.x, s.cur.y)
	w.pen(s.cur.pen)
}

// lineEmpty reports a line a fresh terminal already shows.
func (w *writer) lineEmpty(cells []Cell) bool {
	for _, c := range cells {
		if !isDefaultBlank(c) {
			return false
		}
	}
	return true
}

func isDefaultBlank(c Cell) bool {
	return c.Width == 1 && (c.Text == "" || c.Text == " ") && c.Pen == (Pen{})
}

// cells writes a row from the cursor's column 0. Blanks a fresh terminal
// already shows are not written at its end, unless the row wraps, whose
// last cell must be written for the next character to wrap. It answers how
// many cells it wrote.
func (w *writer) cells(cells []Cell, wraps bool) int {
	end := len(cells)
	if !wraps {
		for end > 0 && isDefaultBlank(cells[end-1]) {
			end--
		}
	}
	for x := 0; x < end; {
		c := cells[x]
		if c.Width == 0 { // a wide character's second half, written with its first
			x++
			continue
		}
		run := 1
		for x+run < end && cells[x+run] == c && c.Width == 1 {
			run++
		}
		w.cell(c)
		if run > 3 {
			w.csi(strconv.Itoa(run-1) + "b") // REP
		} else {
			for i := 1; i < run; i++ {
				w.cell(c)
			}
		}
		x += run
	}
	return end
}

func (w *writer) cell(c Cell) {
	w.pen(c.Pen)
	if c.Text == "" {
		w.raw(" ")
		return
	}
	w.raw(c.Text)
}

// pen writes SGR in the semicolon form, from a reset, when the pen changes.
func (w *writer) pen(p Pen) {
	if p == w.cur {
		return
	}
	w.cur = p
	s := "0"
	attrs := []struct {
		a Attr
		n string
	}{{AttrBold, "1"}, {AttrFaint, "2"}, {AttrItalic, "3"}, {AttrUnderline, "4"}, {AttrBlink, "5"}, {AttrInverse, "7"}, {AttrInvisible, "8"}, {AttrStrike, "9"}}
	for _, a := range attrs {
		if p.Attr&a.a != 0 {
			s += ";" + a.n
		}
	}
	s += colorSGR(p.FG, 30, 90, 38)
	s += colorSGR(p.BG, 40, 100, 48)
	w.csi(s + "m")
}

func colorSGR(c Color, base, bright, ext int) string {
	switch c.Kind {
	case ColorIndexed:
		switch {
		case c.Index < 8:
			return ";" + strconv.Itoa(base+int(c.Index))
		case c.Index < 16:
			return ";" + strconv.Itoa(bright+int(c.Index)-8)
		}
		return ";" + strconv.Itoa(ext) + ";5;" + strconv.Itoa(int(c.Index))
	case ColorRGB:
		return ";" + strconv.Itoa(ext) + ";2;" + strconv.Itoa(int(c.R)) + ";" + strconv.Itoa(int(c.G)) + ";" + strconv.Itoa(int(c.B))
	}
	return ""
}

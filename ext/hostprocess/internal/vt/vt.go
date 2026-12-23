// Package vt is the host/process bridge's terminal emulator (the process
// proposal's Amendment 11 §22.3–22.5 and Amendment 12 §23): a screen with no
// display, fed a terminal's bytes in log order, that answers the program's
// questions and writes its state back out as VT bytes a fresh terminal
// rebuilds it from.
//
// It is go's own rather than a library's because a screen can only be written
// by the code that keeps the state deciding where each cell lands (rust -20-c
// §1 reached the same): every Go emulator read keeps its scroll region, tab
// stops, charsets, saved cursor and pending wrap private, and writes none of
// it out.
//
// It reads an erase as §23.2 does: erasing, scrolling a line in and switching
// buffers fill with the background colour alone.
package vt

import (
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/width"
)

// ColorKind says how a Color is named.
type ColorKind uint8

const (
	ColorDefault ColorKind = iota
	ColorIndexed           // Index, 0..255
	ColorRGB               // R, G, B
)

// Color is a foreground or background colour.
type Color struct {
	Kind    ColorKind
	Index   uint8
	R, G, B uint8
}

// Attr is a set of rendition attributes.
type Attr uint16

const (
	AttrBold Attr = 1 << iota
	AttrFaint
	AttrItalic
	AttrUnderline
	AttrBlink
	AttrInverse
	AttrInvisible
	AttrStrike
)

// Pen is the colours and attributes in effect (§22.5 `pen`).
type Pen struct {
	FG, BG Color
	Attr   Attr
}

// Cell is one cell of the grid. Text "" is a blank. A wide character's
// second cell has Width 0.
type Cell struct {
	Text  string
	Width uint8
	Pen   Pen
}

func blank(bg Color) Cell { return Cell{Width: 1, Pen: Pen{BG: bg}} }

// line is one row. wrapped says the row's text continues on the next row
// (it was left by an autowrap, not a line feed).
type line struct {
	cells   []Cell
	wrapped bool
}

func newLine(cols int, bg Color) line {
	l := line{cells: make([]Cell, cols)}
	for i := range l.cells {
		l.cells[i] = blank(bg)
	}
	return l
}

// charset is what a G set designates: ASCII or DEC special graphics.
type charset byte

const (
	csASCII   charset = 'B'
	csGraphic charset = '0'
	csUK      charset = 'A'
)

type cursor struct {
	x, y int
	pen  Pen
	wrap bool // past the last column: the next character wraps first (§23.3)
}

// saved is what DECSC saves (§23.3 `saved-cursor`): position, pen, charsets,
// origin mode.
type saved struct {
	set    bool
	cur    cursor
	g      [2]charset
	gl     int
	origin bool
}

type buffer struct {
	lines []line
	saved saved
}

// Terminal is one terminal's emulator.
type Terminal struct {
	cols, rows int

	primary, alt buffer
	altOn        bool
	scrollback   []line
	maxScroll    int

	cur     cursor
	visible bool
	top     int // scroll region, inclusive
	bottom  int

	cursorKeys, keypad, autowrap, origin, insert, paste bool
	newline                                             bool // LNM (SM 20): a line feed also returns the carriage
	mouseTrack, mouseEnc                                int

	g  [2]charset
	gl int

	tabs  []bool
	title string

	last rune // the last graphic character printed, for REP

	p      parser
	answer func([]byte)
}

// New is a terminal of cols × rows keeping up to scrollback lines above the
// screen. answer receives each reply to a question the program writes.
func New(cols, rows, scrollback int, answer func([]byte)) *Terminal {
	if cols < 1 {
		cols = 1
	}
	if rows < 1 {
		rows = 1
	}
	t := &Terminal{cols: cols, rows: rows, maxScroll: scrollback, answer: answer}
	t.reset()
	return t
}

// reset is RIS: the state of a fresh terminal of the current size.
func (t *Terminal) reset() {
	t.primary = buffer{lines: t.blankLines(t.rows)}
	t.alt = buffer{lines: t.blankLines(t.rows)}
	t.altOn = false
	t.scrollback = nil
	t.cur = cursor{}
	t.visible = true
	t.top, t.bottom = 0, t.rows-1
	t.cursorKeys, t.keypad, t.insert, t.paste, t.origin, t.newline = false, false, false, false, false, false
	t.autowrap = true
	t.mouseTrack, t.mouseEnc = 0, 0
	t.g = [2]charset{csASCII, csASCII}
	t.gl = 0
	t.tabs = defaultTabs(t.cols)
	t.title = ""
	t.last = 0
	t.p = parser{}
}

func defaultTabs(cols int) []bool {
	tabs := make([]bool, cols)
	for i := 8; i < cols; i += 8 {
		tabs[i] = true
	}
	return tabs
}

func (t *Terminal) blankLines(n int) []line {
	ls := make([]line, n)
	for i := range ls {
		ls[i] = newLine(t.cols, Color{})
	}
	return ls
}

func (t *Terminal) buf() *buffer {
	if t.altOn {
		return &t.alt
	}
	return &t.primary
}

func (t *Terminal) lines() []line { return t.buf().lines }

// Size is the terminal's size.
func (t *Terminal) Size() (cols, rows int) { return t.cols, t.rows }

// Resize takes a new size (§22.2's item). Lines are not reflowed. A screen
// losing rows gives its top lines to the scrollback while the cursor would
// fall below it; the scroll region returns to the whole screen.
func (t *Terminal) Resize(cols, rows int) {
	if cols < 1 {
		cols = 1
	}
	if rows < 1 {
		rows = 1
	}
	if cols == t.cols && rows == t.rows {
		return
	}
	for _, b := range []*buffer{&t.primary, &t.alt} {
		isPrimary := b == &t.primary
		for i := range b.lines {
			b.lines[i] = resizeLine(b.lines[i], cols)
		}
		cy := &b.saved.cur.y
		active := (b == &t.alt) == t.altOn
		if active {
			cy = &t.cur.y
		}
		for len(b.lines) > rows {
			if *cy >= rows {
				if isPrimary {
					t.pushScrollback(b.lines[0])
				}
				b.lines = b.lines[1:]
				*cy--
			} else {
				b.lines = b.lines[:len(b.lines)-1]
			}
		}
		for len(b.lines) < rows {
			b.lines = append(b.lines, newLine(cols, Color{}))
		}
		clampCursor(&b.saved.cur, cols, rows)
	}
	for i := range t.scrollback {
		t.scrollback[i] = resizeLine(t.scrollback[i], cols)
	}
	tabs := defaultTabs(cols)
	copy(tabs, t.tabs)
	for i := t.cols; i < cols; i++ {
		tabs[i] = i%8 == 0 && i > 0
	}
	t.tabs = tabs
	t.cols, t.rows = cols, rows
	t.top, t.bottom = 0, rows-1
	clampCursor(&t.cur, cols, rows)
}

func clampCursor(c *cursor, cols, rows int) {
	if c.x >= cols {
		c.x = cols - 1
	}
	if c.y >= rows {
		c.y = rows - 1
	}
	if c.y < 0 {
		c.y = 0
	}
	if c.x < cols-1 {
		c.wrap = false
	}
}

func resizeLine(l line, cols int) line {
	if len(l.cells) == cols {
		return l
	}
	if len(l.cells) > cols {
		l.cells = l.cells[:cols]
		if cols > 0 && l.cells[cols-1].Width == 2 {
			l.cells[cols-1] = blank(l.cells[cols-1].Pen.BG)
		}
		l.wrapped = false
		return l
	}
	for len(l.cells) < cols {
		l.cells = append(l.cells, blank(Color{}))
	}
	l.wrapped = false
	return l
}

func (t *Terminal) pushScrollback(l line) {
	if t.maxScroll <= 0 {
		return
	}
	t.scrollback = append(t.scrollback, l)
	if over := len(t.scrollback) - t.maxScroll; over > 0 {
		t.scrollback = append([]line(nil), t.scrollback[over:]...)
	}
}

// --- what a reader of the state sees (tests, and the dump) -------------------

// CellAt is the cell at column x, row y of the screen showing.
func (t *Terminal) CellAt(x, y int) Cell { return t.lines()[y].cells[x] }

// Cursor is the cursor's column and row, and whether it waits to wrap.
func (t *Terminal) Cursor() (x, y int, wrap bool) { return t.cur.x, t.cur.y, t.cur.wrap }

// Title is the title OSC 0 or 2 last set.
func (t *Terminal) Title() string { return t.title }

// AltScreen reports whether the alternate buffer is showing.
func (t *Terminal) AltScreen() bool { return t.altOn }

// Scrollback is how many lines are above the screen.
func (t *Terminal) Scrollback() int { return len(t.scrollback) }

// --- printing ----------------------------------------------------------------

var decGraphics = map[rune]rune{
	'`': '◆', 'a': '▒', 'b': '␉', 'c': '␌', 'd': '␍', 'e': '␊', 'f': '°', 'g': '±',
	'h': '␤', 'i': '␋', 'j': '┘', 'k': '┐', 'l': '┌', 'm': '└', 'n': '┼', 'o': '⎺',
	'p': '⎻', 'q': '─', 'r': '⎼', 's': '⎽', 't': '├', 'u': '┤', 'v': '┴', 'w': '┬',
	'x': '│', 'y': '≤', 'z': '≥', '{': 'π', '|': '≠', '}': '£', '~': '·', '_': ' ',
}

func (t *Terminal) mapCharset(r rune) rune {
	switch t.g[t.gl] {
	case csGraphic:
		if m, ok := decGraphics[r]; ok {
			return m
		}
	case csUK:
		if r == '#' {
			return '£'
		}
	}
	return r
}

// runeWidth is the cells a character takes: 0 for one that combines with
// the character before it, 2 for an East Asian wide or fullwidth one.
func runeWidth(r rune) int {
	if r == 0x200D || unicode.In(r, unicode.Mn, unicode.Me) || (r >= 0xFE00 && r <= 0xFE0F) {
		return 0
	}
	switch width.LookupRune(r).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return 2
	}
	return 1
}

func (t *Terminal) print(r rune) {
	r = t.mapCharset(r)
	w := runeWidth(r)
	ls := t.lines()
	if w == 0 {
		x := t.cur.x
		if !t.cur.wrap {
			x--
		}
		if x < 0 {
			return
		}
		c := &ls[t.cur.y].cells[x]
		if c.Width == 0 && x > 0 {
			c = &ls[t.cur.y].cells[x-1]
		}
		if c.Text != "" {
			c.Text += string(r)
		}
		return
	}
	if t.cur.wrap && t.autowrap {
		ls[t.cur.y].wrapped = true
		t.cur.x = 0
		t.lineFeed()
		ls = t.lines()
	}
	t.cur.wrap = false
	if w == 2 && t.cur.x == t.cols-1 {
		if !t.autowrap || t.cols < 2 {
			return
		}
		t.fixWide(ls[t.cur.y].cells, t.cur.x)
		ls[t.cur.y].cells[t.cur.x] = blank(t.cur.pen.BG)
		ls[t.cur.y].wrapped = true
		t.cur.x = 0
		t.lineFeed()
		ls = t.lines()
	}
	row := ls[t.cur.y].cells
	if t.insert {
		t.insertCells(w)
	}
	t.fixWide(row, t.cur.x)
	if w == 2 {
		t.fixWide(row, t.cur.x+1)
	}
	row[t.cur.x] = Cell{Text: string(r), Width: uint8(w), Pen: t.cur.pen}
	if w == 2 {
		row[t.cur.x+1] = Cell{Width: 0, Pen: t.cur.pen}
	}
	t.last = r
	if t.cur.x+w >= t.cols {
		t.cur.x = t.cols - 1
		if t.autowrap {
			t.cur.wrap = true
		}
	} else {
		t.cur.x += w
	}
}

// fixWide blanks the other half of a wide character a write at x breaks.
func (t *Terminal) fixWide(row []Cell, x int) {
	if x < 0 || x >= len(row) {
		return
	}
	switch row[x].Width {
	case 0:
		if x > 0 && row[x-1].Width == 2 {
			row[x-1] = blank(row[x-1].Pen.BG)
		}
	case 2:
		if x+1 < len(row) {
			row[x+1] = blank(row[x+1].Pen.BG)
		}
	}
}

// --- moving and scrolling ----------------------------------------------------

func (t *Terminal) lineFeed() {
	t.cur.wrap = false
	if t.cur.y == t.bottom {
		t.scrollUp(t.top, t.bottom, 1)
	} else if t.cur.y < t.rows-1 {
		t.cur.y++
	}
}

func (t *Terminal) reverseIndex() {
	t.cur.wrap = false
	if t.cur.y == t.top {
		t.scrollDown(t.top, t.bottom, 1)
	} else if t.cur.y > 0 {
		t.cur.y--
	}
}

// scrollUp moves rows top..bottom up by n, filling with the background
// (§23.2). Lines leaving the top of a whole-screen region of the primary
// buffer go to the scrollback.
func (t *Terminal) scrollUp(top, bottom, n int) {
	b := t.buf()
	if n > bottom-top+1 {
		n = bottom - top + 1
	}
	for i := 0; i < n; i++ {
		if !t.altOn && top == 0 && bottom == t.rows-1 {
			t.pushScrollback(b.lines[top])
		}
		copy(b.lines[top:bottom], b.lines[top+1:bottom+1])
		b.lines[bottom] = newLine(t.cols, t.cur.pen.BG)
	}
}

func (t *Terminal) scrollDown(top, bottom, n int) {
	b := t.buf()
	if n > bottom-top+1 {
		n = bottom - top + 1
	}
	for i := 0; i < n; i++ {
		copy(b.lines[top+1:bottom+1], b.lines[top:bottom])
		b.lines[top] = newLine(t.cols, t.cur.pen.BG)
	}
}

// moveTo places the cursor at column x, row y, relative to the scroll
// region in origin mode.
func (t *Terminal) moveTo(x, y int) {
	minY, maxY := 0, t.rows-1
	if t.origin {
		y += t.top
		minY, maxY = t.top, t.bottom
	}
	t.cur.x = clamp(x, 0, t.cols-1)
	t.cur.y = clamp(y, minY, maxY)
	t.cur.wrap = false
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// moveRows moves the cursor n rows, stopping at the region's margin when it
// starts inside the region.
func (t *Terminal) moveRows(n int) {
	lo, hi := 0, t.rows-1
	if t.cur.y >= t.top && t.cur.y <= t.bottom {
		lo, hi = t.top, t.bottom
	}
	t.cur.y = clamp(t.cur.y+n, lo, hi)
	t.cur.wrap = false
}

// --- erasing (§23.2: the background alone) -----------------------------------

// erased is a cell an erase leaves: the background alone (§23.2).
func (t *Terminal) erased() Cell {
	if mutWholePenErase {
		return Cell{Width: 1, Pen: t.cur.pen}
	}
	return blank(t.cur.pen.BG)
}

func (t *Terminal) eraseCells(y, from, to int) {
	row := t.lines()[y].cells
	from, to = clamp(from, 0, t.cols), clamp(to, 0, t.cols)
	if from < to {
		t.fixWide(row, from)
		t.fixWide(row, to-1)
	}
	for x := from; x < to; x++ {
		row[x] = t.erased()
	}
	if to >= t.cols {
		t.lines()[y].wrapped = false
	}
}

func (t *Terminal) eraseLines(from, to int) {
	for y := from; y < to; y++ {
		l := line{cells: make([]Cell, t.cols)}
		for x := range l.cells {
			l.cells[x] = t.erased()
		}
		t.lines()[y] = l
	}
}

func (t *Terminal) insertCells(n int) {
	row := t.lines()[t.cur.y].cells
	x := t.cur.x
	n = clamp(n, 0, t.cols-x)
	t.fixWide(row, x)
	copy(row[x+n:], row[x:t.cols-n])
	for i := x; i < x+n; i++ {
		row[i] = blank(t.cur.pen.BG)
	}
	if row[t.cols-1].Width == 2 {
		row[t.cols-1] = blank(row[t.cols-1].Pen.BG)
	}
}

func (t *Terminal) deleteCells(n int) {
	row := t.lines()[t.cur.y].cells
	x := t.cur.x
	n = clamp(n, 0, t.cols-x)
	t.fixWide(row, x)
	t.fixWide(row, x+n-1)
	copy(row[x:], row[x+n:])
	for i := t.cols - n; i < t.cols; i++ {
		row[i] = blank(t.cur.pen.BG)
	}
}

// --- the alternate screen and the saved cursor -------------------------------

func (t *Terminal) saveCursor() {
	c := t.cur
	c.wrap = false // a rebuild cannot place a saved cursor past the last column
	t.buf().saved = saved{set: true, cur: c, g: t.g, gl: t.gl, origin: t.origin}
}

func (t *Terminal) restoreCursor() {
	s := t.buf().saved
	if !s.set {
		s = saved{g: [2]charset{csASCII, csASCII}}
	}
	t.cur = s.cur
	t.g, t.gl, t.origin = s.g, s.gl, s.origin
	clampCursor(&t.cur, t.cols, t.rows)
}

func (t *Terminal) setAlt(on, clear bool) {
	if on == t.altOn {
		if on && clear {
			t.alt.lines = t.blankLinesBG(t.rows, t.cur.pen.BG)
		}
		return
	}
	if on {
		t.altOn = true
		if clear {
			t.alt.lines = t.blankLinesBG(t.rows, t.cur.pen.BG)
		}
	} else {
		if clear {
			t.alt.lines = t.blankLinesBG(t.rows, t.cur.pen.BG)
		}
		t.altOn = false
	}
}

func (t *Terminal) blankLinesBG(n int, bg Color) []line {
	ls := make([]line, n)
	for i := range ls {
		ls[i] = newLine(t.cols, bg)
	}
	return ls
}

// --- feeding -----------------------------------------------------------------

// Feed reads bytes the program wrote to the terminal, in order. A sequence
// or character a write cut is completed by the next Feed.
func (t *Terminal) Feed(b []byte) {
	for _, c := range b {
		t.step(c)
	}
}

// Pending is the bytes of a sequence or a character a read cut, which the
// next bytes complete.
func (t *Terminal) Pending() []byte { return append([]byte(nil), t.p.raw...) }

func decodeRune(b []byte) (rune, bool) {
	r, n := utf8.DecodeRune(b)
	if r == utf8.RuneError && n <= 1 {
		return utf8.RuneError, true
	}
	return r, n == len(b)
}

package vt

import (
	"strconv"
	"strings"
)

func (t *Terminal) execute(c byte) {
	switch c {
	case 0x08: // BS
		if t.cur.wrap {
			t.cur.wrap = false
		} else if t.cur.x > 0 {
			t.cur.x--
		}
	case 0x09: // HT
		t.tabForward(1)
	case 0x0a, 0x0b, 0x0c: // LF, VT, FF
		if t.newline {
			t.cur.x = 0
		}
		t.lineFeed()
	case 0x0d: // CR
		t.cur.x, t.cur.wrap = 0, false
	case 0x0e: // SO
		t.gl = 1
	case 0x0f: // SI
		t.gl = 0
	}
}

func (t *Terminal) tabForward(n int) {
	for ; n > 0; n-- {
		x := t.cur.x + 1
		for x < t.cols-1 && !t.tabs[x] {
			x++
		}
		t.cur.x = clamp(x, 0, t.cols-1)
	}
	t.cur.wrap = false
}

func (t *Terminal) tabBack(n int) {
	for ; n > 0; n-- {
		x := t.cur.x - 1
		for x > 0 && !t.tabs[x] {
			x--
		}
		t.cur.x = clamp(x, 0, t.cols-1)
	}
	t.cur.wrap = false
}

func (t *Terminal) escDispatch(inter []byte, c byte) {
	if len(inter) == 1 {
		switch inter[0] {
		case '(', ')':
			g := 0
			if inter[0] == ')' {
				g = 1
			}
			switch c {
			case '0':
				t.g[g] = csGraphic
			case 'A':
				t.g[g] = csUK
			default:
				t.g[g] = csASCII
			}
		case '#':
			if c == '8' { // DECALN
				for y := 0; y < t.rows; y++ {
					l := newLine(t.cols, Color{})
					for x := range l.cells {
						l.cells[x].Text = "E"
					}
					t.lines()[y] = l
				}
				t.top, t.bottom = 0, t.rows-1
				t.cur = cursor{pen: t.cur.pen}
			}
		}
		return
	}
	if len(inter) > 0 {
		return
	}
	switch c {
	case '7':
		t.saveCursor()
	case '8':
		t.restoreCursor()
	case 'D': // IND
		t.lineFeed()
	case 'E': // NEL
		t.cur.x = 0
		t.lineFeed()
	case 'H': // HTS
		t.tabs[t.cur.x] = true
	case 'M': // RI
		t.reverseIndex()
	case 'c': // RIS
		t.reset()
	case '=':
		t.keypad = true
	case '>':
		t.keypad = false
	}
}

// param is parameter i, or def when it is absent or zero.
func param(ps [][]int, i, def int) int {
	if i >= len(ps) || len(ps[i]) == 0 || ps[i][0] <= 0 {
		return def
	}
	return ps[i][0]
}

// param0 is parameter i, or def when it is absent; zero is a value.
func param0(ps [][]int, i, def int) int {
	if i >= len(ps) || len(ps[i]) == 0 || ps[i][0] < 0 {
		return def
	}
	return ps[i][0]
}

func (t *Terminal) csiDispatch(private byte, ps [][]int, inter []byte, c byte) {
	if private == '?' {
		if len(inter) == 0 {
			switch c {
			case 'h', 'l':
				for i := range ps {
					t.decMode(param0(ps, i, 0), c == 'h')
				}
			case 'n':
				if param0(ps, 0, 0) == 6 { // DECXCPR
					x, y := t.reportedCursor()
					t.reply("\x1b[?" + strconv.Itoa(y) + ";" + strconv.Itoa(x) + "R")
				}
			}
		}
		return
	}
	if private == '>' {
		if c == 'c' && len(inter) == 0 && param0(ps, 0, 0) == 0 { // DA2
			t.reply("\x1b[>0;0;0c")
		}
		return
	}
	if private != 0 {
		return
	}
	if len(inter) > 0 {
		if string(inter) == "!" && c == 'p' { // DECSTR
			t.softReset()
		}
		return
	}
	switch c {
	case '@': // ICH
		t.cur.wrap = false
		t.insertCells(param(ps, 0, 1))
	case 'A': // CUU
		t.moveRows(-param(ps, 0, 1))
	case 'B', 'e': // CUD, VPR
		t.moveRows(param(ps, 0, 1))
	case 'C', 'a': // CUF, HPR
		t.cur.x = clamp(t.cur.x+param(ps, 0, 1), 0, t.cols-1)
		t.cur.wrap = false
	case 'D': // CUB
		t.cur.x = clamp(t.cur.x-param(ps, 0, 1), 0, t.cols-1)
		t.cur.wrap = false
	case 'E': // CNL
		t.moveRows(param(ps, 0, 1))
		t.cur.x = 0
	case 'F': // CPL
		t.moveRows(-param(ps, 0, 1))
		t.cur.x = 0
	case 'G', '`': // CHA, HPA
		t.cur.x = clamp(param(ps, 0, 1)-1, 0, t.cols-1)
		t.cur.wrap = false
	case 'H', 'f': // CUP, HVP
		t.moveTo(param(ps, 1, 1)-1, param(ps, 0, 1)-1)
	case 'I': // CHT
		t.tabForward(param(ps, 0, 1))
	case 'Z': // CBT
		t.tabBack(param(ps, 0, 1))
	case 'J': // ED
		t.cur.wrap = false
		switch param0(ps, 0, 0) {
		case 0:
			t.eraseCells(t.cur.y, t.cur.x, t.cols)
			t.eraseLines(t.cur.y+1, t.rows)
		case 1:
			t.eraseLines(0, t.cur.y)
			t.eraseCells(t.cur.y, 0, t.cur.x+1)
		case 2:
			t.eraseLines(0, t.rows)
		case 3:
			t.scrollback = nil
		}
	case 'K': // EL
		t.cur.wrap = false
		switch param0(ps, 0, 0) {
		case 0:
			t.eraseCells(t.cur.y, t.cur.x, t.cols)
		case 1:
			t.eraseCells(t.cur.y, 0, t.cur.x+1)
		case 2:
			t.eraseCells(t.cur.y, 0, t.cols)
		}
	case 'L', 'M': // IL, DL
		if t.cur.y >= t.top && t.cur.y <= t.bottom {
			n := param(ps, 0, 1)
			if c == 'L' {
				t.scrollDown(t.cur.y, t.bottom, n)
			} else {
				t.scrollUpNoHistory(t.cur.y, t.bottom, n)
			}
			t.cur.x, t.cur.wrap = 0, false
		}
	case 'P': // DCH
		t.cur.wrap = false
		t.deleteCells(param(ps, 0, 1))
	case 'S': // SU
		t.scrollUpNoHistory(t.top, t.bottom, param(ps, 0, 1))
	case 'T': // SD
		if len(ps) <= 1 {
			t.scrollDown(t.top, t.bottom, param(ps, 0, 1))
		}
	case 'X': // ECH
		t.cur.wrap = false
		t.eraseCells(t.cur.y, t.cur.x, t.cur.x+param(ps, 0, 1))
	case 'b': // REP
		if t.last != 0 {
			n := param(ps, 0, 1)
			if n > t.cols*t.rows {
				n = t.cols * t.rows
			}
			r := t.last
			g := t.g[t.gl]
			t.g[t.gl] = csASCII // the character repeated is the one drawn
			for i := 0; i < n; i++ {
				t.print(r)
			}
			t.g[t.gl] = g
		}
	case 'c': // DA1
		if param0(ps, 0, 0) == 0 {
			t.reply("\x1b[?6c")
		}
	case 'd': // VPA
		y := param(ps, 0, 1) - 1
		if t.origin {
			t.moveTo(t.cur.x, y)
		} else {
			t.cur.y = clamp(y, 0, t.rows-1)
			t.cur.wrap = false
		}
	case 'g': // TBC
		switch param0(ps, 0, 0) {
		case 0:
			t.tabs[t.cur.x] = false
		case 3:
			for i := range t.tabs {
				t.tabs[i] = false
			}
		}
	case 'h', 'l': // SM, RM
		for i := range ps {
			switch param0(ps, i, 0) {
			case 4:
				t.insert = c == 'h'
			case 20:
				t.newline = c == 'h'
			}
		}
	case 'm':
		t.sgr(ps)
	case 'n': // DSR
		switch param0(ps, 0, 0) {
		case 5:
			t.reply("\x1b[0n")
		case 6:
			x, y := t.reportedCursor()
			t.reply("\x1b[" + strconv.Itoa(y) + ";" + strconv.Itoa(x) + "R")
		}
	case 'r': // DECSTBM
		top, bottom := param(ps, 0, 1)-1, param(ps, 1, t.rows)-1
		bottom = clamp(bottom, 0, t.rows-1)
		if top < bottom {
			t.top, t.bottom = top, bottom
			t.moveTo(0, 0)
		}
	case 's': // SCOSC
		t.saveCursor()
	case 'u': // SCORC
		t.restoreCursor()
	}
}

// scrollUpNoHistory scrolls without giving lines to the scrollback: what
// SU, DL and a scroll inside a region do.
func (t *Terminal) scrollUpNoHistory(top, bottom, n int) {
	b := t.buf()
	if n > bottom-top+1 {
		n = bottom - top + 1
	}
	for i := 0; i < n; i++ {
		copy(b.lines[top:bottom], b.lines[top+1:bottom+1])
		b.lines[bottom] = newLine(t.cols, t.cur.pen.BG)
	}
}

// reportedCursor is the cursor as CPR names it: 1-based, relative to the
// scroll region in origin mode (DEC).
func (t *Terminal) reportedCursor() (x, y int) {
	x, y = t.cur.x+1, t.cur.y+1
	if t.origin {
		y -= t.top
	}
	return x, y
}

func (t *Terminal) reply(s string) {
	if t.answer != nil {
		t.answer([]byte(s))
	}
}

func (t *Terminal) softReset() {
	t.visible = true
	t.insert, t.origin, t.cursorKeys, t.keypad = false, false, false, false
	t.autowrap = true
	t.top, t.bottom = 0, t.rows-1
	t.g, t.gl = [2]charset{csASCII, csASCII}, 0
	t.cur.pen = Pen{}
	t.buf().saved = saved{}
}

func (t *Terminal) decMode(n int, on bool) {
	switch n {
	case 1:
		t.cursorKeys = on
	case 6:
		t.origin = on
		t.moveTo(0, 0)
	case 7:
		t.autowrap = on
		if !on {
			t.cur.wrap = false
		}
	case 25:
		t.visible = on
	case 66:
		t.keypad = on
	case 9, 1000, 1001, 1002, 1003:
		if on {
			t.mouseTrack = n
		} else if t.mouseTrack == n {
			t.mouseTrack = 0
		}
	case 1005, 1006, 1015, 1016:
		if on {
			t.mouseEnc = n
		} else if t.mouseEnc == n {
			t.mouseEnc = 0
		}
	case 2004:
		t.paste = on
	case 47:
		t.setAlt(on, false)
	case 1047:
		if on {
			t.setAlt(true, true)
		} else {
			t.setAlt(false, true)
		}
	case 1048:
		if on {
			t.saveCursor()
		} else {
			t.restoreCursor()
		}
	case 1049:
		if on {
			if !t.altOn {
				t.saveCursor()
			}
			t.setAlt(true, true)
		} else if t.altOn {
			t.setAlt(false, false)
			t.restoreCursor()
		}
	}
}

// sgr applies SGR, in the semicolon form and the colon form of a
// parameter's sub-parameters (ITU T.416, as terminals read it).
func (t *Terminal) sgr(ps [][]int) {
	if len(ps) == 0 {
		t.cur.pen = Pen{}
		return
	}
	pen := &t.cur.pen
	for i := 0; i < len(ps); i++ {
		p := ps[i]
		n := p[0]
		if n < 0 {
			n = 0
		}
		switch {
		case n == 0:
			*pen = Pen{}
		case n == 1:
			pen.Attr |= AttrBold
		case n == 2:
			pen.Attr |= AttrFaint
		case n == 3:
			pen.Attr |= AttrItalic
		case n == 4:
			if len(p) > 1 && p[1] == 0 {
				pen.Attr &^= AttrUnderline
			} else {
				pen.Attr |= AttrUnderline
			}
		case n == 5 || n == 6:
			pen.Attr |= AttrBlink
		case n == 7:
			pen.Attr |= AttrInverse
		case n == 8:
			pen.Attr |= AttrInvisible
		case n == 9:
			pen.Attr |= AttrStrike
		case n == 21:
			pen.Attr |= AttrUnderline
		case n == 22:
			pen.Attr &^= AttrBold | AttrFaint
		case n == 23:
			pen.Attr &^= AttrItalic
		case n == 24:
			pen.Attr &^= AttrUnderline
		case n == 25:
			pen.Attr &^= AttrBlink
		case n == 27:
			pen.Attr &^= AttrInverse
		case n == 28:
			pen.Attr &^= AttrInvisible
		case n == 29:
			pen.Attr &^= AttrStrike
		case n >= 30 && n <= 37:
			pen.FG = Color{Kind: ColorIndexed, Index: uint8(n - 30)}
		case n == 38 || n == 48:
			var c Color
			var ok bool
			if len(p) > 1 {
				c, ok = extColor(p[1:], true)
			} else {
				var used int
				c, ok, used = extColorSemi(ps[i+1:])
				i += used
			}
			if ok {
				if n == 38 {
					pen.FG = c
				} else {
					pen.BG = c
				}
			}
		case n == 39:
			pen.FG = Color{}
		case n >= 40 && n <= 47:
			pen.BG = Color{Kind: ColorIndexed, Index: uint8(n - 40)}
		case n == 49:
			pen.BG = Color{}
		case n >= 90 && n <= 97:
			pen.FG = Color{Kind: ColorIndexed, Index: uint8(n - 90 + 8)}
		case n >= 100 && n <= 107:
			pen.BG = Color{Kind: ColorIndexed, Index: uint8(n - 100 + 8)}
		}
	}
}

func byte8(v int) (uint8, bool) {
	if v < 0 {
		v = 0
	}
	return uint8(v), v <= 255
}

// extColor reads 38's sub-parameters: 5:n, or 2:[colourspace:]r:g:b.
func extColor(sub []int, colon bool) (Color, bool) {
	if len(sub) == 0 {
		return Color{}, false
	}
	switch sub[0] {
	case 5:
		if len(sub) < 2 {
			return Color{}, false
		}
		n, ok := byte8(sub[1])
		return Color{Kind: ColorIndexed, Index: n}, ok
	case 2:
		rgb := sub[1:]
		if colon && len(rgb) >= 4 {
			rgb = rgb[1:] // the colour space id
		}
		if len(rgb) < 3 {
			return Color{}, false
		}
		r, ok1 := byte8(rgb[0])
		g, ok2 := byte8(rgb[1])
		b, ok3 := byte8(rgb[2])
		return Color{Kind: ColorRGB, R: r, G: g, B: b}, ok1 && ok2 && ok3
	}
	return Color{}, false
}

// extColorSemi reads 38's parameters in the semicolon form, and how many it
// used.
func extColorSemi(rest [][]int) (Color, bool, int) {
	first := func(i int) int {
		if i >= len(rest) {
			return -1
		}
		return rest[i][0]
	}
	switch first(0) {
	case 5:
		if len(rest) < 2 {
			return Color{}, false, len(rest)
		}
		c, ok := extColor([]int{5, first(1)}, false)
		return c, ok, 2
	case 2:
		if len(rest) < 4 {
			return Color{}, false, len(rest)
		}
		c, ok := extColor([]int{2, first(1), first(2), first(3)}, false)
		return c, ok, 4
	}
	return Color{}, false, 0
}

func (t *Terminal) oscDispatch(data []byte, over bool) {
	if over {
		return
	}
	s := string(data)
	n, rest, ok := strings.Cut(s, ";")
	if !ok {
		return
	}
	switch n {
	case "0", "2":
		t.title = rest
	}
}

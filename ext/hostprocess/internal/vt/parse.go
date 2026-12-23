package vt

import "unicode/utf8"

// The parser follows DEC's state machine (ECMA-48's syntax, as VT500-series
// terminals read it): C0 controls act wherever they arrive, ESC starts a
// sequence anywhere, CAN and SUB abandon one.
type pstate uint8

const (
	sGround pstate = iota
	sEscape
	sEscInter
	sCSI
	sCSIIgnore
	sOSC
	sString // DCS, SOS, PM, APC: read to ST and ignored
)

// Bounds on what one sequence may carry. Past them the sequence is still
// read to its end, and what it would have said is dropped.
const (
	maxParams = 32
	maxOSC    = 4096
	maxRaw    = 4096
)

type parser struct {
	state pstate
	utf8  []byte // a character's bytes so far

	inter   []byte
	private byte // a CSI's leading < = > ?
	params  [][]int
	cur     []int // the parameter being read, with its sub-parameters
	osc     []byte
	oscOver bool

	// raw is the bytes since the start of the sequence or character being
	// read, C0 controls it held excepted: they have already acted. A screen
	// ends with them (§23.1), so a fresh terminal stands where this one does.
	raw     []byte
	rawOver bool
}

func (p *parser) keep(c byte) {
	if p.rawOver {
		return
	}
	if len(p.raw) >= maxRaw {
		p.rawOver = true
		return
	}
	p.raw = append(p.raw, c)
}

// clear ends a sequence: nothing is pending.
func (p *parser) clear() {
	p.state = sGround
	p.raw, p.rawOver = p.raw[:0], false
	p.inter = p.inter[:0]
	p.private = 0
	p.params = p.params[:0]
	p.cur = p.cur[:0]
	p.osc = p.osc[:0]
	p.oscOver = false
}

func (t *Terminal) step(c byte) {
	p := &t.p
	// Anywhere: CAN and SUB abandon a sequence, ESC starts one.
	switch c {
	case 0x18, 0x1a:
		t.flushUTF8()
		p.clear()
		return
	case 0x1b:
		if p.state == sOSC || p.state == sString {
			// Possibly ST (ESC \); decided by the next byte.
			p.keep(c)
			p.state = stEnd(p.state)
			return
		}
		t.flushUTF8()
		p.clear()
		p.keep(c)
		p.state = sEscape
		return
	}
	switch p.state {
	case sGround:
		t.ground(c)
	case sEscape:
		t.escape(c)
	case sEscInter:
		t.escInter(c)
	case sCSI, sCSIIgnore:
		t.csi(c)
	case sOSC:
		t.oscByte(c)
	case sString:
		if c == 0x07 { // xterm ends a string with BEL too
			p.clear()
			return
		}
		// The content is ignored; only the introducer is kept, so a screen
		// cut inside one hands a fresh terminal the same string to ignore.
	case sOSCEnd, sStringEnd:
		t.stringEnd(c)
	}
}

// The states after ESC inside a string: ST if '\' follows.
const (
	sOSCEnd pstate = iota + 100
	sStringEnd
)

func stEnd(s pstate) pstate {
	if s == sOSC {
		return sOSCEnd
	}
	return sStringEnd
}

func (t *Terminal) stringEnd(c byte) {
	p := &t.p
	wasOSC := p.state == sOSCEnd
	if c == '\\' {
		if wasOSC {
			t.oscDispatch(p.osc, p.oscOver)
		}
		p.clear()
		return
	}
	// ESC followed by anything else ends the string and starts a sequence.
	p.clear()
	p.keep(0x1b)
	p.state = sEscape
	t.step(c)
}

func (t *Terminal) ground(c byte) {
	p := &t.p
	if c < 0x20 || c == 0x7f {
		t.flushUTF8()
		if c != 0x7f {
			t.execute(c)
		}
		return
	}
	if c < 0x80 && len(p.utf8) == 0 {
		t.printRune(rune(c))
		return
	}
	if len(p.utf8) > 0 && (c < 0x80 || utf8.RuneStart(c)) {
		t.flushUTF8() // a character left incomplete
		t.ground(c)
		return
	}
	p.utf8 = append(p.utf8, c)
	p.keep(c)
	if !utf8.FullRune(p.utf8) {
		return
	}
	r, _ := decodeRune(p.utf8)
	p.utf8 = p.utf8[:0]
	p.raw = p.raw[:0]
	t.printRune(r)
}

// flushUTF8 prints a character left incomplete as U+FFFD.
func (t *Terminal) flushUTF8() {
	p := &t.p
	if len(p.utf8) == 0 {
		return
	}
	p.utf8 = p.utf8[:0]
	p.raw = p.raw[:0]
	t.printRune(utf8.RuneError)
}

func (t *Terminal) printRune(r rune) {
	if r >= 0x80 && r < 0xa0 { // C1 code points: no glyph, no function here
		return
	}
	t.print(r)
}

func (t *Terminal) escape(c byte) {
	p := &t.p
	switch {
	case c < 0x20:
		t.execute(c)
	case c <= 0x2f:
		p.keep(c)
		p.inter = append(p.inter, c)
		p.state = sEscInter
	case c == '[':
		p.keep(c)
		p.state = sCSI
	case c == ']':
		p.keep(c)
		p.state = sOSC
	case c == 'P' || c == 'X' || c == '^' || c == '_':
		p.keep(c)
		p.state = sString
	case c <= 0x7e:
		p.clear()
		t.escDispatch(nil, c)
	default:
		p.clear()
	}
}

func (t *Terminal) escInter(c byte) {
	p := &t.p
	switch {
	case c < 0x20:
		t.execute(c)
	case c <= 0x2f:
		p.keep(c)
		p.inter = append(p.inter, c)
	case c <= 0x7e:
		inter := append([]byte(nil), p.inter...)
		p.clear()
		t.escDispatch(inter, c)
	default:
		p.clear()
	}
}

func (t *Terminal) csi(c byte) {
	p := &t.p
	switch {
	case c < 0x20:
		t.execute(c)
		return
	case c >= 0x40 && c <= 0x7e:
		if p.state == sCSIIgnore {
			p.clear()
			return
		}
		t.endParam()
		params := p.params
		private, inter := p.private, append([]byte(nil), p.inter...)
		p.params = nil // the dispatch owns them
		p.clear()
		t.csiDispatch(private, params, inter, c)
		return
	}
	p.keep(c)
	if p.state == sCSIIgnore {
		return
	}
	switch {
	case c >= '<' && c <= '?':
		if len(p.params) > 0 || len(p.cur) > 0 || p.private != 0 || len(p.inter) > 0 {
			p.state = sCSIIgnore
			return
		}
		p.private = c
	case c >= '0' && c <= '9':
		if len(p.inter) > 0 {
			p.state = sCSIIgnore
			return
		}
		if len(p.cur) == 0 {
			p.cur = append(p.cur, -1)
		}
		i := len(p.cur) - 1
		if p.cur[i] < 0 {
			p.cur[i] = 0
		}
		if p.cur[i] < 1<<20 {
			p.cur[i] = p.cur[i]*10 + int(c-'0')
		}
	case c == ':':
		if len(p.cur) == 0 {
			p.cur = append(p.cur, -1)
		}
		p.cur = append(p.cur, -1)
	case c == ';':
		t.endParam()
		if len(p.params) == 0 { // a leading ';': the first parameter was absent
			p.params = append(p.params, []int{-1})
		}
		p.cur = append(p.cur[:0], -1)
	case c <= 0x2f:
		p.inter = append(p.inter, c)
	default:
		p.state = sCSIIgnore
	}
}

// endParam closes the parameter being read.
func (t *Terminal) endParam() {
	p := &t.p
	if len(p.cur) == 0 {
		return
	}
	if len(p.params) < maxParams {
		p.params = append(p.params, append([]int(nil), p.cur...))
	}
	p.cur = p.cur[:0]
}

func (t *Terminal) oscByte(c byte) {
	p := &t.p
	if c == 0x07 {
		t.oscDispatch(p.osc, p.oscOver)
		p.clear()
		return
	}
	if c < 0x20 {
		return
	}
	p.keep(c)
	if len(p.osc) >= maxOSC {
		p.oscOver = true
		return
	}
	p.osc = append(p.osc, c)
}

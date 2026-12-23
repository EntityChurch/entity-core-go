package tmuxread

import "testing"

// InSet is the row's checker (Am. 13 section 24): it must refuse what the
// set leaves out, and allow a cut only at the end, or it reports clean while
// reading nothing.
func TestInSet(t *testing.T) {
	ok := []string{
		"plain\r\n\x1b[1;2H\x1b[0;31mx\x1b[3g\x1bH\x1b[2;5r\x1b[?1049h\x1b[?2004h\x1b(0\x0e\x0f\x1b7\x1b=\x1b[4h\x1b[20h\x1b[5b\x1b]2;title\x1b\\",
		"cut \x1b[3", "cut \xc3", "cut \x1b", "cut \x1b]2;ti", "cut \x1b(",
	}
	for _, s := range ok {
		if err := InSet([]byte(s)); err != nil {
			t.Errorf("%q: refused: %v", s, err)
		}
	}
	bad := map[string]string{
		"ED":                    "\x1b[2J",
		"CHA":                   "\x1b[5G",
		"a C1 CSI":              "\x9b1;1H",
		"SGR with ':'":          "\x1b[38:2::1:2:3m",
		"DEC mode 1047":         "\x1b[?1047h",
		"SM of 12":              "\x1b[12h",
		"OSC 0":                 "\x1b]0;t\x1b\\",
		"an OSC ended by BEL":   "\x1b]2;t\x07x",
		"a BEL":                 "\x07",
		"a cut CSI, then bytes": "\x1b[3\x1b[0m",
		"DECRSPS":               "\x1bP1$t\x1b\\",
	}
	for name, s := range bad {
		if err := InSet([]byte(s)); err == nil {
			t.Errorf("%s (%q): accepted", name, s)
		}
	}
}

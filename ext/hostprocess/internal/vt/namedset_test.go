package vt

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// inNamedSet reads a screen's bytes and refuses any control function outside
// §23.1's set: text in UTF-8 (no C1 code point, no C1 byte); C0 CR, LF, SI,
// SO; ESC SCS for G0 and G1, HTS, DECSC, DECKPAM; CSI CUP, DECSTBM, SGR with
// ';' only, SM and RM of 4 and 20 (Am. 13), TBC, REP, DECSET and DECRST of 1, 6, 7, 25, 1049,
// 2004, 9, 1000–1003, 1005, 1006, 1015, 1016; OSC 2 ended by ESC \.
//
// It is the checker for §23.1's first mutation and reads no emulator: it
// knows only the table.
func inNamedSet(b []byte) error {
	decModes := map[int]bool{1: true, 6: true, 7: true, 25: true, 1049: true, 2004: true, 9: true, 1000: true, 1001: true, 1002: true, 1003: true, 1005: true, 1006: true, 1015: true, 1016: true}
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c == '\r' || c == '\n' || c == 0x0e || c == 0x0f:
			i++
		case c == 0x1b:
			if i+1 >= len(b) {
				return fmt.Errorf("at %d: ESC ends the bytes", i)
			}
			n := b[i+1]
			switch n {
			case '(', ')':
				if i+2 >= len(b) {
					return fmt.Errorf("at %d: SCS cut", i)
				}
				i += 3
			case 'H', '7', '=':
				i += 2
			case '[':
				j := i + 2
				for j < len(b) && b[j] >= 0x20 && b[j] <= 0x3f {
					j++
				}
				if j >= len(b) || b[j] < 0x40 || b[j] > 0x7e {
					return fmt.Errorf("at %d: a CSI with no final byte, or an intermediate", i)
				}
				params, final := string(b[i+2:j]), b[j]
				if err := csiInSet(params, final, decModes); err != nil {
					return fmt.Errorf("at %d: CSI %q %c: %v", i, params, final, err)
				}
				i = j + 1
			case ']':
				end := strings.Index(string(b[i:]), "\x1b\\")
				if end < 0 {
					return fmt.Errorf("at %d: an OSC not ended by ESC \\", i)
				}
				body := string(b[i+2 : i+end])
				if !strings.HasPrefix(body, "2;") || strings.ContainsAny(body, "\x07") {
					return fmt.Errorf("at %d: OSC %q is not OSC 2", i, body)
				}
				i += end + 2
			default:
				return fmt.Errorf("at %d: ESC %q is not in the set", i, n)
			}
		case c < 0x20 || c == 0x7f:
			return fmt.Errorf("at %d: C0 %#x is not in the set", i, c)
		default:
			r, n := utf8.DecodeRune(b[i:])
			if r == utf8.RuneError && n <= 1 {
				return fmt.Errorf("at %d: byte %#x is not UTF-8 (a C1 byte, or a cut character)", i, c)
			}
			if r >= 0x80 && r < 0xa0 {
				return fmt.Errorf("at %d: C1 code point %U", i, r)
			}
			i += n
		}
	}
	return nil
}

func csiInSet(params string, final byte, decModes map[int]bool) error {
	nums := func(s string) ([]int, error) {
		if s == "" {
			return nil, nil
		}
		var out []int
		for _, f := range strings.Split(s, ";") {
			if f == "" {
				out = append(out, 0)
				continue
			}
			n, err := strconv.Atoi(f)
			if err != nil {
				return nil, fmt.Errorf("parameter %q is not a number (':' and private markers are not in the set)", f)
			}
			out = append(out, n)
		}
		return out, nil
	}
	if strings.HasPrefix(params, "?") {
		if final != 'h' && final != 'l' {
			return fmt.Errorf("a private CSI other than DECSET or DECRST")
		}
		ns, err := nums(params[1:])
		if err != nil {
			return err
		}
		for _, n := range ns {
			if !decModes[n] {
				return fmt.Errorf("DEC mode %d is not in the set", n)
			}
		}
		return nil
	}
	ns, err := nums(params)
	if err != nil {
		return err
	}
	switch final {
	case 'H', 'r', 'm', 'g', 'b':
		return nil
	case 'h', 'l':
		for _, n := range ns {
			if n != 4 && n != 20 {
				return fmt.Errorf("mode %d is not in the set (SM and RM of 4 and 20 only)", n)
			}
		}
		return nil
	}
	return fmt.Errorf("final %q is not in the set", final)
}

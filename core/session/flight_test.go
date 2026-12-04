package session

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func flight1(offerBody []byte, m1Len int) []byte {
	b := append([]byte("ECS\x01"), offerBody...)
	return append(b, EncodeMessage(make([]byte, m1Len))...)
}

func nameEntry(n string) []byte { return append([]byte{byte(len(n))}, n...) }

func TestReadFlight1(t *testing.T) {
	good := append([]byte{1}, nameEntry(SuiteName)...)
	f, err := ReadFlight1(bytes.NewReader(flight1(good, M1Len)), Supported)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Suites) != 1 || f.Suites[0] != SuiteName || len(f.M1) != M1Len {
		t.Fatalf("parsed %+v", f.Suites)
	}
	if want, _ := EncodeOffer([]string{SuiteName}); !bytes.Equal(f.Offer, want) {
		t.Fatal("offer is not the bytes as received")
	}

	sixteen := []byte{16}
	seventeen := []byte{17}
	for i := range 17 {
		e := nameEntry("s" + strings.Repeat("x", i))
		if i < 16 {
			sixteen = append(sixteen, e...)
		}
		seventeen = append(seventeen, e...)
	}
	if _, err := ReadFlight1(bytes.NewReader(flight1(sixteen, M1Len)), Supported); err != nil {
		t.Fatalf("16 suites refused: %v", err)
	}
	// Rev 5: under an offer[0] the responder does not run, M1 is skipped by
	// its len16 whatever its length, and the answer is a retry or 0xFF.
	other := append(append([]byte{2}, nameEntry("Other_suite")...), nameEntry(SuiteName)...)
	if f, err := ReadFlight1(bytes.NewReader(flight1(other, 900)), Supported); err != nil || f.M1 != nil || len(f.Suites) != 2 {
		t.Fatalf("an unsupported offer[0]'s M1 must be skipped, not length-checked: %v", err)
	}

	bad := []struct {
		name string
		in   []byte
	}{
		{"wrong prefix", append([]byte("ECT\x01\x01"), nameEntry(SuiteName)...)},
		{"unknown version", append([]byte("ECS\x02\x01"), nameEntry(SuiteName)...)},
		{"n = 0", flight1([]byte{0}, M1Len)},
		{"n = 17", flight1(seventeen, M1Len)},
		{"name of length 0", flight1([]byte{1, 0}, M1Len)},
		{"name of length 65", flight1(append([]byte{1}, nameEntry(strings.Repeat("a", 65))...), M1Len)},
		{"non-printable name", flight1(append([]byte{1}, nameEntry("a\x01b")...), M1Len)},
		{"a space in a name (rev 5: 0x21–0x7E)", flight1(append([]byte{1}, nameEntry("a b")...), M1Len)},
		{"duplicate name", flight1(append(append([]byte{2}, nameEntry("a")...), nameEntry("a")...), M1Len)},
		{"truncated offer", []byte("ECS\x01\x02\x05ab")},
		{"M1 of 1,215", flight1(good, M1Len-1)},
		{"M1 of 1,217", flight1(good, M1Len+1)},
		{"truncated M1", flight1(good, M1Len)[:100]},
		{"empty", nil},
	}
	for _, c := range bad {
		t.Run(c.name, func(t *testing.T) {
			if _, err := ReadFlight1(bytes.NewReader(c.in), Supported); !errors.Is(err, ErrMalformedFlight) {
				t.Fatalf("accepted or wrong error: %v", err)
			}
		})
	}
}

func TestEncodeOfferRefusesWhatAResponderCloses(t *testing.T) {
	for _, names := range [][]string{nil, {""}, {"a", "a"}, {"a\x7f"}, {"a b"}, {strings.Repeat("a", 65)}} {
		if _, err := EncodeOffer(names); !errors.Is(err, ErrMalformedFlight) {
			t.Fatalf("%q encoded: %v", names, err)
		}
	}
}

// TestSelectSuite: the first in the INITIATOR's order the responder supports.
func TestSelectSuite(t *testing.T) {
	sup := func(s string) bool { return s == "b" || s == "c" }
	if got := SelectSuite([]string{"a", "c", "b"}, sup); got != 1 {
		t.Fatalf("picked %d, want 1 (c, the initiator's earlier choice)", got)
	}
	if got := SelectSuite([]string{"a"}, sup); got != -1 {
		t.Fatalf("picked %d, want -1", got)
	}
	for idx, want := range map[int]byte{-1: 0xFF, 0: 0x00, 1: 0x01, 15: 0x0F} {
		if got := Flight2Answer(idx); got != want {
			t.Fatalf("Flight2Answer(%d) = %#x", idx, got)
		}
	}
}

func TestReadFlight2(t *testing.T) {
	m2 := append([]byte{0x00}, EncodeMessage(make([]byte, M2Len))...)
	if f, err := ReadFlight2(bytes.NewReader(m2), 1, false); err != nil || len(f.M2) != M2Len {
		t.Fatalf("continue: %v", err)
	}
	if f, err := ReadFlight2(bytes.NewReader([]byte{0x02}), 3, false); err != nil || f.Retry != 2 {
		t.Fatalf("retry: %v", err)
	}
	for _, c := range []struct {
		name    string
		in      []byte
		offered int
		retried bool
		want    error
	}{
		{"0xFF", []byte{0xFF}, 1, false, ErrNoCommonSuite},
		{"a second retry", []byte{0x01}, 2, true, ErrBadRetry},
		{"k not offered", []byte{0x01}, 1, false, ErrBadRetry},
		{"another byte", []byte{0x10}, 16, false, ErrHandshake},
		{"M2 of 1,151", append([]byte{0x00}, EncodeMessage(make([]byte, M2Len-1))...), 1, false, ErrHandshake},
		{"nothing", nil, 1, false, ErrHandshake},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := ReadFlight2(bytes.NewReader(c.in), c.offered, c.retried); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite testdata/nnhfs-vectors-go.json")

const vectorFile = "testdata/nnhfs-vectors-go.json"

// The inputs are keystone's (ffi-generator/c-abi/spec/SESSION-VECTORS-DRAFT.md),
// so the two sets compare field by field.
func vectorInputs() (offer []byte, init, resp *seededEphemerals) {
	offer, err := EncodeOffer([]string{SuiteName})
	if err != nil {
		panic(err)
	}
	init = &seededEphemerals{x: [][]byte{rep(0x11, 32)}, mlkemDZ: append(rep(0x33, 32), rep(0x34, 32)...)}
	resp = &seededEphemerals{x: [][]byte{rep(0x22, 32)}, m: rep(0x44, 32)}
	return offer, init, resp
}

type vecInputs struct {
	Suite              string `json:"suite"`
	Offer              string `json:"offer"`
	InitiatorX25519    string `json:"initiator_x25519_private"`
	ResponderX25519    string `json:"responder_x25519_private"`
	InitiatorMLKEMSeed string `json:"initiator_mlkem768_seed_d_z"`
	ResponderEncapsM   string `json:"responder_encaps_m"`
}

type vecTransport struct {
	Dir  string `json:"dir"`
	Type int    `json:"type"`
	Body string `json:"body"`
	Pad  int    `json:"pad"`
	T    string `json:"t"`
}

type vecHandshake struct {
	Prologue string `json:"prologue"`
	M1       string `json:"m1"`
	M2       string `json:"m2"`
	HAfterM1 string `json:"h_after_m1"`
	H        string `json:"h"`
	K1       string `json:"k1"`
	K2       string `json:"k2"`
}

type vectorSet struct {
	Note      string         `json:"_note"`
	Inputs    vecInputs      `json:"inputs"`
	Handshake vecHandshake   `json:"handshake"`
	Retry     vecHandshake   `json:"retry_k1"`
	Transport []vecTransport `json:"transport"`
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func runHandshake(t testing.TB, offer []byte, retry int, ie, re *seededEphemerals) (vecHandshake, *Session, *Session) {
	t.Helper()
	i, err := newInitiator(offer, retry, ie)
	if err != nil {
		t.Fatal(err)
	}
	r, err := newResponder(offer, retry, re)
	if err != nil {
		t.Fatal(err)
	}
	m1, err := i.WriteM1()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ReadM1(m1); err != nil {
		t.Fatal(err)
	}
	m2, rs, err := r.WriteM2()
	if err != nil {
		t.Fatal(err)
	}
	is, err := i.ReadM2(m2)
	if err != nil {
		t.Fatal(err)
	}
	if is.Binding != rs.Binding {
		t.Fatal("the two ends disagree on h")
	}
	h1 := i.HAfterM1()
	return vecHandshake{
		Prologue: hx(prologue(offer, retry)),
		M1:       hx(m1), M2: hx(m2),
		HAfterM1: hx(h1[:]), H: hx(is.Binding[:]),
		K1: hx(is.Send.k[:]), K2: hx(is.Recv.k[:]),
	}, is, rs
}

// genVectors builds go's set: the handshake on keystone's inputs, the same
// inputs under a retry (P′ = P ‖ 0x01), and transport messages across a
// signalled REKEY in each direction (revision 4: type 0x03, then Rekey()).
func genVectors(t testing.TB) vectorSet {
	offer, ie, re := vectorInputs()
	hs, is, rs := runHandshake(t, offer, 0, ie, re)
	_, ie2, re2 := vectorInputs()
	retry, _, _ := runHandshake(t, offer, 1, ie2, re2)

	snd := map[string]*Sender{"i2r": NewSender(is.Send), "r2i": NewSender(rs.Send)}
	rcv := map[string]*Receiver{"i2r": NewReceiver(rs.Recv), "r2i": NewReceiver(is.Recv)}
	var tr []vecTransport
	emit := func(dir string, typ byte, body []byte, pad int) {
		var ts [][]byte
		var err error
		if typ == TypeRekey {
			var one []byte
			one, err = snd[dir].Rekey()
			ts = [][]byte{one}
		} else {
			ts, err = snd[dir].Seal(typ, body, pad)
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(ts) != 1 {
			t.Fatalf("unexpected automatic rekey at %s", dir)
		}
		ct, rest, ok := SplitTransport(ts[0])
		if !ok || len(rest) != 0 {
			t.Fatal("bad T framing")
		}
		gotTyp, gotBody, err := rcv[dir].Open(ct)
		if err != nil || gotTyp != typ || !bytes.Equal(gotBody, body) {
			t.Fatalf("%s round trip: typ %d body %x err %v", dir, gotTyp, gotBody, err)
		}
		tr = append(tr, vecTransport{Dir: dir, Type: int(typ), Body: hx(body), Pad: pad, T: hx(ts[0])})
	}
	emit("i2r", TypeData, []byte("a"), 0)
	emit("i2r", TypeData, []byte("bb"), 3)
	emit("r2i", TypeData, nil, 0)
	emit("r2i", TypeRekey, nil, 0)
	emit("r2i", TypeData, []byte("d"), 0)
	emit("i2r", TypeRekey, nil, 0)
	emit("i2r", TypeData, []byte("ccc"), 0)
	emit("r2i", TypeClose, nil, 0)
	emit("i2r", TypeClose, nil, 0)

	return vectorSet{
		Note: "entity-core-go, independent build: stdlib crypto/mlkem (keygen from d‖z, the FIPS 203 §7.2 ek check, decapsulation), " +
			"circl ML-KEM-768 EncapsulateTo for the seeded encapsulation only, crypto/ecdh X25519, x/crypto ChaCha20-Poly1305. " +
			"Token rules: core proposal post-0.8.3.25 revision 5 §4.0. Transport rekeys are signalled (type 0x03). " +
			"retry_k1 checks the derivation of P′ = P ‖ 0x01 only: at this one-suite offer, k = 1 names an offer[1] that does not exist, " +
			"so an initiator MUST abort on it — it is not a reachable handshake and must not be wired into a flight test.",
		Inputs: vecInputs{
			Suite: SuiteName, Offer: hx(offer),
			InitiatorX25519: hx(rep(0x11, 32)), ResponderX25519: hx(rep(0x22, 32)),
			InitiatorMLKEMSeed: hx(append(rep(0x33, 32), rep(0x34, 32)...)), ResponderEncapsM: hx(rep(0x44, 32)),
		},
		Handshake: hs, Retry: retry, Transport: tr,
	}
}

// TestVectors regenerates go's set and compares it with the committed file.
// -update-vectors rewrites it.
func TestVectors(t *testing.T) {
	got, err := json.MarshalIndent(genVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *updateVectors {
		if err := os.MkdirAll(filepath.Dir(vectorFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorFile, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatalf("read %s (run with -update-vectors to create it): %v", vectorFile, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("regenerated vectors differ from %s", vectorFile)
	}
}

// keystone's published values: the handshake from their
// ROUTING-2026-10-06-c-entity-system-architecture-rev-3-is-the-right-shape-the-suite-has-no-vectors-and-the-clock-breaks-on-suspend-and-restart
// §5, and the transport and key_limit rows from their
// ROUTING-2026-10-07-a-entity-system-architecture-rev-4-is-the-right-split-but-the-deadline-is-not-a-function-of-the-request-and-d-should-not-judge-expiry
// §4.1 (revision 4's signalled REKEY; their C and Rust builds agree on all 62
// fields). Asserted here only because go's independent computation
// reproduces them.
var keystone = struct {
	m1SHA, m2SHA, hAfterM1, h, k1, k2 string
	transport                         []keystoneRow
	// key_limit: a fresh session, i2r only, 65,534 DATA of body 7a first.
	limit65534, limit65535, limit65536 string
}{
	m1SHA:    "9ab7534b1f84fcdca56bfbd5a7c2eaa4f56feba9d8adbc697c093f5a4049e7de",
	m2SHA:    "92660fbd97a0c6cfdabd0bdbd14a1d93fca7f9372358108a8d7f76416056f4b2",
	hAfterM1: "c25903bcc7a8e41201c2dae565c046c40d73bd0cf01bc66f43218cf625bcae9e",
	h:        "76ed0c8d2576ff6dff1932a41f19a74c8acd0e23c4cbeb5e94d6745cdf4c6dc8",
	k1:       "9ff1445205da0a1e5a364e8a5fe0b3b18088da4e6d714e19af27609417d7a894",
	k2:       "5553a5adf26ca82330f509586864175efe2435024b03585be0fe7f4d133bb3ae",
	transport: []keystoneRow{
		{true, TypeData, "61", 0, "0012cf8a8a527dcd498a9f4a1bb9c0f8addc1586"},
		{true, TypeData, "6262", 3, "00167a2b81cc2d1c5e2ce0576c8fc5838e243fd776c05474"},
		{false, TypeData, "", 0, "0011a32597dc21b5dfac0fde0e6be994833d3d"},
		{true, TypeRekey, "", 0, "0011c574c5eac9d95b90e7992cff51189d484b"},
		{true, TypeData, "636363", 0, "001442495d04adfe96a81511b0bfb7835ca85548561e"},
		{false, TypeRekey, "", 2, "00137a7c430e3538bf73db37ade9b44b39f00a1ace"},
		{false, TypeData, "6464", 0, "001377a6a897326300f7236b9ebd88b51c243f4421"},
		{false, TypeClose, "", 0, "0011f04df3c7b1e140a8855a355a5b7b42124a"},
	},
	limit65534: "0012e5bd72cac8953d6019f477d782953dee5e16",
	limit65535: "0011e161ab732c1b2f20b73f01485f24cb02ae",
	limit65536: "0012db8ac6cab281fac2bcf9bd8cb83ca5372bde",
}

type keystoneRow struct {
	i2r  bool
	typ  byte
	body string
	pad  int
	t    string
}

func shaHex(hexs string) string {
	b, _ := hex.DecodeString(hexs)
	s := sha256.Sum256(b)
	return hx(s[:])
}

func rawT(cs *CipherState, typ byte, body []byte, pad int) string {
	pt := make([]byte, len(body)+1+pad)
	copy(pt, body)
	pt[len(body)] = typ
	ct, err := cs.EncryptWithAd(nil, pt)
	if err != nil {
		panic(err)
	}
	return hx(append([]byte{byte(len(ct) >> 8), byte(len(ct))}, ct...))
}

// TestKeystoneCrossCheck compares go's independent computation with
// keystone's published fields: the handshake, then keystone's eight rev-4
// transport rows sealed by raw cipher states (a REKEY row followed by Rekey()
// at the sealing end) and OPENED by go's Receiver, which applies each REKEY
// itself.
func TestKeystoneCrossCheck(t *testing.T) {
	v := genVectors(t)
	for _, c := range []struct{ name, got, want string }{
		{"sha256(M1)", shaHex(v.Handshake.M1), keystone.m1SHA},
		{"sha256(M2)", shaHex(v.Handshake.M2), keystone.m2SHA},
		{"h after M1", v.Handshake.HAfterM1, keystone.hAfterM1},
		{"h", v.Handshake.H, keystone.h},
		{"k1", v.Handshake.K1, keystone.k1},
		{"k2", v.Handshake.K2, keystone.k2},
	} {
		if c.got != c.want {
			t.Errorf("%s: go %s, keystone %s", c.name, c.got, c.want)
		}
	}

	offer, ie, re := vectorInputs()
	_, is, rs := runHandshake(t, offer, 0, ie, re)
	toR, toI := NewReceiver(rs.Recv), NewReceiver(is.Recv)
	for i, row := range keystone.transport {
		send, recv := rs.Send, toI
		if row.i2r {
			send, recv = is.Send, toR
		}
		body, _ := hex.DecodeString(row.body)
		got := rawT(send, row.typ, body, row.pad)
		if row.typ == TypeRekey {
			send.Rekey()
		}
		if got != row.t {
			t.Errorf("row %d: go %s, keystone %s", i, got, row.t)
			continue
		}
		raw, _ := hex.DecodeString(got)
		typ, b, err := recv.Open(raw[2:])
		if err != nil || typ != row.typ || hx(b) != row.body {
			t.Errorf("row %d: go's Receiver opened (%#x, %x, %v), want (%#x, %s)", i, typ, b, err, row.typ, row.body)
		}
	}
}

// TestKeystoneKeyLimit runs keystone's key_limit rows (core rev 5 §5: go
// runs them before they are pinned) through go's own Sender and Receiver: on
// a fresh session, 65,534 DATA of body 7a, then the 65,535th DATA; the next
// Seal must emit the key's 2^16-th and last message, a REKEY, then the DATA
// under the new key. The receiver opens all of them, and refuses a key's
// 2^16 + 1-th message.
func TestKeystoneKeyLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("65,536 seals")
	}
	offer, ie, re := vectorInputs()
	_, is, rs := runHandshake(t, offer, 0, ie, re)
	fixed := time.Unix(0, 0)
	snd := NewSender(is.Send)
	snd.Now = func() time.Time { return fixed }
	rcv := NewReceiver(rs.Recv)
	open := func(t *testing.T, ts []byte) {
		t.Helper()
		if _, _, err := rcv.Open(ts[2:]); err != nil {
			t.Fatalf("receiver refused a message within the bound: %v", err)
		}
	}
	for i := 0; i < 65_535; i++ {
		ts, err := snd.Seal(TypeData, []byte{0x7a}, 0)
		if err != nil || len(ts) != 1 {
			t.Fatalf("DATA %d: %d messages, %v", i, len(ts), err)
		}
		if i == 65_534 && hx(ts[0]) != keystone.limit65534 {
			t.Errorf("t_65534: go %s, keystone %s", hx(ts[0]), keystone.limit65534)
		}
		open(t, ts[0])
	}
	ts, err := snd.Seal(TypeData, []byte{0x7a}, 0)
	if err != nil || len(ts) != 2 {
		t.Fatalf("at the bound Seal must emit REKEY then DATA; got %d messages, %v", len(ts), err)
	}
	if hx(ts[0]) != keystone.limit65535 {
		t.Errorf("t_65535 (REKEY): go %s, keystone %s", hx(ts[0]), keystone.limit65535)
	}
	if hx(ts[1]) != keystone.limit65536 {
		t.Errorf("t_65536 (DATA, new key): go %s, keystone %s", hx(ts[1]), keystone.limit65536)
	}
	open(t, ts[0])
	open(t, ts[1])

	// open_data_at_key_limit: a sender that never rekeys. A fresh pair; the
	// receiver opens 2^16 messages on one key and refuses the next.
	_, ie, re = vectorInputs()
	_, is, rs = runHandshake(t, offer, 0, ie, re)
	rcv = NewReceiver(rs.Recv)
	for i := 0; i < RekeyMessages; i++ {
		raw, _ := hex.DecodeString(rawT(is.Send, TypeData, []byte{0x7a}, 0))
		if _, _, err := rcv.Open(raw[2:]); err != nil {
			t.Fatalf("message %d refused: %v", i+1, err)
		}
	}
	raw, _ := hex.DecodeString(rawT(is.Send, TypeData, []byte{0x7a}, 0))
	if _, _, err := rcv.Open(raw[2:]); !errors.Is(err, ErrMalformedTransport) {
		t.Fatalf("a key's 2^16 + 1-th message must end the session; got %v", err)
	}
}

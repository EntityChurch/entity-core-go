package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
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
// inputs under a retry (P′ = P ‖ 0x01), and transport messages in both
// directions under revision 12's framing (plaintext = type ‖ body; no REKEY,
// no padding).
func genVectors(t testing.TB) vectorSet {
	offer, ie, re := vectorInputs()
	hs, is, rs := runHandshake(t, offer, 0, ie, re)
	_, ie2, re2 := vectorInputs()
	retry, _, _ := runHandshake(t, offer, 1, ie2, re2)

	snd := map[string]*Sender{"i2r": NewSender(is.Channel().Send), "r2i": NewSender(rs.Channel().Send)}
	rcv := map[string]*Receiver{"i2r": NewReceiver(rs.Channel().Recv), "r2i": NewReceiver(is.Channel().Recv)}
	var tr []vecTransport
	emit := func(dir string, typ byte, body []byte) {
		ts, err := snd[dir].Seal(typ, body)
		if err != nil {
			t.Fatal(err)
		}
		ct, rest, ok := SplitTransport(ts)
		if !ok || len(rest) != 0 {
			t.Fatal("bad T framing")
		}
		gotTyp, gotBody, err := rcv[dir].Open(ct)
		if err != nil || gotTyp != typ || !bytes.Equal(gotBody, body) {
			t.Fatalf("%s round trip: typ %d body %x err %v", dir, gotTyp, gotBody, err)
		}
		tr = append(tr, vecTransport{Dir: dir, Type: int(typ), Body: hx(body), T: hx(ts)})
	}
	emit("i2r", TypeData, []byte("a"))
	emit("i2r", TypeData, []byte("bb"))
	emit("r2i", TypeData, nil)
	emit("r2i", TypeData, []byte("d"))
	emit("i2r", TypeData, []byte("ccc"))
	emit("r2i", TypeClose, nil)
	emit("i2r", TypeClose, nil)

	return vectorSet{
		Note: "entity-core-go, independent build: stdlib crypto/mlkem (keygen from d‖z, the FIPS 203 §7.2 ek check, decapsulation), " +
			"circl ML-KEM-768 EncapsulateTo for the seeded encapsulation only, crypto/ecdh X25519, x/crypto ChaCha20-Poly1305. " +
			"Token rules: core proposal post-0.8.3.25 revision 12 §4.0. Transport plaintext is type ‖ body; no REKEY, no padding. " +
			"The transport rows are matched field by field by keystone's C and Rust builds (the agreed set; TestKeystoneCrossCheck). " +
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

// keystone's published values. The handshake fields are from their
// ROUTING-2026-10-06-c-entity-system-architecture-rev-3-is-the-right-shape-the-suite-has-no-vectors-and-the-clock-breaks-on-suspend-and-restart
// §5. The retry and transport rows are their agreed set at revision 14
// (ffi-generator/c-abi/conformance/session-vectors-draft.json, keystone
// ROUTING-2026-10-12-b-entity-core-go-revision-14-is-built-on-m1-the-transport-vectors-match-yours-on-every-field-and-two-findings-in-s-15
// §1), which C and Rust produced independently and both equal go's on every
// field — so go's transport rows have a second implementation and are pinned
// here (go's K-9 / keystone's G-K1). keystone's 18 negative cases are C-ABI
// return codes and are not carried.
var keystone = struct {
	m1SHA, m2SHA, hAfterM1, h, k1, k2 string
	retryK1, retryK2                  string
	transport                         []string
}{
	m1SHA:    "9ab7534b1f84fcdca56bfbd5a7c2eaa4f56feba9d8adbc697c093f5a4049e7de",
	m2SHA:    "92660fbd97a0c6cfdabd0bdbd14a1d93fca7f9372358108a8d7f76416056f4b2",
	hAfterM1: "c25903bcc7a8e41201c2dae565c046c40d73bd0cf01bc66f43218cf625bcae9e",
	h:        "76ed0c8d2576ff6dff1932a41f19a74c8acd0e23c4cbeb5e94d6745cdf4c6dc8",
	k1:       "9ff1445205da0a1e5a364e8a5fe0b3b18088da4e6d714e19af27609417d7a894",
	k2:       "5553a5adf26ca82330f509586864175efe2435024b03585be0fe7f4d133bb3ae",
	retryK1:  "9ff1445205da0a1e5a364e8a5fe0b3b18088da4e6d714e19af27609417d7a894",
	retryK2:  "5553a5adf26ca82330f509586864175efe2435024b03585be0fe7f4d133bb3ae",
	transport: []string{
		"0012afea200e39b2b7936a0f3b0d3036327f0124",
		"0013192be27394b770e91c84c351b9ac6ff83e5ac3",
		"0011a32597dc21b5dfac0fde0e6be994833d3d",
		"00127818693d766edac18baf34bd19502c066d5f",
		"0014c7955bbba43d13e8014e8f57e3d23ad8ce6a267b",
		"0011d80094dfb06c4c8949d6b1c5aae20c1667",
		"001108e2a4219b9bf68f145cee2b774902caf0",
	},
}

func shaHex(hexs string) string {
	b, _ := hex.DecodeString(hexs)
	s := sha256.Sum256(b)
	return hx(s[:])
}

// TestKeystoneCrossCheck compares go's independent handshake computation with
// keystone's published fields.
func TestKeystoneCrossCheck(t *testing.T) {
	v := genVectors(t)
	for _, c := range []struct{ name, got, want string }{
		{"sha256(M1)", shaHex(v.Handshake.M1), keystone.m1SHA},
		{"sha256(M2)", shaHex(v.Handshake.M2), keystone.m2SHA},
		{"h after M1", v.Handshake.HAfterM1, keystone.hAfterM1},
		{"h", v.Handshake.H, keystone.h},
		{"k1", v.Handshake.K1, keystone.k1},
		{"k2", v.Handshake.K2, keystone.k2},
		{"retry k1", v.Retry.K1, keystone.retryK1},
		{"retry k2", v.Retry.K2, keystone.retryK2},
	} {
		if c.got != c.want {
			t.Errorf("%s: go %s, keystone %s", c.name, c.got, c.want)
		}
	}
	if len(v.Transport) != len(keystone.transport) {
		t.Fatalf("go has %d transport rows, keystone's agreed set %d", len(v.Transport), len(keystone.transport))
	}
	for i, r := range v.Transport {
		if r.T != keystone.transport[i] {
			t.Errorf("transport row %d (%s): go %s, keystone %s", i, r.Dir, r.T, keystone.transport[i])
		}
	}
}

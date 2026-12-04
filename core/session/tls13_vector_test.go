package session

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
)

// TestTLS13VectorInitiatorHalf reproduces the initiator half of the tls13
// exporter vector (channel DRAFT 5 §9; arch ROUTING-2026-10-15-c G-E-3) from
// THIS peer's own initiator configuration, TLS13ClientConfig, rather than
// from the stack the vector was built with. The initiator's randomness is the
// vector's recorded rule; the responder is a replay of its recorded records.
// Every message go sends must equal the recorded one byte for byte (the
// ClientHello, then the client Finished), the completed handshake must pass
// TLS13Channel, its exporter must be the vector's, and the first application
// record must decrypt to the vector's first frame.
//
// The vector is not in this tree: it enters the shared corpus at the fold.
// Point TLS13_VECTOR at tls13-exporter-vector.json to run this; unset, it is
// skipped and says so — it is a confirmation, not a gate, until the corpus
// carries the file. A ClientHello reproduces only on a host with AES
// hardware (Go orders its cipher suites by it), which the vector records.
func TestTLS13VectorInitiatorHalf(t *testing.T) {
	path := os.Getenv("TLS13_VECTOR")
	if path == "" {
		t.Skip("NOT RUN: TLS13_VECTOR is unset — this confirms the tls13 vector against go's initiator only when pointed at the file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("TLS13_VECTOR=%s: %v", path, err)
	}
	var v struct {
		Inputs struct {
			InitiatorRand struct {
				SeedText string `json:"seed_text"`
			} `json:"initiator_rand"`
		} `json:"inputs"`
		Wire struct {
			I2R []struct {
				RecordHex string `json:"record_hex"`
			} `json:"initiator_to_responder"`
			R2I []struct {
				RecordHex string `json:"record_hex"`
			} `json:"responder_to_initiator"`
		} `json:"wire"`
		Exporter struct {
			ValueHex string `json:"value_hex"`
		} `json:"exporter"`
		FirstFrame struct {
			FrameHex string `json:"frame_hex"`
		} `json:"first_frame"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Inputs.InitiatorRand.SeedText == "" || len(v.Wire.I2R) < 3 || len(v.Wire.R2I) < 7 || v.Exporter.ValueHex == "" || v.FirstFrame.FrameHex == "" {
		t.Fatalf("%s is missing a field this test reads — not the vector it expects", path)
	}
	rec := func(h string) []byte {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// The recorded handshake: ClientHello; ServerHello … server Finished
	// (records whose type is handshake or CCS, then the encrypted flight up
	// to the first application record); client CCS and Finished; then the
	// responder's first frame.
	i2r := [][]byte{rec(v.Wire.I2R[0].RecordHex), rec(v.Wire.I2R[1].RecordHex), rec(v.Wire.I2R[2].RecordHex)}
	var flight [][]byte
	for _, r := range v.Wire.R2I[:6] {
		flight = append(flight, rec(r.RecordHex))
	}
	firstApp := rec(v.Wire.R2I[6].RecordHex)

	cli, srv := net.Pipe()
	defer cli.Close()
	replay := make(chan error, 1)
	go func() {
		defer srv.Close()
		expect := func(what string, want []byte) error {
			got := make([]byte, len(want))
			if _, err := io.ReadFull(srv, got); err != nil {
				return fmt.Errorf("%s: %w", what, err)
			}
			if !bytes.Equal(got, want) {
				return fmt.Errorf("%s differs from the vector:\n got %x\nwant %x", what, got, want)
			}
			return nil
		}
		if err := expect("ClientHello", i2r[0]); err != nil {
			replay <- err
			return
		}
		for _, r := range flight {
			if _, err := srv.Write(r); err != nil {
				replay <- err
				return
			}
		}
		if err := expect("client ChangeCipherSpec", i2r[1]); err != nil {
			replay <- err
			return
		}
		if err := expect("client Finished", i2r[2]); err != nil {
			replay <- err
			return
		}
		_, err := srv.Write(firstApp)
		replay <- err
	}()

	cfg := TLS13ClientConfig()
	cfg.Rand = &vectorRand{seed: []byte(v.Inputs.InitiatorRand.SeedText)}
	tc := tls.Client(cli, cfg)
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake against the recorded responder: %v (replay: %v)", err, <-replay)
	}
	ch, err := TLS13Channel(tc.ConnectionState())
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(ch.Value[:]); got != v.Exporter.ValueHex {
		t.Fatalf("exporter %s, the vector's is %s", got, v.Exporter.ValueHex)
	}
	// The record carries one layer-S message through the binding's own
	// framing: DATA, whose body is the §1.6 frame.
	frame := rec(v.FirstFrame.FrameHex)
	msg, err := ch.Recv.ReadMessage(tc)
	if err != nil {
		t.Fatalf("first frame: %v", err)
	}
	if len(msg) == 0 || msg[0] != TypeData || !bytes.Equal(msg[1:], frame) {
		t.Fatal("the first application record does not decrypt to a DATA message carrying the vector's first frame")
	}
	if err := <-replay; err != nil {
		t.Fatal(err)
	}
	t.Logf("go's initiator reproduced the vector: ClientHello and client Finished byte-identical, exporter %s, first frame decrypted", v.Exporter.ValueHex)
}

// vectorRand is the vector's initiator randomness: block i = SHA-256(seed ||
// uint64be(i)), read in order, except that a read of exactly one byte returns
// 0x00 and does not advance — crypto/ecdh's MaybeReadByte otherwise shifts
// every later draw on a coin.
type vectorRand struct {
	seed  []byte
	block uint64
	buf   []byte
}

func (r *vectorRand) Read(p []byte) (int, error) {
	if len(p) == 1 {
		p[0] = 0
		return 1, nil
	}
	for n := 0; n < len(p); {
		if len(r.buf) == 0 {
			var ctr [8]byte
			binary.BigEndian.PutUint64(ctr[:], r.block)
			sum := sha256.Sum256(append(append([]byte{}, r.seed...), ctr[:]...))
			r.buf = sum[:]
			r.block++
		}
		c := copy(p[n:], r.buf)
		r.buf = r.buf[c:]
		n += c
	}
	return len(p), nil
}

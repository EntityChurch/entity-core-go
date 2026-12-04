package crypto

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"
)

// testdata/ed25519-strict-vectors.json is entity-core-keystone's
// rule-derived known-answer corpus for core §7.3's exact set
// (protocol-generator/shared/test-vectors/ed25519-strict/, copied 2026-10-26
// at keystone dev f827e104, sha256 4d675de1…). Copied, not read from the
// sibling's tree: a test keyed to a path outside this repo goes blind the day
// that path moves, and prints like a pass.
type strictVector struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
	Expect    string `json:"expect"`
	Lenient   bool   `json:"lenient_cofactorless_accepts"`
}

// TestStrictEd25519AgreesWithTheCorpus: Verify answers every vector's
// `expect` (post-0.8.3.30 C DRAFT 7 item 7). A refusal it misses is too
// lenient; an accept it refuses (mixed_order_A_k_multiple_of_8) is too strict.
// Both split two peers on the same bytes.
func TestStrictEd25519AgreesWithTheCorpus(t *testing.T) {
	raw, err := os.ReadFile("testdata/ed25519-strict-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Vectors []strictVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Vectors) < 11 {
		t.Fatalf("corpus has %d vectors, want at least 11 — the file is not the corpus", len(corpus.Vectors))
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	lenientDisagrees := 0
	for _, v := range corpus.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			pub, msg, sig := unhex(v.PublicKey), unhex(v.Message), unhex(v.Signature)
			if got, want := Verify(KeyTypeEd25519, pub, msg, sig), v.Expect == "accept"; got != want {
				t.Errorf("Verify = %v, corpus expects %s", got, v.Expect)
			}
			if ed25519.Verify(pub, msg, sig) != (v.Expect == "accept") {
				lenientDisagrees++
			}
		})
	}
	// Keystone measured crypto/ed25519 alone wrong on four vectors. If it
	// agrees with the corpus everywhere, the corpus no longer exercises the
	// checks strict.go adds.
	if lenientDisagrees == 0 {
		t.Error("crypto/ed25519 alone agrees with every vector: the corpus no longer tests strict.go's checks")
	}
}

// TestStrictEd25519RefusesNoPoint pins F190 (C DRAFT 7 item 7): an encoding
// whose y is below p and that decodes to no point on the curve is refused, as
// A and as R. The library refuses both already; the row keeps it so.
func TestStrictEd25519RefusesNoPoint(t *testing.T) {
	noPoint := func() []byte {
		for y := int64(2); ; y++ {
			enc := leBytes(big.NewInt(y), 32)
			if _, ok := edDecode(enc); !ok {
				return enc
			}
		}
	}()
	kp, err := GenerateForKeyType(KeyTypeEd25519)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("no point")
	genuine := kp.Sign(msg)
	asR := append(append([]byte(nil), noPoint...), genuine[32:]...)
	if Verify(KeyTypeEd25519, kp.PublicKey, msg, asR) {
		t.Error("R that decodes to no point: admitted")
	}
	asA := append(append([]byte(nil), edEncode(edO)...), make([]byte, 32)...)
	if Verify(KeyTypeEd25519, noPoint, msg, asA) {
		t.Error("A that decodes to no point: admitted")
	}
	if !Verify(KeyTypeEd25519, kp.PublicKey, msg, genuine) {
		t.Error("control: the genuine signature is refused")
	}
}

// testdata/ed448-strict-vectors.json is entity-core-keystone's ed448-strict
// corpus for core §7.3's exact set under C DRAFT 9 item 7
// (protocol-generator/shared/test-vectors/ed448-strict/, copied 2026-11-01 at
// keystone dev 1b034736, sha256 263285caedab31fd…). Copied, for the reason
// the Ed25519 corpus is.

// TestStrictEd448AgreesWithTheCorpus: Verify answers every vector's `expect`
// (G-C-21). circl alone is cofactored, and keystone measured go lenient on
// mixed_order_A_cofactored_only with only strict.go's checks in front of it:
// that vector needs the cofactorless equation itself (ed448Cofactorless).
func TestStrictEd448AgreesWithTheCorpus(t *testing.T) {
	raw, err := os.ReadFile("testdata/ed448-strict-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Variant string         `json:"variant"`
		Vectors []strictVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Vectors) < 25 {
		t.Fatalf("corpus has %d vectors, want at least 25 — the file is not the corpus", len(corpus.Vectors))
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	accepts, refuses := 0, 0
	for _, v := range corpus.Vectors {
		if v.Expect == "accept" {
			accepts++
		} else {
			refuses++
		}
		t.Run(v.Name, func(t *testing.T) {
			pub, msg, sig := unhex(v.PublicKey), unhex(v.Message), unhex(v.Signature)
			if got, want := Verify(KeyTypeEd448, pub, msg, sig), v.Expect == "accept"; got != want {
				t.Errorf("Verify = %v, corpus expects %s", got, v.Expect)
			}
		})
	}
	if accepts < 3 || refuses < 20 {
		t.Fatalf("%d accepts, %d refuses: the corpus lost its controls or its refusals", accepts, refuses)
	}
}

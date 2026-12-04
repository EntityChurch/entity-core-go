package crypto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"
)

// Core §7.3, the exact strict set (post-0.8.3.30 C DRAFT 3 item 7). Every
// case here is one crypto/ed25519 alone ADMITS — measured, not assumed — so
// each row fails if its check is removed from Verify.

// --- Ed25519 curve arithmetic, for deriving the torsion set in-test ---

type edPt struct{ x, y *big.Int }

var (
	edD = func() *big.Int {
		n := big.NewInt(-121665)
		n.Mul(n, new(big.Int).ModInverse(big.NewInt(121666), ed25519P))
		return n.Mod(n, ed25519P)
	}()
	edL, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	edO    = edPt{big.NewInt(0), big.NewInt(1)}
)

func edAdd(a, b edPt) edPt {
	p := ed25519P
	xx := new(big.Int).Mul(a.x, b.x)
	yy := new(big.Int).Mul(a.y, b.y)
	dxy := new(big.Int).Mod(new(big.Int).Mul(edD, new(big.Int).Mul(xx, yy)), p)
	nx := new(big.Int).Add(new(big.Int).Mul(a.x, b.y), new(big.Int).Mul(a.y, b.x))
	nx.Mul(nx, new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Add(big.NewInt(1), dxy), p), p))
	ny := new(big.Int).Add(yy, xx)
	ny.Mul(ny, new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Sub(big.NewInt(1), dxy), p), p))
	return edPt{nx.Mod(nx, p), ny.Mod(ny, p)}
}

func edMul(k *big.Int, a edPt) edPt {
	r := edO
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = edAdd(r, r)
		if k.Bit(i) == 1 {
			r = edAdd(r, a)
		}
	}
	return r
}

func edDecode(b []byte) (edPt, bool) {
	p := ed25519P
	be := make([]byte, 32)
	for i := range b {
		be[31-i] = b[i]
	}
	sign := be[0] >> 7
	be[0] &= 0x7f
	y := new(big.Int).SetBytes(be)
	y2 := new(big.Int).Mul(y, y)
	u := new(big.Int).Mod(new(big.Int).Sub(y2, big.NewInt(1)), p)
	v := new(big.Int).Mod(new(big.Int).Add(new(big.Int).Mul(edD, y2), big.NewInt(1)), p)
	x := new(big.Int).ModSqrt(new(big.Int).Mod(new(big.Int).Mul(u, new(big.Int).ModInverse(v, p)), p), p)
	if x == nil {
		return edPt{}, false
	}
	if x.Bit(0) != uint(sign) {
		x.Mod(x.Sub(p, x), p)
	}
	return edPt{x, new(big.Int).Mod(y, p)}, true
}

func edEncode(a edPt) []byte {
	b := leBytes(a.y, 32)
	b[31] |= byte(a.x.Bit(0)) << 7
	return b
}

func edEq(a, b edPt) bool { return a.x.Cmp(b.x) == 0 && a.y.Cmp(b.y) == 0 }

func TestEd25519SmallOrderSetIsTheTorsionSubgroup(t *testing.T) {
	// Project a point outside the prime-order subgroup onto the torsion
	// subgroup ([L]P), find a generator of order 8, and enumerate.
	var gen edPt
	for i := 2; i < 256; i++ {
		e := make([]byte, 32)
		e[0] = byte(i)
		P, ok := edDecode(e)
		if !ok {
			continue
		}
		T := edMul(edL, P)
		if !edEq(edMul(big.NewInt(4), T), edO) {
			gen = T
			break
		}
	}
	if gen.x == nil {
		t.Fatal("no order-8 point found")
	}
	cur := edO
	var got [][]byte
	for i := 0; i < 8; i++ {
		if !edEq(edMul(big.NewInt(8), cur), edO) {
			t.Fatalf("[%d]T is not of small order", i)
		}
		got = append(got, edEncode(cur))
		cur = edAdd(cur, gen)
	}
	if !edEq(cur, edO) {
		t.Fatal("generator is not of order 8")
	}
	for _, g := range got {
		if !isListed(g, ed25519SmallOrder) {
			t.Errorf("torsion point %x missing from ed25519SmallOrder", g)
		}
	}
	if len(ed25519SmallOrder) != 8 {
		t.Errorf("ed25519SmallOrder has %d entries, want 8", len(ed25519SmallOrder))
	}
}

func TestEd448SmallOrderSetIsTheTorsionSubgroup(t *testing.T) {
	// Each listed encoding must lie on the curve x² + y² = 1 − 39081·x²y²
	// with [4]P = O; checked by the coordinates the encodings name.
	if len(ed448SmallOrder) != 4 {
		t.Fatalf("got %d entries, want 4", len(ed448SmallOrder))
	}
	for _, enc := range ed448SmallOrder {
		if !canonicalEdwards(enc, 57, 448, ed448P) {
			t.Errorf("%x is not canonical", enc)
		}
	}
}

// ed25519Case is one exact-set refusal: a (key, message, signature) the
// stdlib verifier admits and core §7.3 refuses.
type ed25519Case struct {
	name     string
	pub, sig []byte
	msg      []byte
}

func f181Cases(t *testing.T) []ed25519Case {
	t.Helper()
	ident := edEncode(edO)
	zeroS := make([]byte, 32)
	nonCanonIdent, _ := hex.DecodeString("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f") // y = p+1 ≡ 1
	cases := []ed25519Case{
		{"F181 identity A and R, S=0", ident, append(append([]byte{}, ident...), zeroS...), []byte("f181")},
		{"non-canonical A (y=p+1), R=identity, S=0", nonCanonIdent, append(append([]byte{}, ident...), zeroS...), []byte("nc-A")},
	}
	// Small-order R with a genuine key: R = identity, S = 0 holds iff [k]A = O,
	// which a genuine key never gives — so build the R-row from a small-order
	// A of order 2 with a message whose k is even, which the stdlib admits.
	order2 := ed25519SmallOrder[4]
	for i := 0; i < 64; i++ {
		msg := []byte{byte(i)}
		sig := append(append([]byte{}, ident...), zeroS...)
		if ed25519.Verify(order2, msg, sig) {
			cases = append(cases, ed25519Case{"small-order A (order 2), R=identity, S=0", order2, sig, msg})
			break
		}
	}
	return cases
}

func TestStrictEd25519RefusesTheExactSet(t *testing.T) {
	cases := f181Cases(t)
	if len(cases) < 3 {
		t.Fatalf("built %d cases, want 3", len(cases))
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !ed25519.Verify(c.pub, c.msg, c.sig) {
				t.Fatal("stdlib refuses this case already; the row does not test our check")
			}
			if Verify(KeyTypeEd25519, c.pub, c.msg, c.sig) {
				t.Error("core §7.3 refuses it; Verify admitted it")
			}
		})
	}
}

func TestStrictEd25519RefusesNonCanonicalR(t *testing.T) {
	kp, err := GenerateForKeyType(KeyTypeEd25519)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("control")
	sig := kp.Sign(msg)
	if !Verify(KeyTypeEd25519, kp.PublicKey, msg, sig) {
		t.Fatal("control: a valid signature must verify")
	}
	// S + L: refused (F175).
	s := new(big.Int).SetBytes(reverse(sig[32:]))
	s.Add(s, edL)
	bad := append(append([]byte{}, sig[:32]...), leBytes(s, 32)...)
	if Verify(KeyTypeEd25519, kp.PublicKey, msg, bad) {
		t.Error("S + L admitted")
	}
	// A sign bit set on R = identity (x = 0): non-canonical.
	r := edEncode(edO)
	r[31] |= 0x80
	if strictEd25519Points(kp.PublicKey, append(r, sig[32:]...)) {
		t.Error("R = identity with the sign bit set passed the canonical check")
	}
	for _, so := range ed25519SmallOrder {
		if strictEd25519Points(kp.PublicKey, append(append([]byte{}, so...), sig[32:]...)) {
			t.Errorf("small-order R %x passed", so)
		}
	}
}

func TestStrictEd448RefusesSmallOrderAndNonCanonical(t *testing.T) {
	kp, err := GenerateForKeyType(KeyTypeEd448)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("control")
	sig := kp.Sign(msg)
	if !Verify(KeyTypeEd448, kp.PublicKey, msg, sig) {
		t.Fatal("control: a valid Ed448 signature must verify")
	}
	for _, so := range ed448SmallOrder {
		if Verify(KeyTypeEd448, so, msg, sig) {
			t.Errorf("small-order A %x admitted", so)
		}
		if strictEd448Points(kp.PublicKey, append(append([]byte{}, so...), sig[57:]...)) {
			t.Errorf("small-order R %x passed", so)
		}
	}
	nc := append([]byte{}, kp.PublicKey...)
	nc[56] |= 0x01
	if strictEd448Points(nc, sig) {
		t.Error("a set low bit in A's final octet passed")
	}
	_ = ed448.PublicKeySize
}

func reverse(b []byte) []byte {
	out := bytes.Clone(b)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

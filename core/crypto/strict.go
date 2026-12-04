package crypto

import (
	"bytes"
	"encoding/hex"
	"math/big"
)

// Strict verification, core §7.3 (post-0.8.3.30 C DRAFT 3 item 7): RFC 8032
// with exactly these refusals, so two peers agree on every byte string —
// S ≥ L; a non-canonical encoding of A or R (y not below p, or x = 0 with the
// sign bit set); A or R of small order; the cofactorless equation failing.
//
// The library verifiers already refuse S ≥ L and check the cofactorless
// equation, and a non-canonical R can never match the canonical encoding the
// equation recomputes. They do NOT refuse a non-canonical A or a small-order
// A or R: crypto/ed25519 admits the identity point as A and R with S = 0
// (F181), and A encoded with y = p + 1. The checks below add exactly those.

var (
	ed25519P = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	ed448P   = func() *big.Int {
		p := new(big.Int).Lsh(big.NewInt(1), 448)
		p.Sub(p, new(big.Int).Lsh(big.NewInt(1), 224))
		return p.Sub(p, big.NewInt(1))
	}()
)

// ed25519SmallOrder is the canonical encoding of each of the eight points of
// the torsion subgroup, [i]T for a generator T of order 8. Derived, not
// copied: TestEd25519SmallOrderSetIsTheTorsionSubgroup recomputes it from the
// curve equation.
var ed25519SmallOrder = mustHexes(
	"0100000000000000000000000000000000000000000000000000000000000000",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	"0000000000000000000000000000000000000000000000000000000000000000",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
)

// ed448SmallOrder: Ed448's torsion subgroup has order 4 — (0, 1), (0, −1),
// (±1, 0). Canonical encodings: y = 1; y = p − 1; y = 0 with each sign.
var ed448SmallOrder = func() [][]byte {
	enc := func(y *big.Int, sign byte) []byte {
		b := leBytes(y, 57)
		b[56] |= sign << 7
		return b
	}
	pm1 := new(big.Int).Sub(ed448P, big.NewInt(1))
	return [][]byte{enc(big.NewInt(1), 0), enc(pm1, 0), enc(big.NewInt(0), 0), enc(big.NewInt(0), 1)}
}()

// strictEd25519Points reports whether A and R (the first half of sig) are
// canonical encodings of points that are not of small order.
func strictEd25519Points(publicKey, signature []byte) bool {
	if len(signature) != 64 {
		return false
	}
	for _, enc := range [][]byte{publicKey, signature[:32]} {
		if !canonicalEdwards(enc, 32, 255, ed25519P) || isListed(enc, ed25519SmallOrder) {
			return false
		}
	}
	return true
}

// strictEd448Points is strictEd25519Points for Ed448 (RFC 8032 §5.2.7).
func strictEd448Points(publicKey, signature []byte) bool {
	if len(signature) != Ed448SignatureLen {
		return false
	}
	for _, enc := range [][]byte{publicKey, signature[:57]} {
		// §5.2.3: the final octet's low seven bits are zero; only its top bit
		// (the sign of x) is used.
		if enc[56]&0x7f != 0 || !canonicalEdwards(enc, 57, 448, ed448P) || isListed(enc, ed448SmallOrder) {
			return false
		}
	}
	return true
}

// canonicalEdwards: the y in the low yBits bits of the little-endian encoding
// is below p, and x = 0 (y = ±1) does not carry a set sign bit.
func canonicalEdwards(enc []byte, n, yBits int, p *big.Int) bool {
	if len(enc) != n {
		return false
	}
	be := make([]byte, n)
	for i := range enc {
		be[n-1-i] = enc[i]
	}
	signBit := uint(8*n - 1)
	v := new(big.Int).SetBytes(be)
	sign := v.Bit(int(signBit))
	y := new(big.Int).SetBit(v, int(signBit), 0)
	if y.BitLen() > yBits || y.Cmp(p) >= 0 {
		return false
	}
	if sign == 1 {
		pm1 := new(big.Int).Sub(p, big.NewInt(1))
		if y.Cmp(big.NewInt(1)) == 0 || y.Cmp(pm1) == 0 {
			return false
		}
	}
	return true
}

func isListed(enc []byte, set [][]byte) bool {
	for _, s := range set {
		if bytes.Equal(enc, s) {
			return true
		}
	}
	return false
}

func leBytes(v *big.Int, n int) []byte {
	be := v.FillBytes(make([]byte, n))
	out := make([]byte, n)
	for i := range be {
		out[n-1-i] = be[i]
	}
	return out
}

func mustHexes(ss ...string) [][]byte {
	out := make([][]byte, len(ss))
	for i, s := range ss {
		b, err := hex.DecodeString(s)
		if err != nil {
			panic(err)
		}
		out[i] = b
	}
	return out
}

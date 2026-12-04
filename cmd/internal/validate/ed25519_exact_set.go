package validate

import (
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"math/big"

	"go.entitychurch.org/entity-core-go/core/crypto"
)

// Core §7.3's exact strict set (post-0.8.3.30 C DRAFT 7 item 7), built over a
// message the oracle chooses, so each case can be driven on the wire against a
// target the peer holds. keystone's known-answer corpus signs fixed messages
// and cannot be replayed at a peer; these are the same cases, constructed.
// Reference arithmetic on math/big: slow, dependency-free, and checked against
// crypto.Verify and crypto/ed25519 in ed25519_exact_set_test.go.

type edPoint struct{ x, y *big.Int }

var (
	edP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	edD = func() *big.Int {
		n := big.NewInt(-121665)
		n.Mul(n, new(big.Int).ModInverse(big.NewInt(121666), edP))
		return n.Mod(n, edP)
	}()
	edIdentity = edPoint{big.NewInt(0), big.NewInt(1)}
	edBase     = func() edPoint {
		y := new(big.Int).Mul(big.NewInt(4), new(big.Int).ModInverse(big.NewInt(5), edP))
		b, _ := edDecodeLoose(edLE(y.Mod(y, edP)))
		return b
	}()
	// edT8 is a point of order 8 (the torsion subgroup's generator).
	edT8 = func() edPoint {
		enc, _ := hex.DecodeString("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
		b, _ := edDecodeLoose(enc)
		return b
	}()
)

func edAddPts(a, b edPoint) edPoint {
	p := edP
	xx := new(big.Int).Mul(a.x, b.x)
	yy := new(big.Int).Mul(a.y, b.y)
	dxy := new(big.Int).Mod(new(big.Int).Mul(edD, new(big.Int).Mul(xx, yy)), p)
	nx := new(big.Int).Add(new(big.Int).Mul(a.x, b.y), new(big.Int).Mul(a.y, b.x))
	nx.Mul(nx, new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Add(big.NewInt(1), dxy), p), p))
	ny := new(big.Int).Add(yy, xx)
	ny.Mul(ny, new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Sub(big.NewInt(1), dxy), p), p))
	return edPoint{nx.Mod(nx, p), ny.Mod(ny, p)}
}

func edScalarMul(k *big.Int, a edPoint) edPoint {
	r := edIdentity
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = edAddPts(r, r)
		if k.Bit(i) == 1 {
			r = edAddPts(r, a)
		}
	}
	return r
}

func edLE(v *big.Int) []byte {
	be := v.FillBytes(make([]byte, 32))
	out := make([]byte, 32)
	for i := range be {
		out[31-i] = be[i]
	}
	return out
}

func edFromLE(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

func edEncodePt(a edPoint) []byte {
	b := edLE(a.y)
	b[31] |= byte(a.x.Bit(0)) << 7
	return b
}

// edDecodeLoose decodes y mod p, as a lenient library does; ok is false when
// no x satisfies the curve equation.
func edDecodeLoose(b []byte) (edPoint, bool) {
	enc := append([]byte(nil), b...)
	sign := enc[31] >> 7
	enc[31] &= 0x7f
	y := new(big.Int).Mod(edFromLE(enc), edP)
	y2 := new(big.Int).Mul(y, y)
	u := new(big.Int).Mod(new(big.Int).Sub(y2, big.NewInt(1)), edP)
	v := new(big.Int).Mod(new(big.Int).Add(new(big.Int).Mul(edD, y2), big.NewInt(1)), edP)
	x := new(big.Int).ModSqrt(new(big.Int).Mod(new(big.Int).Mul(u, new(big.Int).ModInverse(v, edP)), edP), edP)
	if x == nil {
		return edPoint{}, false
	}
	if x.Bit(0) != uint(sign) {
		x.Mod(x.Sub(edP, x), edP)
	}
	return edPoint{x, y}, true
}

// edChallenge is k = SHA-512(R || A || M) mod L (RFC 8032 §5.1.7).
func edChallenge(r, a, m []byte) *big.Int {
	h := sha512.New()
	h.Write(r)
	h.Write(a)
	h.Write(m)
	return new(big.Int).Mod(edFromLE(h.Sum(nil)), ed25519L)
}

// edSecret is the clamped secret scalar of an Ed25519 keypair (RFC 8032
// §5.1.5) — the oracle's own key, never a peer's.
func edSecret(kp crypto.Keypair) *big.Int {
	h := sha512.Sum512(kp.PrivateKey[:32])
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	return edFromLE(h[:32])
}

func edSig(r []byte, s *big.Int) []byte {
	return append(append([]byte(nil), r...), edLE(new(big.Int).Mod(s, ed25519L))...)
}

// exactSetCase is one Ed25519 (public key, signature) over the case's
// message, and the verdict §7.3 gives it.
type exactSetCase struct {
	name   string
	pub    []byte
	sig    []byte
	accept bool
}

// edNoPoint is the first canonical encoding (y below p, sign clear) that
// decodes to no point.
func edNoPoint() []byte {
	for y := int64(2); ; y++ {
		enc := edLE(big.NewInt(y))
		if _, ok := edDecodeLoose(enc); !ok {
			return enc
		}
	}
}

// exactSetCases builds every case in §7.3's set over msg: each refusal, the
// mixed-order accept, and the control. kp is a fresh Ed25519 key the oracle
// holds; the cases that need a keyholder use it.
func exactSetCases(kp crypto.Keypair, msg []byte) ([]exactSetCase, error) {
	if kp.KeyType != crypto.KeyTypeEd25519 {
		return nil, fmt.Errorf("exact set: want an Ed25519 key, got key_type 0x%02x", kp.KeyType)
	}
	a := edSecret(kp)
	pubA := kp.PublicKey
	ptA := edScalarMul(a, edBase)
	idEnc := edEncodePt(edIdentity)
	// The identity point with y = p + 1: a non-canonical encoding of a
	// small-order point, the only kind of non-canonical A that verifies.
	nonCanonID := edLE(new(big.Int).Add(edP, big.NewInt(1)))
	noPoint := edNoPoint()
	var nonce int64
	nextR := func() (*big.Int, edPoint) {
		nonce++
		r := new(big.Int).Mod(edFromLE(sha512Sum(append([]byte("exact-set"), edLE(big.NewInt(nonce))...))), ed25519L)
		return r, edScalarMul(r, edBase)
	}
	// keyed signs msg as S = r + k·a for the encoded key pub, with R built
	// by mkR from a fresh nonce's [r]B; want picks the k it needs.
	keyed := func(pub []byte, want func(k *big.Int) bool, mkR func(edPoint) edPoint) []byte {
		for i := 0; i < 256; i++ {
			r, R := nextR()
			Rp := mkR(R)
			rEnc := edEncodePt(Rp)
			k := edChallenge(rEnc, pub, msg)
			if !want(k) {
				continue
			}
			return edSig(rEnc, new(big.Int).Add(r, new(big.Int).Mul(k, a)))
		}
		return nil
	}
	anyK := func(*big.Int) bool { return true }
	mod8 := func(zero bool) func(*big.Int) bool {
		return func(k *big.Int) bool { return (new(big.Int).Mod(k, big.NewInt(8)).Sign() == 0) == zero }
	}
	same := func(R edPoint) edPoint { return R }

	var cases []exactSetCase
	add := func(name string, pub, sig []byte, accept bool) {
		cases = append(cases, exactSetCase{name, pub, sig, accept})
	}

	genuine := kp.Sign(msg)
	add("a signature valid under every rule (control)", pubA, genuine, true)
	add("S + L", pubA, ed25519AddL(genuine), false)
	add("the identity point as A and R, S = 0 (F181)", idEnc, edSig(idEnc, big.NewInt(0)), false)
	add("a non-canonical A (the identity point, y = p + 1)", nonCanonID, edSig(idEnc, big.NewInt(0)), false)
	add("an A that decodes to no point (F190)", noPoint, edSig(idEnc, big.NewInt(0)), false)

	// A small-order A of order 8, R = [r]B, with k ≡ 0 mod 8 so [k]A is the
	// identity and the cofactorless equation holds for S = r.
	t8 := edEncodePt(edT8)
	var smallA []byte
	for i := 0; i < 256 && smallA == nil; i++ {
		r, R := nextR()
		rEnc := edEncodePt(R)
		if new(big.Int).Mod(edChallenge(rEnc, t8, msg), big.NewInt(8)).Sign() == 0 {
			smallA = edSig(rEnc, r)
		}
	}
	add("a small-order A (order 8)", t8, smallA, false)

	// A small-order R with a genuine A: R = identity, S = k·a.
	kID := edChallenge(idEnc, pubA, msg)
	add("a small-order R (the identity point)", pubA, edSig(idEnc, new(big.Int).Mul(kID, a)), false)
	// A non-canonical R: the identity point encoded with y = p + 1.
	kNC := edChallenge(nonCanonID, pubA, msg)
	add("a non-canonical R (the identity point, y = p + 1)", pubA, edSig(nonCanonID, new(big.Int).Mul(kNC, a)), false)
	add("an R that decodes to no point (F190)", pubA, append(append([]byte(nil), noPoint...), genuine[32:]...), false)

	// A mixed-order R = [r]B + T8 verifies only cofactored.
	add("a mixed-order R that verifies only cofactored", pubA,
		keyed(pubA, anyK, func(R edPoint) edPoint { return edAddPts(R, edT8) }), false)

	// A mixed-order A' = A + T8: verifies cofactorless exactly when k ≡ 0
	// mod 8, because [k]A' = [k]A + [k]T8.
	mixedA := edEncodePt(edAddPts(ptA, edT8))
	add("a mixed-order A that verifies only cofactored (k not ≡ 0 mod 8)", mixedA, keyed(mixedA, mod8(false), same), false)
	add("a mixed-order A for which the cofactorless equation holds (k ≡ 0 mod 8)", mixedA, keyed(mixedA, mod8(true), same), true)

	for _, c := range cases {
		if c.sig == nil {
			return nil, fmt.Errorf("%w: exact set: could not build %q in 256 nonces", errOracleFixture, c.name)
		}
	}
	return cases, nil
}

func sha512Sum(b []byte) []byte {
	s := sha512.Sum512(b)
	return s[:]
}

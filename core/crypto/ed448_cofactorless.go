package crypto

import (
	"crypto/sha3"
	"math/big"
)

// ed448Cofactorless reports whether the cofactorless equation [S]B = R + [k]A
// holds for an Ed448 signature (pure Ed448, empty context; RFC 8032 §5.2.7
// step 3 without the factor 4), with k = SHAKE256(dom4(0, "") || R || A ||
// M, 114) mod L. It is the one refusal of core §7.3's exact set that no check
// in front of a library can supply: circl verifies the cofactored equation,
// so a signature whose R + [k]A misses [S]B by a torsion point verifies there
// (keystone's ed448-strict mixed_order_A_cofactored_only and mixed_order_R).
//
// Every input is public, so this is plain math/big and not constant-time. It
// is called after strictEd448Points, which has already refused a
// non-canonical or small-order A or R and S ≥ L is checked here; a decode
// failure is a refusal.
func ed448Cofactorless(publicKey, message, signature []byte) bool {
	if len(publicKey) != Ed448PublicKeyLen || len(signature) != Ed448SignatureLen {
		return false
	}
	a, ok := ed448Decode(publicKey)
	if !ok {
		return false
	}
	r, ok := ed448Decode(signature[:57])
	if !ok {
		return false
	}
	s := new(big.Int).SetBytes(leReverse(signature[57:]))
	if s.Cmp(ed448L) >= 0 {
		return false
	}
	h := sha3.NewSHAKE256()
	h.Write([]byte("SigEd448"))
	h.Write([]byte{0, 0}) // dom4: phflag 0, empty context
	h.Write(signature[:57])
	h.Write(publicKey)
	h.Write(message)
	digest := make([]byte, 114)
	h.Read(digest)
	k := new(big.Int).SetBytes(leReverse(digest))
	k.Mod(k, ed448L)

	lhs := ed448Mul(ed448Base, s)
	rhs := ed448Add(r, ed448Mul(a, k))
	return ed448Equal(lhs, rhs)
}

// ed448Point is a point in projective coordinates (X : Y : Z) on
// x² + y² = 1 + d·x²·y² over GF(p), p = 2⁴⁴⁸ − 2²²⁴ − 1, d = −39081.
type ed448Point struct{ x, y, z *big.Int }

var (
	ed448D = new(big.Int).Sub(ed448P, big.NewInt(39081))
	ed448L = func() *big.Int {
		l := new(big.Int).Lsh(big.NewInt(1), 446)
		c, _ := new(big.Int).SetString("13818066809895115352007386748515426880336692474882178609894547503885", 10)
		return l.Sub(l, c)
	}()
	ed448Base = func() ed448Point {
		x, _ := new(big.Int).SetString("224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710", 10)
		y, _ := new(big.Int).SetString("298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660", 10)
		return ed448Point{x, y, big.NewInt(1)}
	}()
)

func ed448Identity() ed448Point { return ed448Point{big.NewInt(0), big.NewInt(1), big.NewInt(1)} }

func fmod(v *big.Int) *big.Int { return v.Mod(v, ed448P) }

func fmul(a, b *big.Int) *big.Int { return fmod(new(big.Int).Mul(a, b)) }

// ed448Add is RFC 8032 §5.2.4's addition, complete on this curve.
func ed448Add(p, q ed448Point) ed448Point {
	a := fmul(p.z, q.z)
	b := fmul(a, a)
	c := fmul(p.x, q.x)
	d := fmul(p.y, q.y)
	e := fmul(fmul(ed448D, c), d)
	f := fmod(new(big.Int).Sub(b, e))
	g := fmod(new(big.Int).Add(b, e))
	h := fmul(fmod(new(big.Int).Add(p.x, p.y)), fmod(new(big.Int).Add(q.x, q.y)))
	x := fmul(fmul(a, f), fmod(new(big.Int).Sub(new(big.Int).Sub(h, c), d)))
	y := fmul(fmul(a, g), fmod(new(big.Int).Sub(d, c)))
	return ed448Point{x, y, fmul(f, g)}
}

func ed448Mul(p ed448Point, k *big.Int) ed448Point {
	acc := ed448Identity()
	for i := k.BitLen() - 1; i >= 0; i-- {
		acc = ed448Add(acc, acc)
		if k.Bit(i) == 1 {
			acc = ed448Add(acc, p)
		}
	}
	return acc
}

// ed448Equal compares projectively: X₁·Z₂ = X₂·Z₁ and Y₁·Z₂ = Y₂·Z₁.
func ed448Equal(p, q ed448Point) bool {
	return fmul(p.x, q.z).Cmp(fmul(q.x, p.z)) == 0 && fmul(p.y, q.z).Cmp(fmul(q.y, p.z)) == 0
}

// ed448Decode is RFC 8032 §5.2.3, refusing what it refuses: y ≥ p, no
// square root, and x = 0 with the sign bit set.
func ed448Decode(enc []byte) (ed448Point, bool) {
	if len(enc) != 57 || enc[56]&0x7f != 0 {
		return ed448Point{}, false
	}
	sign := enc[56] >> 7
	y := new(big.Int).SetBytes(leReverse(enc[:56]))
	if y.Cmp(ed448P) >= 0 {
		return ed448Point{}, false
	}
	// x² = (y² − 1) / (d·y² − 1)
	yy := fmul(y, y)
	u := fmod(new(big.Int).Sub(yy, big.NewInt(1)))
	v := fmod(new(big.Int).Sub(fmul(ed448D, yy), big.NewInt(1)))
	// x = u³·v·(u⁵·v³)^((p−3)/4)
	u2 := fmul(u, u)
	u3 := fmul(u2, u)
	u5 := fmul(u3, u2)
	v3 := fmul(fmul(v, v), v)
	exp := new(big.Int).Sub(ed448P, big.NewInt(3))
	exp.Rsh(exp, 2)
	x := fmul(fmul(u3, v), new(big.Int).Exp(fmul(u5, v3), exp, ed448P))
	if fmul(v, fmul(x, x)).Cmp(u) != 0 {
		return ed448Point{}, false
	}
	if x.BitLen() == 0 && sign == 1 {
		return ed448Point{}, false
	}
	if byte(x.Bit(0)) != sign {
		x.Sub(ed448P, x)
	}
	return ed448Point{x, y, big.NewInt(1)}, true
}

func leReverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

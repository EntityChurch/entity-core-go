package validate

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
)

// TestExactSetCasesAreTheCasesTheyName checks the oracle's own fixtures before
// any peer is scored against them: each case gets §7.3's verdict from go's
// strict verifier, and each refusal that a lenient library admits is admitted
// by crypto/ed25519 alone, so the case discriminates rather than being refused
// for some other reason.
func TestExactSetCasesAreTheCasesTheyName(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(edEncodePt(edScalarMul(edSecret(kp), edBase)), kp.PublicKey) {
		t.Fatal("[a]B is not the key's public key: the reference arithmetic is wrong")
	}
	msg := []byte("a target hash the peer holds")
	cases, err := exactSetCases(kp, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 12 {
		t.Fatalf("built %d cases, want 12", len(cases))
	}
	lenientAdmits := map[string]bool{
		"the identity point as A and R, S = 0 (F181)":                             true,
		"a non-canonical A (the identity point, y = p + 1)":                       true,
		"a small-order A (order 8)":                                               true,
		"a small-order R (the identity point)":                                    true,
		"a mixed-order A for which the cofactorless equation holds (k ≡ 0 mod 8)": true,
		"a signature valid under every rule (control)":                            true,
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := crypto.Verify(crypto.KeyTypeEd25519, c.pub, msg, c.sig); got != c.accept {
				t.Errorf("crypto.Verify = %v, §7.3 says %v", got, c.accept)
			}
			if lenientAdmits[c.name] && !ed25519.Verify(c.pub, msg, c.sig) {
				t.Error("crypto/ed25519 alone refuses this case: it does not exercise the check it names")
			}
		})
	}
}

//go:build holes

package identity

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/types"
)

// TestHoleA67_IdentityPublishAttestationByHash — EXTENSION-IDENTITY
// publish_attestation `attestation_hash` (A-67 DRAFT 2 §11 Amendment 1 item 3,
// "to be read at the build"; core -L L1-L3). Read and driven here: exposed.
//
// The hole, two roads, for a caller granted publish_attestation on
// system/identity/public/* only:
//  1. an attestation the peer holds and has bound nowhere is loaded by hash
//     and bound at its public path: the caller publishes bytes it never
//     supplied and could not read anywhere;
//  2. an attestation bound at its internal path answers 403 capability_denied
//     (the old-path check), where a hash not held answers 404
//     attestation_not_found: the refusal says the peer holds it.
//
// What the fix must make true: the attestation is admitted only if supplied in
// this request, or readable by the caller at its current binding (the op's
// anchor); otherwise the answer is a hash not held's, identical, and nothing
// is bound.
func TestHoleA67_IdentityPublishAttestationByHash(t *testing.T) {
	s := newIdentitySeat(t)
	const grant = "system/identity/public/*"
	publish := func(b byte, store, bindInternal bool) (uint, string) {
		a := agentCert(t, b)
		ent, _ := a.ToEntity()
		if store {
			s.h.cs.Put(ent)
		}
		if bindInternal {
			s.li.Set(internalCertPath(ent.ContentHash), ent.ContentHash)
		}
		pp, _ := types.IdentityPublishAttestationRequestData{AttestationHash: ent.ContentHash, NewMode: types.ModePublic}.ToEntity()
		st, code, _ := s.call(t, "publish_attestation", pp, grant)
		if store && !bindInternal {
			if _, bound := s.li.Get(publicCertPath(ent.ContentHash)); bound {
				t.Error("publish_attestation bound, at its public path, an attestation the caller never supplied and that was bound nowhere")
			}
		}
		return st, code
	}

	nhSt, nhCode := publish(0x70, false, false)
	if nhSt != 404 {
		t.Fatalf("rig: an attestation not held must be 404, got %d %q", nhSt, nhCode)
	}
	if st, code := publish(0x72, true, false); st != nhSt || code != nhCode {
		t.Errorf("held, bound nowhere: %d %q; not held: %d %q: they must be identical", st, code, nhSt, nhCode)
	}
	if st, code := publish(0x74, true, true); st != nhSt || code != nhCode {
		t.Errorf("held at an internal path the caller cannot read: %d %q; not held: %d %q: they must be identical", st, code, nhSt, nhCode)
	}
}

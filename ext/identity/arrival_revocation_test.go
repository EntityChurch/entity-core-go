package identity

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Repair set §7.4: phase 2a does not unbind a revocation. go alone unbound an
// identity-context revocation that did not verify on arrival, so one that
// arrived ahead of its revoker's chain was gone by the time the chain came,
// and its target stayed live. Kept bound, it counts toward nothing until it
// verifies (items 15, 18, 56).
//
// Q's revocation of Q's controller cert for h arrives first, when the reader
// holds neither Q nor an entry for h, so it cannot verify. Q and Q's publish
// signed by h arrive next, then the cert: the cert is refused, because the
// revocation now verifies and answers to the entry's quorum. Control: a
// revocation signed by a key outside Q never verifies — it stays bound, and
// the cert arriving after it is kept. Red with the revocation arm removed
// from refuseArrival (the revocation is unbound, the cert is kept).
func TestArrival_ARevocationAheadOfItsChainStaysBound(t *testing.T) {
	type bind = struct {
		path string
		h    hash.Hash
	}
	for _, outsider := range []bool{false, true} {
		s, li := newHookedContactSeat(t)
		a, hk, stranger := s.k(0x61), s.k(0x62), s.k(0x63)
		handle := hk.id.ContentHash
		qEnt, _ := types.QuorumData{Signers: []hash.Hash{a.id.ContentHash}, Threshold: 1}.ToEntity()
		q := qEnt.ContentHash
		cert := s.put(makeIdentityCert(q, handle, types.FunctionController, types.ModePublic))
		s.sign(a.kp, a.id, cert)
		rev := s.put(revocationOf(q, cert))
		if outsider {
			s.sign(stranger.kp, stranger.id, rev)
		} else {
			s.sign(a.kp, a.id, rev)
		}

		li.AddNamedSyncHook("identity/process-attestation", s.h.OnTreeChange)
		mergeInOrder(t, s, true, []bind{{publicCertPath(rev), rev}})
		if got, ok := li.Get(publicCertPath(rev)); !ok || got != rev {
			t.Fatalf("outsider=%v: a revocation that cannot verify yet was unbound on arrival", outsider)
		}

		// The chain: Q, then Q's publish signed by h, which seeds the entry.
		s.cs.Put(qEnt)
		s.li.Set("system/quorum/"+hexHash(q), q)
		pub := s.publish(q, []key{a}, nil, handle, a, hk)
		s.h.seedContactsCache(q)
		if s.cached(handle) != pub {
			t.Fatalf("outsider=%v: fixture: Q's publish signed by h did not seed the entry for h", outsider)
		}
		mergeInOrder(t, s, true, []bind{{publicCertPath(cert), cert}})

		_, certBound := li.Get(publicCertPath(cert))
		if got, ok := li.Get(publicCertPath(rev)); !ok || got != rev {
			t.Errorf("outsider=%v: the revocation was unbound once its chain arrived", outsider)
		}
		if !outsider && certBound {
			t.Error("Q's revocation, which verifies once Q and the entry for h arrive, did not end the cert: it was lost before its chain arrived")
		}
		if outsider && !certBound {
			t.Error("control: a revocation signed outside Q ended the cert")
		}
	}
}

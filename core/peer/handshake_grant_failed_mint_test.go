package peer

import (
	"errors"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// arch ROUTING-2026-11-29-h at the dialing half: §4.2's "in the same step"
// holds at both ends, so a dialer grant whose record, signature keep, slot or
// revocation write fails leaves this peer as it was before the mint.

type failingSetIndex struct {
	store.LocationIndex
	match string
	hits  int
}

func (f *failingSetIndex) Set(path string, h hash.Hash) error {
	if strings.Contains(path, f.match) {
		f.hits++
		return errors.New("injected store fault")
	}
	return f.LocationIndex.Set(path, h)
}

func TestFailedDialerGrant_LeavesTheStateBeforeIt(t *testing.T) {
	for _, match := range []string{"/system/signature/", "/" + types.TypePeerSession + "/", capability.RevocationsRoot + "/"} {
		t.Run(match, func(t *testing.T) {
			p := startPeer(t, WithSession(true))
			remoteKP, _ := crypto.Generate()
			remoteID, _ := remoteKP.IdentityEntity()
			rid := remoteID.ContentHash
			format := hash.AlgorithmSHA256
			wide := append(protocol.DefaultConnectionGrants(), types.GrantEntry{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{"app/*"}},
				Operations: types.CapabilityScope{Include: []string{"get", "put"}},
			})
			_, t1, err := p.handshakeGrantFor(remoteKP.PeerID(), rid, wide, nil, format)
			if err != nil {
				t.Fatal(err)
			}
			records := 0
			for _, e := range p.LocationIndex().List("") {
				if capability.IsIssuancePath(e.Path) {
					records++
				}
			}

			real := p.locationIndex
			fi := &failingSetIndex{LocationIndex: real, match: match}
			p.locationIndex = fi
			_, _, err = p.handshakeGrantFor(remoteKP.PeerID(), rid, protocol.DefaultConnectionGrants(), nil, format)
			p.locationIndex = real
			if err == nil || fi.hits == 0 {
				t.Fatalf("setup: the fault never failed the mint (err=%v, hits=%d)", err, fi.hits)
			}

			after := 0
			for _, e := range p.LocationIndex().List("") {
				if capability.IsIssuancePath(e.Path) {
					after++
				}
			}
			if after != records {
				t.Errorf("a failed dialer grant left %d issuance record(s) bound: an orphaned record is a second live token (-29-h)", after-records)
			}
			if p.LocationIndex().Has(capability.RevocationPathFor(t1.ContentHash)) {
				t.Error("a failed dialer grant revoked the token it would have replaced (-29-h)")
			}
			id, _ := p.keypair.IdentityEntity()
			_, _, prev, _ := protocol.ReusableHandshakeToken(p.Store(), p.LocationIndex(), p.PeerID(), id, rid, wide, nil, format, capability.FreshnessNow())
			if prev.ContentHash != t1.ContentHash {
				t.Error("after a failed dialer grant the slot must still name the earlier token")
			}
		})
	}
}

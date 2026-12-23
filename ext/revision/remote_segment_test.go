package revision

// The remote pointer's segment (FOLLOWING DRAFT 2 §11.3; arch -10-r G-10r-3):
// the responder's peer id, verbatim, and nothing else. fetch, pull and push
// refuse any other remote 400 before anything is dialed or bound. go's push
// bound remotes/{remote} for any string until 2026-12-10, and fetch and pull
// took a spelling that decodes but is not canonical, which no responder can
// prove, and answered it as an unreachable remote.

import (
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/mr-tron/base58"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/types"
)

func TestRemoteSegment_OnlyACanonicalPeerIDNamesARemote(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	// The SHA-256 spelling of an Ed25519 key, removed in 0.8.3.21: built
	// inline, as no mint path makes it (core/crypto's fixture does the same).
	sum := sha256.Sum256(kp.PublicKey)
	second := crypto.PeerID(base58.Encode(append([]byte{crypto.KeyTypeEd25519, crypto.HashTypeSHA256}, sum[:]...)))
	if !crypto.DecodesAsPeerID(second) || crypto.IsCanonicalPeerID(second) {
		t.Fatal("fixture: the SHA-256 spelling of an Ed25519 key should decode and not be canonical")
	}
	for _, remote := range []string{"../../x/head", "origin", string(second)} {
		for _, op := range []string{"fetch", "pull", "push"} {
			p := newRevPair(t)
			storeEntity(t, p.local, "data/a", "test/document", map[string]string{"k": "1"})
			commitPrefix(t, p.h, p.local, "data/")
			var params any
			switch op {
			case "fetch":
				params = types.RevisionFetchParamsData{Prefix: "data/", Remote: remote}
			case "pull":
				params = types.RevisionPullParamsData{Prefix: "data/", Remote: remote}
			case "push":
				params = types.RevisionPushParamsData{Prefix: "data/", Remote: remote}
			}
			resp := p.do(t, p.h, p.local, op, params)
			if resp.Status != 400 || errCode(t, resp) != "invalid_params" {
				t.Errorf("%s remote=%q: %d %s, want 400 invalid_params", op, remote, resp.Status, errCode(t, resp))
			}
			for _, e := range p.local.LocationIndex.List("") {
				if strings.Contains(e.Path, "/remotes/") {
					t.Errorf("%s remote=%q bound %s", op, remote, e.Path)
				}
			}
		}
	}
	// Control: push to a canonical id passes the name check and reaches
	// R-8's answer (501: go's push cannot send, and binds no pointer), so the
	// 400s above are the name's.
	p := newRevPair(t)
	storeEntity(t, p.local, "data/a", "test/document", map[string]string{"k": "1"})
	commitPrefix(t, p.h, p.local, "data/")
	if resp := p.do(t, p.h, p.local, "push", types.RevisionPushParamsData{Prefix: "data/", Remote: testRemote}); resp.Status != 501 {
		t.Fatalf("control: push to a canonical id answered %d %s, want R-8's 501", resp.Status, errCode(t, resp))
	}
}

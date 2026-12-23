package revision

import "go.entitychurch.org/entity-core-go/core/crypto"

// testRemote is a canonical peer-id, for rows that name a remote and never
// dial it. A remote is a peer-id, verbatim, and nothing else (FOLLOWING
// DRAFT 2 §11.3): the git-style "origin" these rows used is refused.
var testRemote = func() string {
	kp, err := crypto.Generate()
	if err != nil {
		panic(err)
	}
	pid, err := crypto.PeerIDFromPublicKey(kp.PublicKey, crypto.KeyTypeEd25519)
	if err != nil {
		panic(err)
	}
	return string(pid)
}()

package validate

import (
	"fmt"
	"path/filepath"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
)

// TestChainPassRowsAgainstThisTree drives CHAIN-PASS-2, CHAIN-PASS-3 and -C
// Am. 5 row 60 against a peer built from this tree; each must PASS.
func TestChainPassRowsAgainstThisTree(t *testing.T) {
	p, _, client, _ := post084PeerP(t)
	dir := t.TempDir()
	if err := crypto.SaveIdentityToDir(dir, "peer", p.Keypair()); err != nil {
		t.Fatal(err)
	}
	t.Setenv(peerKeyEnv, filepath.Join(dir, "peer"))
	uri := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())
	for name, probe := range map[string]func() CheckOutcome{
		rowChainPass2:         func() CheckOutcome { return probeChainPass2(client) },
		rowChainPass3:         func() CheckOutcome { return probeChainPass3(client) },
		rowTimePass1:          func() CheckOutcome { return probeTemporalPass1(client, uri) },
		rowKeyTypeAuthor:      func() CheckOutcome { return probeKeyTypeAuthor(client) },
		rowKeyTypeGranter:     func() CheckOutcome { return probeKeyTypeGranter(client) },
		rowKeyTypeMulti:       func() CheckOutcome { return probeKeyTypeMulti(client) },
		rowKeyTypeAuthorNone:  func() CheckOutcome { return probeKeyTypeAuthorNamesNone(client) },
		rowKeyTypeGranterNone: func() CheckOutcome { return probeKeyTypeGranterNamesNone(client) },
		rowRespIdent:          func() CheckOutcome { return probeRespIdent(client) },
		rowRespIdent2:         func() CheckOutcome { return probeRespIdent2(client) },
	} {
		if o := probe(); o.Severity() != Pass {
			t.Errorf("%s: %s", name, o.message)
		}
	}
}

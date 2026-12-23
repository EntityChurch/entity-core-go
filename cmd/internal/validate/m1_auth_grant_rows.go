package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowAuthGrant1 = "authenticate_grant_carries_what_verifies_it"

	authGrant1Ref = "ENTITY-CORE-PROTOCOL §4.4 as core PROPOSAL-POST-0.8.4-M DRAFT 1 M1 and §6 row AUTH-GRANT-1 state it — a serving peer under test dials the harness; its authenticate carries grant, and included holds the token, the initiator's system/peer and a signature over the token by it that verifies. Control: the harness presents that grant back in a request to the peer → admitted per its scope"
)

// probeAuthGrant1 is -M M1's AUTH-GRANT-1. The dialer-grant row above asks
// that a grant is sent; this asks that the authenticate carries what verifies
// it, judged from that envelope's included alone (the harness adds only its
// own identity, the grantee's, which M1 does not require the dialer to
// carry). RENEW-DIALER-1 is held: rust and py answer an empty assembly's renew
// differently (A-M1-1, go -09-f §4).
func probeAuthGrant1(ctx context.Context, client *PeerClient) CheckOutcome {
	if !client.GrantsAllow("system/peer/transport/*") {
		return SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
	}
	kp, pattern, err := pIdentity()
	if err != nil {
		return FailCheck("generate the harness identity: " + err.Error())
	}
	if err := pConfigure(ctx, client, pattern, pWideGrants(), nil); err != nil {
		return FailCheck("configure the entry for the harness peer: " + err.Error())
	}
	g, err := startGrantCatcher(kp)
	if err != nil {
		return FailCheck(err.Error())
	}
	defer g.close()
	if err := dialHarness(ctx, client, g, 1); err != nil {
		if err != errNoDial {
			return FailCheck(err.Error())
		}
		return g.noDial("for AUTH-GRANT-1")
	}
	tok := g.delivered()[0]
	target := string(client.RemotePeerID())

	var initiator entity.Entity
	for _, e := range tok.included {
		if e.Type == types.TypePeer && derivesToPeer(e, target) {
			initiator = e
			break
		}
	}
	if initiator.Type == "" {
		return FailCheck("the authenticate's included holds no system/peer deriving to the dialing peer " + target + " (M1: the initiator's system/peer)")
	}
	signed := false
	for _, e := range tok.included {
		if e.Type == types.TypeSignature && capability.IsSignatureBy(e, initiator, tok.cap.ContentHash) {
			signed = true
			break
		}
	}
	if !signed {
		return FailCheck(fmt.Sprintf("the authenticate's included holds no signature over the grant's token %s by the initiator that verifies (M1)", tok.cap.ContentHash))
	}

	z, err := connectAsKeypair(ctx, client.addr, kp)
	if err != nil {
		return FailCheck("control: authenticate as the grantee: " + err.Error())
	}
	defer z.Close()
	st, code, out := useUnder(ctx, z, serverTreeURI(z), pProbePath, tok.cap, entity.Entity{}, tok.included)
	if out != nil {
		return *out
	}
	if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("control: the delivered grant presented back for tree get on %s answered %d %q; its entry grants tree get", pProbePath, st, code))
	}
	return PassCheck("the dialer's authenticate carried the token, its system/peer and a signature by it that verifies; the grant presented back was admitted")
}

// derivesToPeer reports whether the system/peer e derives to pid (§7.4).
func derivesToPeer(e entity.Entity, pid string) bool {
	pd, err := types.PeerDataFromEntity(e)
	if err != nil {
		return false
	}
	kt, ok := pd.KeyTypeByte()
	if !ok {
		return false
	}
	got, err := crypto.PeerIDFromPublicKey(pd.PublicKey, kt)
	return err == nil && string(got) == pid
}

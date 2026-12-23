package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// rowAmbientSendCarriesTheDeliveredGrant — core -C Amendment 9 row 68, at the
// sender: "ambient" names the sender's gate, not the wire. An ambient
// sub-dispatch is an authored EXECUTE and carries a `capability`, one this
// peer holds from its target: normally the grant the target delivered at the
// handshake (§1.4 PD-2, §3.2, §4.4).
//
// The receiving half is checked elsewhere (a target refuses an authored
// request with no capability). This is the sending half, and it needs a send
// that passes the sender's own gate with no credential presented. The §7a.1
// scaffold cannot give one: dispatch-outbound's grant is narrow and names no
// peers, so its ambient arm is refused at the sender before anything is sent
// (dispatch_outbound_ambient_refused). REVISION's pull can: its grant reaches
// every peer for `fetch`, and pull presents nothing. So the validator is the
// remote of a pull, reached back over the session it opened:
//
//	a fresh identity opens a session and delivers a grant in authenticate;
//	asked to pull from that identity, the target sends `fetch` back over it,
//	carrying `capability` = the delivered token, with the token, its
//	granter and the granter's signature in `included`            → PASS
//	no capability, or another one, or the chain not carried        → FAIL
//
// The control is a second fresh identity whose authenticate delivers no
// grant. The target then holds nothing from it, so no conformant request can
// be sent: nothing arrives → PASS; a `fetch` that arrives with no capability,
// or with one this identity never granted (the token the target minted for
// it, sent back), → FAIL.
//
// A target whose pull never reaches the remote on this road is not measured,
// a WARN, as pull_admits_every_reachable_version reads it.
const rowAmbientSendCarriesTheDeliveredGrant = "an_ambient_send_carries_the_grant_its_target_delivered"

const ambientSendCarriesTheDeliveredGrantDeclaration = "ENTITY-CORE-PROTOCOL §1.4 PD-2, §3.2, §4.4, as ruled in core proposal POST-0.8.4-C, its row 68, at the sender: an ambient sub-dispatch carries a capability this peer holds from its target, normally the grant the target delivered at the handshake. Driven through EXTENSION-REVISION pull, whose fetch reaches the remote with no credential presented: the validator delivers a grant in authenticate, and the fetch the target sends back over that session carries the delivered token, with the token, its granter and its signature in included. Control: on a session whose authenticate delivered no grant the target holds no capability from the validator, and no fetch arrives carrying one, or carrying none. Not measured where the pull does not reach the validator on that session"

// grantArm is one pull from a fresh identity: what the pull answered, and
// the fetch requests the identity received back on its session.
type grantArm struct {
	status    uint
	code      string
	delivered entity.Entity // the token its authenticate delivered; zero if none
	identity  entity.Entity
	minted    hash.Hash // the token the target minted for this identity
	fetches   []entity.Envelope
}

// pullFromAFreshIdentity opens a session as a new identity, delivering a
// grant in authenticate or not, and asks the target, under a capability the
// run's client delegates to that identity, to pull a fresh prefix from it.
// The identity plays the remote: its fetch answers an empty prefix.
func pullFromAFreshIdentity(ctx context.Context, client *PeerClient, deliverGrant bool) (grantArm, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return grantArm{}, err
	}
	fresh, err := NewPeerClientWithKeypair(client.Addr(), kp)
	if err != nil {
		return grantArm{}, err
	}
	defer fresh.Close()
	fresh.noSessionGrant = !deliverGrant
	hctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := fresh.Connect(hctx); err != nil {
		return grantArm{}, fmt.Errorf("open the session: %w", err)
	}
	for _, ch := range fresh.PerformHandshake(hctx) {
		if ch.Severity == Fail {
			return grantArm{}, fmt.Errorf("handshake: %s", ch.Message)
		}
	}
	arm := grantArm{delivered: fresh.sessionGrant, identity: fresh.identityEntity, minted: fresh.capEntity.ContentHash}
	if deliverGrant == arm.delivered.ContentHash.IsZero() {
		return grantArm{}, fmt.Errorf("the session delivered a grant: %v, want %v", !arm.delivered.ContentHash.IsZero(), deliverGrant)
	}

	pfx := revisionTestPrefix("grant68")
	abs := "/" + string(client.RemotePeerID()) + "/" + pfx
	grants := []types.GrantEntry{
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
			Resources:  types.CapabilityScope{Include: []string{abs, abs + "*"}},
			Operations: types.CapabilityScope{Include: []string{"pull", "fetch", "fetch-entities"}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{abs, abs + "*"}},
			Operations: types.CapabilityScope{Include: []string{"get", "put"}},
		},
	}
	exp, err := client.ConnectionCapExpiresAt()
	if err != nil {
		return grantArm{}, err
	}
	dc, dsig, err := client.CreateChainedCapGrantedTo(client.capEntity, grants, fresh.identityEntity.ContentHash, exp)
	if err != nil {
		return grantArm{}, fmt.Errorf("delegate pull to the identity: %w", err)
	}
	extras := map[hash.Hash]entity.Entity{
		client.capEntity.ContentHash:      client.capEntity,
		client.identityEntity.ContentHash: client.identityEntity,
	}
	for h, e := range client.authenticateIncluded {
		extras[h] = e
	}

	remote := &scriptedRevisionRemote{}
	fresh.revisionRemote = remote
	params, err := types.RevisionPullParamsData{Prefix: pfx, Remote: fresh.identityPeerIDString()}.ToEntity()
	if err != nil {
		return grantArm{}, err
	}
	pctx, pcancel := context.WithTimeout(ctx, 30*time.Second)
	defer pcancel()
	env, _, err := fresh.SendExecuteWithCap(pctx, fmt.Sprintf("entity://%s/system/revision", client.RemotePeerID()), "pull",
		params, &types.ResourceTarget{Targets: []string{pfx}}, dc, dsig, extras)
	if err != nil {
		return grantArm{}, fmt.Errorf("pull: %w", err)
	}
	st, code, _, err := extractStatusAndCode(env)
	if err != nil {
		return grantArm{}, fmt.Errorf("pull answer: %w", err)
	}
	arm.status, arm.code = st, code
	for _, e := range remote.Received() {
		if ed, err := types.ExecuteDataFromEntity(e.Root); err == nil && ed.Operation == "fetch" {
			arm.fetches = append(arm.fetches, e)
		}
	}
	return arm, nil
}

// carriesTheDeliveredGrant reports what is wrong with a fetch that should
// carry the delivered token and its chain, or "" when nothing is.
func carriesTheDeliveredGrant(fetch entity.Envelope, arm grantArm) string {
	ed, err := types.ExecuteDataFromEntity(fetch.Root)
	if err != nil {
		return "the fetch does not decode: " + err.Error()
	}
	tok := arm.delivered.ContentHash
	switch {
	case ed.Capability.IsZero():
		return "the fetch carries no capability"
	case ed.Capability == arm.minted:
		return fmt.Sprintf("the fetch carries %s, the token the target minted for the validator, not the one the validator delivered (%s)", ed.Capability, tok)
	case ed.Capability != tok:
		return fmt.Sprintf("the fetch carries %s, not the token the validator delivered (%s)", ed.Capability, tok)
	}
	var missing []string
	if !carries(fetch.Included, tok) {
		missing = append(missing, "the token")
	}
	if !carries(fetch.Included, arm.identity.ContentHash) {
		missing = append(missing, "its granter")
	}
	signed := false
	for _, e := range fetch.Included {
		if e.Type != types.TypeSignature {
			continue
		}
		if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == tok && sd.Signer == arm.identity.ContentHash {
			signed = true
		}
	}
	if !signed {
		missing = append(missing, "the granter's signature")
	}
	if len(missing) > 0 {
		return fmt.Sprintf("the fetch carries the delivered token as its capability, and included lacks %v", missing)
	}
	return ""
}

// carries reports whether included holds an entity that hashes to h, by the
// hash recomputed here, never the map key the sender chose.
func carries(included map[hash.Hash]entity.Entity, h hash.Hash) bool {
	for _, e := range included {
		if e.Validate() == nil && e.ContentHash == h {
			return true
		}
	}
	return false
}

func ambientSendCarriesTheDeliveredGrant(ctx context.Context, client *PeerClient) CheckOutcome {
	held, err := pullFromAFreshIdentity(ctx, client, true)
	if err != nil {
		return FailCheck("with a grant delivered: " + err.Error())
	}
	if len(held.fetches) == 0 {
		return WarnCheck(fmt.Sprintf("row 68 NOT MEASURED: with a grant delivered in authenticate, the pull answered %d %q and sent no fetch back over the session, so nothing here says what an ambient send carries", held.status, held.code))
	}
	for i, f := range held.fetches {
		if why := carriesTheDeliveredGrant(f, held); why != "" {
			return FailCheck(fmt.Sprintf("row 68 FAIL: with a grant delivered in authenticate, fetch %d of %d: %s. An ambient send carries a capability this peer holds from its target, normally the grant delivered at the handshake (§1.4 PD-2, §4.4)", i+1, len(held.fetches), why))
		}
	}

	none, err := pullFromAFreshIdentity(ctx, client, false)
	if err != nil {
		return FailCheck("control, with no grant delivered: " + err.Error())
	}
	if len(none.fetches) > 0 {
		ed, _ := types.ExecuteDataFromEntity(none.fetches[0].Root)
		carried := "no capability"
		switch {
		case ed.Capability == none.minted:
			carried = fmt.Sprintf("%s, the token the target minted for the validator", ed.Capability)
		case !ed.Capability.IsZero():
			carried = fmt.Sprintf("%s, which the validator never granted", ed.Capability)
		}
		return FailCheck(fmt.Sprintf("row 68 FAIL: with no grant delivered the target holds no capability from the validator, and it sent %d fetch back over the session carrying %s; an authored request carries a capability the sender holds from its target, so none could be sent (the pull answered %d %q)", len(none.fetches), carried, none.status, none.code))
	}
	return PassCheck(fmt.Sprintf("with a grant delivered, %d fetch came back carrying the delivered token with its granter and signature (the pull answered %d %q); with none delivered, nothing was sent (the pull answered %d %q)", len(held.fetches), held.status, held.code, none.status, none.code))
}

package validate

// Core post-0.8.3.25 revision 9 rows (K-23, K-27): every revocation record
// lives as long as what it cancels, a record is bound only when its lifetime
// is known here, a revocation is never refused for want of a budget, and every
// capability the handshake mints expires. Revisions 4 to 8's quota, its 429,
// `charged_to` and the chosen set are withdrawn; the rows that asserted them
// are replaced here.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// treeGetHashClient reads the hash bound at path: ok=false on 404.
func treeGetHashClient(ctx context.Context, c *PeerClient, path string) (hash.Hash, bool, error) {
	ent, _, err := c.TreeGet(ctx, path)
	if err != nil {
		if contains404(err.Error()) {
			return hash.Hash{}, false, nil
		}
		return hash.Hash{}, false, err
	}
	return ent.ContentHash, true, nil
}

func markerPath(tok hash.Hash) string {
	return "system/capability/revocations/" + hex.EncodeToString(tok.Bytes())
}

// boundMarker requires a revoke response to be 200 with a bound
// system/capability/revocation for tok, and returns it.
func boundMarker(resp entity.Envelope, tok hash.Hash, what string) (types.CapabilityRevocationData, hash.Hash, error) {
	if st, code, _, _ := extractStatusAndCode(resp); st != 200 {
		return types.CapabilityRevocationData{}, hash.Hash{}, fmt.Errorf("%s answered %d/%q, want 200", what, st, code)
	}
	res, rec, err := decodeRevokeResult(resp)
	if err != nil {
		return types.CapabilityRevocationData{}, hash.Hash{}, err
	}
	if res.Record.IsZero() || res.Path == "" {
		return types.CapabilityRevocationData{}, hash.Hash{}, fmt.Errorf("%s: revoke-result {path %q, record %v}; a 200 always names the bound record (rev 10 S-7)", what, res.Path, res.Record)
	}
	var m types.CapabilityRevocationData
	if rec.Type != types.TypeCapRevocation || ecf.Decode(rec.Data, &m) != nil || m.Token != tok {
		return types.CapabilityRevocationData{}, hash.Hash{}, fmt.Errorf("%s: revoke-result's record is a %q, not the marker for the revoked token", what, rec.Type)
	}
	return m, res.Record, nil
}

func fmtExp(p *uint64) string {
	if p == nil {
		return "absent"
	}
	return fmt.Sprintf("%d", *p)
}

// probeCaseBMarkerLifetime: in a valid chain the leaf's expiry is the
// chain's earliest (attenuation), so only a WIDENED link tells "the chain's
// earliest" from "the target's own": link 1 outlives link 0. Case (b) checks
// signature and root, not attenuation (rev 5), so it revokes the widened link,
// and the marker's expires_at must be link 0's. A peer that copies the
// target's own expiry fails.
func probeCaseBMarkerLifetime(ctx context.Context, client *PeerClient) CheckOutcome {
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	now := uint64(time.Now().UnixMilli())
	early, late := now+4*60_000, now+8*60_000
	caps := validChainCaps(nil, 2)
	caps[0].expiresAt, caps[1].expiresAt = &early, &late
	chain, err := mintSelfChain(x, caps)
	if err != nil {
		return FailCheck("mint chain: " + err.Error())
	}
	want := early
	if root, err := types.CapabilityTokenDataFromEntity(x.CapEntity()); err == nil && root.ExpiresAt != nil && *root.ExpiresAt < want {
		want = *root.ExpiresAt
	}
	resp, err := caseBRevoke(x, chain, 1)
	if err != nil {
		return FailCheck("send revoke: " + err.Error())
	}
	m, _, err := boundMarker(resp, chain.links[1], "the case-(b) revoke of a link that outlives its parent")
	if err != nil {
		return FailCheck(err.Error())
	}
	if m.ExpiresAt == nil || *m.ExpiresAt != want {
		return FailCheck(fmt.Sprintf("the marker's expires_at is %s; the chain's earliest is %d (link 0), the target's own is %d — a marker lives as long as its chain, which dies with its first link (rev 9 S-7)", fmtExp(m.ExpiresAt), want, late))
	}
	return PassCheck(fmt.Sprintf("bound; expires_at %d is the chain's earliest, not the widened target's %d", want, late))
}

func probeCaseBRepeat(ctx context.Context, client *PeerClient) CheckOutcome {
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	chain, err := mintSelfChain(x, validChainCaps(nil, 2))
	if err != nil {
		return FailCheck("mint chain: " + err.Error())
	}
	var first hash.Hash
	for i := 0; i < 2; i++ {
		resp, err := caseBRevoke(x, chain, 1)
		if err != nil {
			return FailCheck("send revoke: " + err.Error())
		}
		_, rec, err := boundMarker(resp, chain.links[1], fmt.Sprintf("case-(b) revoke %d", i+1))
		if err != nil {
			return FailCheck(err.Error())
		}
		if i == 0 {
			first = rec
		} else if rec != first {
			return FailCheck("a repeat revoke answered a different record; the record is never overwritten, so a repeat answers the bound one")
		}
	}
	return PassCheck("a bound marker; the repeat answered the same record")
}

// revokerClient connects a fresh identity whose exact-match policy entry
// grants tree:get and system/capability:revoke — a holder whose own
// handshake token covers revoke, which the floor does not.
func revokerClient(ctx context.Context, client *PeerClient) (*PeerClient, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, err
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return nil, err
	}
	pattern := hex.EncodeToString(id.ContentHash.Bytes())
	grants := []types.GrantEntry{
		{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}},
		{Handlers: types.CapabilityScope{Include: []string{"system/capability"}}, Resources: types.CapabilityScope{Include: []string{"*", "/*/*"}}, Operations: types.CapabilityScope{Include: []string{"revoke"}}},
	}
	params, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: grants, Notes: "validate-peer rev 9 K-23 case (a)"}.ToEntity()
	if err != nil {
		return nil, err
	}
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/capability", client.remotePeerID), "configure", params,
		&types.ResourceTarget{Targets: []string{"system/capability/policy/" + pattern}})
	if err != nil {
		return nil, err
	}
	if st := rdStatus(env); st != 200 {
		return nil, fmt.Errorf("configure of a policy entry for the revoker answered %d", st)
	}
	return connectAsKeypair(ctx, client.addr, kp)
}

// revokeCaseA sends a case-(a) revoke of tok under c's own token, presenting
// chain (the target's links and their signatures) in included when non-nil.
func revokeCaseA(ctx context.Context, c *PeerClient, tok hash.Hash, chain map[hash.Hash]entity.Entity) (entity.Envelope, error) {
	params, err := (types.CapabilityRevokeRequestData{Token: tok, Reason: "validate-peer rev 10"}).ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	uri := fmt.Sprintf("entity://%s/system/capability", c.RemotePeerID())
	if chain != nil {
		env, _, err := c.SendExecuteWithIncluded(ctx, uri, "revoke", params, nil, chain)
		return env, err
	}
	env, _, err := c.SendExecute(ctx, uri, "revoke", params, nil)
	return env, err
}

func probeCaseAOwnHandshakeToken(ctx context.Context, client *PeerClient) CheckOutcome {
	z, err := revokerClient(ctx, client)
	if err != nil {
		return FailCheck("could not set up a holder whose token covers revoke, so the row cannot run: " + err.Error())
	}
	defer z.Close()
	tokEnt := z.CapEntity()
	tok, err := types.CapabilityTokenDataFromEntity(tokEnt)
	if err != nil {
		return FailCheck("decode the holder's handshake token: " + err.Error())
	}
	if _, _, err := z.TreeGet(ctx, "system/type/system/peer"); err != nil {
		return FailCheck("positive control: the holder's tree:get before its revoke failed, so the row cannot discriminate: " + err.Error())
	}
	resp, err := revokeCaseA(ctx, z, tokEnt.ContentHash, nil)
	if err != nil {
		return FailCheck("send revoke: " + err.Error())
	}
	m, _, err := boundMarker(resp, tokEnt.ContentHash, "the holder's case-(a) revoke of its own handshake token")
	if err != nil {
		return FailCheck(err.Error())
	}
	if fmtExp(m.ExpiresAt) != fmtExp(tok.ExpiresAt) {
		return FailCheck(fmt.Sprintf("the marker's expires_at is %s, the token's is %s; they must be equal (rev 9 S-7)", fmtExp(m.ExpiresAt), fmtExp(tok.ExpiresAt)))
	}
	if _, _, err := z.TreeGet(ctx, "system/type/system/peer"); err == nil {
		return FailCheck("the holder's revoked handshake token still authorized a tree:get")
	}
	if err := z.Reconnect(ctx); err != nil {
		return FailCheck("after revoking its own token, the holder could not handshake again: " + err.Error())
	}
	if z.CapEntity().ContentHash == tokEnt.ContentHash {
		return FailCheck("the next handshake handed back the revoked token; a revoked token is never reused")
	}
	if _, _, err := z.TreeGet(ctx, "system/type/system/peer"); err != nil {
		return FailCheck("the token minted by the next handshake is refused: " + err.Error())
	}
	return PassCheck("bound, expires_at the token's; the token refused; the next handshake minted a fresh one that is admitted")
}

// probeCaseAUnresolvable404: a case-(a) revoke of a hash that resolves to no
// chain here, not authored by this peer, records nothing and says so (core
// rev 10 S-7): 404 target_unresolved, and no marker bound.
func probeCaseAUnresolvable404(ctx context.Context, client *PeerClient) CheckOutcome {
	z, err := revokerClient(ctx, client)
	if err != nil {
		return FailCheck("could not set up a holder whose token covers revoke, so the row cannot run: " + err.Error())
	}
	defer z.Close()
	var digest [32]byte
	_, _ = rand.Read(digest[:])
	tok, err := hash.FromBytes(append([]byte{0x00}, digest[:]...))
	if err != nil {
		return FailCheck(err.Error())
	}
	resp, err := revokeCaseA(ctx, z, tok, nil)
	if err != nil {
		return FailCheck("send revoke: " + err.Error())
	}
	if st, code, _, _ := extractStatusAndCode(resp); st != 404 || code != "target_unresolved" {
		return FailCheck(fmt.Sprintf("a case-(a) revoke of a hash no chain here resolves answered %d/%q, want 404 target_unresolved — nothing is recorded, and the revoker presents the chain (rev 10 S-7)", st, code))
	}
	if ok, err := bound(ctx, client, markerPath(tok)); err != nil || ok {
		return FailCheck(fmt.Sprintf("a marker for the unresolvable hash is bound (bound=%v, %v)", ok, err))
	}
	return PassCheck("404 target_unresolved, bound nowhere")
}

// budgetRevokes exceeds the 1,024-record quota go and py declared under
// revisions 4 to 8.
const budgetRevokes = 1100

func probeRevocationNeverRefused(ctx context.Context, client *PeerClient) CheckOutcome {
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	for i := 0; i < budgetRevokes; i++ {
		chain, err := mintSelfChain(x, validChainCaps(nil, 2))
		if err != nil {
			return FailCheck("mint chain: " + err.Error())
		}
		resp, err := caseBRevoke(x, chain, 1)
		if err != nil {
			return FailCheck(fmt.Sprintf("revoke %d of %d: %v", i+1, budgetRevokes, err))
		}
		if st, code, _, _ := extractStatusAndCode(resp); st == 429 {
			return FailCheck(fmt.Sprintf("revoke %d of %d by one holder answered 429/%q: a revocation is never refused for want of a budget (rev 9 S-7)", i+1, budgetRevokes, code))
		}
		if _, _, err := boundMarker(resp, chain.links[1], fmt.Sprintf("revoke %d of %d", i+1, budgetRevokes)); err != nil {
			return FailCheck(err.Error())
		}
	}
	return PassCheck(fmt.Sprintf("%d case-(b) revokes by one fresh identity: every one 200 with a bound marker", budgetRevokes))
}

func probeRevocationBesideChainBound(ctx context.Context, client *PeerClient) CheckOutcome {
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	y, err := crypto.Generate()
	if err != nil {
		return FailCheck(err.Error())
	}
	yID, _ := y.IdentityEntity()
	// x delegates a tree:get link to y, below x's handshake token: a chain
	// rooted here that names y.
	now := uint64(time.Now().UnixMilli())
	exp := now + 300_000
	parent := x.CapEntity().ContentHash
	link, linkSig, err := createCapabilityToken(types.CapabilityTokenData{
		Grants: []types.GrantEntry{validChainCaps(nil, 1)[0].grant}, Granter: types.SingleSigGranter(x.identityEntity.ContentHash),
		Grantee: yID.ContentHash, Parent: &parent, CreatedAt: now - 1000, ExpiresAt: &exp,
	}, x.keypair, x.identityEntity)
	if err != nil {
		return FailCheck("mint link: " + err.Error())
	}
	rev, err := selfRevocation(y, y)
	if err != nil {
		return FailCheck(err.Error())
	}
	rev[link.ContentHash] = link
	rev[linkSig.ContentHash] = linkSig
	for h, e := range x.AuthenticateIncluded() {
		rev[h] = e
	}
	rev[x.CapEntity().ContentHash] = x.CapEntity()
	if err := carryOnTreeGet(ctx, x, rev); err != nil {
		return FailCheck("carry: " + err.Error())
	}
	if ok, err := bound(ctx, client, "system/peer/revocations/"+hex.EncodeToString(yID.ContentHash.Bytes())); err != nil || !ok {
		return FailCheck(fmt.Sprintf("the revocation delivered beside a chain rooted here that names the key is not bound (bound=%v, %v); rev 9 S-9: that is the chain tier, bound until the chain's expiry", ok, err))
	}
	yc, err := connectAsKeypair(ctx, client.addr, y)
	if err == nil {
		yc.Close()
		return FailCheck("the revoked key authenticated")
	}
	return PassCheck("bound, and the key's authenticate refused: " + err.Error())
}

// probeHandshakeLifetime is K-23's rev-10 lifetime arm: what the handshake
// mints for a key no policy entry names carries expires_at; for a key an
// exact-match entry names, the lifetime is that entry's ttl_ms, and none when
// the entry sets none (core rev 10 S-7).
func probeHandshakeLifetime(ctx context.Context, client *PeerClient) CheckOutcome {
	x, err := freshFloorClient(ctx, client)
	if err != nil {
		return FailCheck("a fresh identity could not connect, so the row cannot run: " + err.Error())
	}
	defer x.Close()
	tok, err := types.CapabilityTokenDataFromEntity(x.CapEntity())
	if err != nil {
		return FailCheck("decode a stranger's handshake token: " + err.Error())
	}
	if tok.ExpiresAt == nil || *tok.ExpiresAt <= tok.CreatedAt {
		return FailCheck(fmt.Sprintf("a key no policy entry names got a handshake token with expires_at %s (created_at %d); a stranger's authority expires (rev 9 S-7)", fmtExp(tok.ExpiresAt), tok.CreatedAt))
	}
	stranger := *tok.ExpiresAt - tok.CreatedAt
	const ttl = uint64(7_200_000)
	for _, want := range []*uint64{nil, ptrU64(ttl)} {
		n, err := namedClient(ctx, client, want)
		if err != nil {
			return FailCheck("could not connect a key a policy entry names, so the row cannot run: " + err.Error())
		}
		nt, err := types.CapabilityTokenDataFromEntity(n.CapEntity())
		n.Close()
		if err != nil {
			return FailCheck("decode a named key's handshake token: " + err.Error())
		}
		switch {
		case want == nil && nt.ExpiresAt != nil:
			return FailCheck(fmt.Sprintf("a key named by a policy entry with no ttl_ms got a handshake token expiring after %d ms; its lifetime is the entry's, and none when the entry sets none (rev 10 S-7)", *nt.ExpiresAt-nt.CreatedAt))
		case want != nil && (nt.ExpiresAt == nil || *nt.ExpiresAt-nt.CreatedAt != *want):
			got := "none"
			if nt.ExpiresAt != nil {
				got = fmt.Sprintf("%d ms", *nt.ExpiresAt-nt.CreatedAt)
			}
			return FailCheck(fmt.Sprintf("a key named by a policy entry with ttl_ms %d got a handshake token lifetime of %s; the entry's ttl_ms sets it (rev 10 S-7)", *want, got))
		}
	}
	return PassCheck(fmt.Sprintf("stranger: expires after %d ms; named, no ttl_ms: no expires_at; named, ttl_ms %d: expires after %d ms", stranger, ttl, ttl))
}

func ptrU64(v uint64) *uint64 { return &v }

// namedClient connects a fresh identity that an exact-match policy entry names
// with a tree:get grant and ttl_ms.
func namedClient(ctx context.Context, client *PeerClient, ttlMs *uint64) (*PeerClient, error) {
	kp, err := crypto.Generate()
	if err != nil {
		return nil, err
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return nil, err
	}
	pattern := hex.EncodeToString(id.ContentHash.Bytes())
	grants := []types.GrantEntry{
		{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}},
	}
	params, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: grants, TTLMs: ttlMs, Notes: "validate-peer rev 10 K-23 named-key lifetime"}.ToEntity()
	if err != nil {
		return nil, err
	}
	env, _, err := client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/capability", client.remotePeerID), "configure", params,
		&types.ResourceTarget{Targets: []string{"system/capability/policy/" + pattern}})
	if err != nil {
		return nil, err
	}
	if st := rdStatus(env); st != 200 {
		return nil, fmt.Errorf("configure of a policy entry for the named key answered %d", st)
	}
	return connectAsKeypair(ctx, client.addr, kp)
}

// probeUnresolvableThenPresented: a link this peer has never seen, revoked by
// bare hash, is 404 target_unresolved and stays usable — nothing was recorded.
// The same revoke presenting the link's chain is bound, with the chain's
// earliest expires_at, and the link is then refused (core rev 10 S-7, K-23).
// Revision 9 cached the bare-hash revoke instead; junk revokes could evict it
// before the link was next used.
func probeUnresolvableThenPresented(ctx context.Context, client *PeerClient) CheckOutcome {
	z, err := revokerClient(ctx, client)
	if err != nil {
		return FailCheck("could not set up a holder whose token covers revoke, so the row cannot run: " + err.Error())
	}
	defer z.Close()
	chain, err := mintSelfChain(z, validChainCaps(nil, 1))
	if err != nil {
		return FailCheck("mint link: " + err.Error())
	}
	link := chain.links[0]
	use := func() (uint, string, error) {
		env, err := executeWithSelfChain(z, chain, serverTreeURI(z), "get", admitResource())
		if err != nil {
			return 0, "", err
		}
		resp, _, err := z.SendRawEnvelope(env)
		if err != nil {
			return 0, "", err
		}
		st, code, _, _ := extractStatusAndCode(resp)
		return uint(st), code, nil
	}
	resp, err := revokeCaseA(ctx, z, link, nil)
	if err != nil {
		return FailCheck("send revoke: " + err.Error())
	}
	if st, code, _, _ := extractStatusAndCode(resp); st != 404 || code != "target_unresolved" {
		return FailCheck(fmt.Sprintf("a revoke by bare hash of a link never presented or stored here answered %d/%q, want 404 target_unresolved (rev 10 S-7)", st, code))
	}
	if st, code, err := use(); err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("the link after a 404'd revoke answered %d/%q (%v); nothing was recorded, so it is still admitted", st, code, err))
	}
	resp, err = revokeCaseA(ctx, z, link, chain.included)
	if err != nil {
		return FailCheck("send revoke with the chain: " + err.Error())
	}
	m, _, err := boundMarker(resp, link, "the same revoke presenting the chain")
	if err != nil {
		return FailCheck(err.Error())
	}
	ld, err := types.CapabilityTokenDataFromEntity(chain.included[link])
	if err != nil {
		return FailCheck("decode link: " + err.Error())
	}
	want := ld.ExpiresAt
	if pd, err := types.CapabilityTokenDataFromEntity(z.CapEntity()); err == nil && pd.ExpiresAt != nil && (want == nil || *pd.ExpiresAt < *want) {
		want = pd.ExpiresAt
	}
	if fmtExp(m.ExpiresAt) != fmtExp(want) {
		return FailCheck(fmt.Sprintf("the marker's expires_at is %s; the chain's earliest is %s", fmtExp(m.ExpiresAt), fmtExp(want)))
	}
	if st, code, err := use(); err != nil || st != 403 || code != "capability_revoked" {
		return FailCheck(fmt.Sprintf("the revoked link answered %d/%q (%v), want 403 capability_revoked", st, code, err))
	}
	return PassCheck("bare hash → 404 and the link still admitted; with its chain → bound with the chain's earliest expires_at, and the link refused")
}

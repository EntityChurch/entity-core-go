package validate

// K-23 and K-8 rows (core post-0.8.3.25 rev 12 S-6/S-7): a marker carries the
// earliest expires_at of a chain that resolves here and none otherwise; a
// revoked token is never handed back; a handshake token carries its policy
// entry's ttl_ms.

import (
	"context"
	"encoding/hex"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/ecf"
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

// boundMarker requires a revoke response to be 200, then reads the
// system/capability/revocation marker for tok from the tree at
// system/capability/revocations/{hex(tok)} through c. `revoke` has no
// output type in landed §6.2, so a core row reads the marker it wrote, never
// its answer (rev 13 §1; keystone G-A11).
func boundMarker(ctx context.Context, c *PeerClient, resp entity.Envelope, tok hash.Hash, what string) (types.CapabilityRevocationData, error) {
	if st, code, _, _ := extractStatusAndCode(resp); st != 200 {
		return types.CapabilityRevocationData{}, fmt.Errorf("%s answered %d/%q, want 200", what, st, code)
	}
	ent, _, err := c.TreeGet(ctx, markerPath(tok))
	if err != nil {
		return types.CapabilityRevocationData{}, fmt.Errorf("%s: no marker readable at %s: %w", what, markerPath(tok), err)
	}
	if ent.Type != types.TypeCapRevocation {
		return types.CapabilityRevocationData{}, fmt.Errorf("%s: %s holds a %q, not a %s", what, markerPath(tok), ent.Type, types.TypeCapRevocation)
	}
	var m types.CapabilityRevocationData
	if err := ecf.Decode(ent.Data, &m); err != nil {
		return types.CapabilityRevocationData{}, fmt.Errorf("%s: decode marker: %w", what, err)
	}
	if m.Token != tok {
		return types.CapabilityRevocationData{}, fmt.Errorf("%s: the marker names token %s, not the revoked %s", what, m.Token, tok)
	}
	return m, nil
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

// revokeUnder sends a revoke of tok under c's own token, presenting chain
// (the target's links and their signatures) in included when non-nil.
func revokeUnder(ctx context.Context, c *PeerClient, tok hash.Hash, chain map[hash.Hash]entity.Entity) (entity.Envelope, error) {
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

func probeOwnHandshakeTokenRevoked(ctx context.Context, client *PeerClient) CheckOutcome {
	z, err := revokerClient(ctx, client)
	if err != nil {
		return FailCheck("could not set up a holder whose token covers revoke, so the row cannot run: " + err.Error())
	}
	defer z.Close()
	tokEnt := z.CapEntity()
	if _, _, err := z.TreeGet(ctx, "system/type/system/peer"); err != nil {
		return FailCheck("positive control: the holder's tree:get before its revoke failed, so the row cannot discriminate: " + err.Error())
	}
	resp, err := revokeUnder(ctx, z, tokEnt.ContentHash, nil)
	if err != nil {
		return FailCheck("send revoke: " + err.Error())
	}
	// Read the marker through the root client: the holder's token is
	// revoked now.
	if _, err := boundMarker(ctx, client, resp, tokEnt.ContentHash, "the holder's revoke of its own handshake token"); err != nil {
		return FailCheck(err.Error())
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
	return PassCheck("the marker is bound; the token refused; the next handshake minted a fresh one that is admitted")
}

// budgetRevokes exceeds the 1,024-record quota go and py declared under
// revisions 4 to 8.
const budgetRevokes = 1100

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

// probeRevokeByHashOrPresented: a revoke by bare hash of a link never
// presented or stored here, and one presenting the chain, each bind the
// marker at system/capability/revocations/{hex}, and the link is then 403
// capability_revoked (S-7, K-23). Revision 10 answered the first 404
// target_unresolved.
func probeRevokeByHashOrPresented(ctx context.Context, client *PeerClient) CheckOutcome {
	z, err := revokerClient(ctx, client)
	if err != nil {
		return FailCheck("could not set up a holder whose token covers revoke, so the row cannot run: " + err.Error())
	}
	defer z.Close()
	use := func(chain selfChain) (uint, string, error) {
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
	for _, presented := range []bool{false, true} {
		chain, err := mintSelfChain(z, validChainCaps(nil, 1))
		if err != nil {
			return FailCheck("mint link: " + err.Error())
		}
		link := chain.links[0]
		if st, code, err := use(chain); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("positive control: the link answered %d/%q (%v) before any revoke", st, code, err))
		}
		var inc map[hash.Hash]entity.Entity
		what := "by bare hash"
		if presented {
			inc, what = chain.included, "presenting its chain"
		}
		resp, err := revokeUnder(ctx, z, link, inc)
		if err != nil {
			return FailCheck("send revoke " + what + ": " + err.Error())
		}
		if _, err := boundMarker(ctx, z, resp, link, "a revoke "+what); err != nil {
			return FailCheck(err.Error())
		}
		if st, code, err := use(chain); err != nil || st != 403 || code != "capability_revoked" {
			return FailCheck(fmt.Sprintf("after a revoke %s the link answered %d/%q (%v), want 403 capability_revoked", what, st, code, err))
		}
	}
	return PassCheck("by bare hash and presenting the chain, the marker is bound and the link refused")
}

// probeHandshakeLifetimeIsTheEntrys: a key an exact-match entry names gets a
// handshake token carrying that entry's ttl_ms, and none when the entry sets
// none (rev 12 S-6, K-8). The floor-only and `default` arms depend on the
// posture's default entry and are driven in go's own tests.
func probeHandshakeLifetimeIsTheEntrys(ctx context.Context, client *PeerClient) CheckOutcome {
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
			return FailCheck(fmt.Sprintf("a key named by an entry with no ttl_ms got a handshake token expiring after %d ms; want none (S-6)", *nt.ExpiresAt-nt.CreatedAt))
		case want != nil && (nt.ExpiresAt == nil || *nt.ExpiresAt-nt.CreatedAt != *want):
			got := "none"
			if nt.ExpiresAt != nil {
				got = fmt.Sprintf("%d ms", *nt.ExpiresAt-nt.CreatedAt)
			}
			return FailCheck(fmt.Sprintf("a key named by an entry with ttl_ms %d got a handshake token lifetime of %s (S-6)", *want, got))
		}
	}
	return PassCheck(fmt.Sprintf("named, no ttl_ms: no expires_at; named, ttl_ms %d: expires after %d ms", ttl, ttl))
}

package validate

import (
	"crypto/rand"
	"math/big"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowChainPass2 = "chain_untrusted_root_precedes_an_absent_grantee_403"
	rowChainPass3 = "chain_format_pass_precedes_a_malformed_granter_400"
	rowTimePass1  = "chain_unrepresentable_time_is_pass_1_after_collection"

	chainPass2Ref = "ENTITY-CORE-PROTOCOL §5.2, §5.5 as amended by core PROPOSAL-POST-0.8.4-K DRAFT 1 K2, its row CHAIN-PASS-2 (folded at 0.8.4.13) — a chain under a root whose single-sig granter is not this peer, a non-leaf link's grantee absent from included → 403 capability_denied (pass 3, the root's trust, precedes pass 4's lookups; 401 unresolvable_grantee says grantees were resolved ahead of the passes). Control: the same two-link shape rooted at this peer's grant, every address present → admitted"
	chainPass3Ref = "ENTITY-CORE-PROTOCOL §5.2, §5.5 as amended by core PROPOSAL-POST-0.8.4-K DRAFT 1 K2, its row CHAIN-PASS-3 (folded at 0.8.4.13) — one link's granter malformed (does not decode), another link's grantee under a format the peer does not run → 400 unsupported_content_hash_format (pass 2; unsupported_format is false for a hash that does not decode). Control: the grantee made one the peer runs → 403 capability_denied (the malformed granter, where pass 4 looks it up)"
	timePass1Ref  = "ENTITY-CORE-PROTOCOL §5.2, §5.6 as amended by core PROPOSAL-POST-0.8.4-C DRAFT 1 row 60 (ruled 2026-12-09) — a link whose expires_at is negative decodes as an entity and is refused in pass 1 (403 capability_denied); a second fault at collection, the same link's parent under a format the peer does not run, is decided first: 400 unsupported_content_hash_format. Controls: the negative time alone → 403 capability_denied; the unrun parent alone → 400 unsupported_content_hash_format"
)

// buildTokenWithRawFields builds a client-signed child of the connection cap
// (granter = grantee = the client) and replaces the named members of its data
// with raw values, re-encoding through a generic map so the rest stays valid.
func buildTokenWithRawFields(client *PeerClient, grant types.GrantEntry, raw map[string]any) (entity.Entity, entity.Entity, error) {
	identity := client.IdentityEntity()
	parent := client.CapEntity().ContentHash
	now := uint64(time.Now().UnixMilli())
	exp := now + 3_600_000
	base, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{grant},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   identity.ContentHash,
		Parent:    &parent,
		CreatedAt: nextSelfChainCreatedAt(now),
		ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	var m map[string]any
	if err := ecf.Decode(base.Data, &m); err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	for k, v := range raw {
		m[k] = v
	}
	data, err := ecf.Encode(m)
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	tok, err := entity.NewEntity(types.TypeCapToken, cbor.RawMessage(data))
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	sig, err := signEntity(tok.ContentHash, client.Keypair(), identity)
	return tok, sig, err
}

// probeTemporalPass1 is -C Am. 5 row 60, at capability:request.
func probeTemporalPass1(client *PeerClient, uri string) CheckOutcome {
	if len(client.Grants()) == 0 {
		return SkipCheck("no authenticated grants")
	}
	neg := big.NewInt(-1)
	for _, arm := range []struct {
		name   string
		raw    map[string]any
		status uint
		code   string
	}{
		{"control: expires_at negative, the parent well-formed", map[string]any{"expires_at": neg}, 403, "capability_denied"},
		{"control: the parent under an unrun format, the time representable", map[string]any{"parent": reservedAddress().Bytes()}, 400, "unsupported_content_hash_format"},
		{"expires_at negative and the parent under an unrun format", map[string]any{"expires_at": neg, "parent": reservedAddress().Bytes()}, 400, "unsupported_content_hash_format"},
	} {
		tok, sig, err := buildTokenWithRawFields(client, capRequestGrant(client), arm.raw)
		if err != nil {
			return FailCheck(arm.name + ": build: " + err.Error())
		}
		params, err := types.CapabilityRequestData{Grants: []types.GrantEntry{capRequestGrant(client)}}.ToEntity()
		if err != nil {
			return FailCheck(err.Error())
		}
		env, err := buildDelegatedExecute(client, tok, sig, uri, "request", params, nil)
		if err != nil {
			return FailCheck(arm.name + ": build execute: " + err.Error())
		}
		if o := scoreNamed(client, env, arm.status, arm.code, false, timePass1Ref); o.Severity() != Pass {
			return FailCheck(arm.name + ": " + o.message)
		}
	}
	return PassCheck("negative expires_at → 403 (pass 1); with the parent under an unrun format → 400 unsupported_content_hash_format (collection first); both controls as named")
}

// probeChainPass2 is CHAIN-PASS-2: a root this peer does not trust over a
// non-leaf link whose grantee is absent.
func probeChainPass2(client *PeerClient) CheckOutcome {
	ctl, err := mintSelfChain(client, validChainCaps(nil, 2))
	if err != nil {
		return FailCheck("control: mint: " + err.Error())
	}
	env, err := executeWithSelfChain(client, ctl, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("control: build: " + err.Error())
	}
	if r := admitOutcome(client, env, "control: a two-link chain rooted at this peer's grant"); r.Severity != Pass {
		return FailCheck(r.Message)
	}

	identity := client.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60*1000
	var digest [32]byte
	if _, err := rand.Read(digest[:]); err != nil {
		return FailCheck(err.Error())
	}
	absent, err := hash.FromBytes(append([]byte{hash.AlgorithmSHA256}, digest[:]...))
	if err != nil {
		return FailCheck("fixture: " + err.Error())
	}
	grant := validChainCaps(nil, 1)[0].grant
	root, rootSig, err := createCapabilityToken(types.CapabilityTokenData{
		Grants:    []types.GrantEntry{grant},
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   absent,
		CreatedAt: nextSelfChainCreatedAt(now),
		ExpiresAt: &exp,
	}, client.Keypair(), identity)
	if err != nil {
		return FailCheck("mint root: " + err.Error())
	}
	parent := root.ContentHash
	leaf, err := types.CapabilityTokenData{
		Grants:    []types.GrantEntry{grant},
		Granter:   types.SingleSigGranter(absent),
		Grantee:   identity.ContentHash,
		Parent:    &parent,
		CreatedAt: nextSelfChainCreatedAt(now),
		ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		return FailCheck("mint leaf: " + err.Error())
	}
	ch := selfChain{links: []hash.Hash{root.ContentHash, leaf.ContentHash}, included: map[hash.Hash]entity.Entity{
		root.ContentHash: root, rootSig.ContentHash: rootSig, leaf.ContentHash: leaf}}
	env, err = executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if o := scoreNamed(client, env, 403, "capability_denied", false, chainPass2Ref); o.Severity() != Pass {
		return FailCheck(o.message)
	}
	return PassCheck("an untrusted root over a non-leaf link whose grantee is absent → 403 capability_denied; control (rooted at this peer) admitted")
}

// probeChainPass3 is CHAIN-PASS-3: L0 (from the connection cap) carries the
// grantee under test, the leaf L1 a granter that does not decode.
func probeChainPass3(client *PeerClient) CheckOutcome {
	identity := client.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60*1000
	grant := validChainCaps(nil, 1)[0].grant
	malformed := []byte{0x80} // a truncated varint: no format code, no digest
	build := func(l0Grantee []byte) (selfChain, error) {
		connParent := client.CapEntity().ContentHash
		l0Data, err := types.CapabilityTokenData{
			Grants:    []types.GrantEntry{grant},
			Granter:   types.SingleSigGranter(identity.ContentHash),
			Grantee:   identity.ContentHash,
			Parent:    &connParent,
			CreatedAt: nextSelfChainCreatedAt(now),
			ExpiresAt: &exp,
		}.ToEntity()
		if err != nil {
			return selfChain{}, err
		}
		var m map[string]any
		if err := ecf.Decode(l0Data.Data, &m); err != nil {
			return selfChain{}, err
		}
		m["grantee"] = l0Grantee
		raw, err := ecf.Encode(m)
		if err != nil {
			return selfChain{}, err
		}
		l0, err := entity.NewEntity(types.TypeCapToken, cbor.RawMessage(raw))
		if err != nil {
			return selfChain{}, err
		}
		l0Sig, err := signEntity(l0.ContentHash, client.Keypair(), identity)
		if err != nil {
			return selfChain{}, err
		}
		parent := l0.ContentHash
		l1Data, err := types.CapabilityTokenData{
			Grants:    []types.GrantEntry{grant},
			Granter:   types.SingleSigGranter(identity.ContentHash),
			Grantee:   identity.ContentHash,
			Parent:    &parent,
			CreatedAt: nextSelfChainCreatedAt(now),
			ExpiresAt: &exp,
		}.ToEntity()
		if err != nil {
			return selfChain{}, err
		}
		m = nil
		if err := ecf.Decode(l1Data.Data, &m); err != nil {
			return selfChain{}, err
		}
		m["granter"] = malformed
		if raw, err = ecf.Encode(m); err != nil {
			return selfChain{}, err
		}
		l1, err := entity.NewEntity(types.TypeCapToken, cbor.RawMessage(raw))
		if err != nil {
			return selfChain{}, err
		}
		return selfChain{links: []hash.Hash{l0.ContentHash, l1.ContentHash}, included: map[hash.Hash]entity.Entity{
			l0.ContentHash: l0, l0Sig.ContentHash: l0Sig, l1.ContentHash: l1}}, nil
	}
	for _, arm := range []struct {
		name    string
		grantee []byte
		status  uint
		code    string
	}{
		{"control: L0's grantee a format the peer runs", identity.ContentHash.Bytes(), 403, "capability_denied"},
		{"L0's grantee under an unrun format, the leaf's granter malformed", reservedAddress().Bytes(), 400, "unsupported_content_hash_format"},
	} {
		ch, err := build(arm.grantee)
		if err != nil {
			return FailCheck(arm.name + ": mint: " + err.Error())
		}
		env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck(arm.name + ": build: " + err.Error())
		}
		if o := scoreNamed(client, env, arm.status, arm.code, false, chainPass3Ref); o.Severity() != Pass {
			return FailCheck(arm.name + ": " + o.message)
		}
	}
	return PassCheck("a malformed granter and an unrun-format grantee → 400 unsupported_content_hash_format (pass 2); control → 403 capability_denied")
}

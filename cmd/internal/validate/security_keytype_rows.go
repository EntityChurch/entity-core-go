package validate

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowKeyTypeAuthor  = "keytype_author_unverifiable_400_unsupported_key_type"
	rowKeyTypeGranter = "keytype_granter_unverifiable_400_unsupported_key_type"
	rowKeyTypeMulti   = "keytype_multi_granter_unverifiable_signer_not_counted"

	rowKeyTypeAuthorNone  = "keytype_author_names_no_key_type_401"
	rowKeyTypeGranterNone = "keytype_granter_names_no_key_type_403_capability_denied"

	keyTypeAuthorRef      = "ENTITY-CORE-PROTOCOL 0.8.4.14 §1.5 Where this binds, §5.2 step 2, §5.2a (core -L L2 and its Am. 1, folded at 0.8.4.14), row KEYTYPE-AUTHOR-1 and its arm b — a request whose author is a system/peer with key_type ml-dsa-65 (allocated, verified by no peer, §7.3), signed under it → 400 unsupported_key_type, carrying request; arm b, the author's key_type a string §1.5's table does not list → the same. Control, per arm: the same request, author absent from included → 401 authentication_failed"
	keyTypeGranterRef     = "ENTITY-CORE-PROTOCOL 0.8.4.14 §1.5 Where this binds, §5.2 The order (pass 4), §5.5 (core -L L2, folded at 0.8.4.14), row KEYTYPE-GRANTER-1 — a two-link chain whose delegating link's single-sig granter has key_type ml-dsa-65 → 400 unsupported_key_type. Control: the same chain under Ed25519, that link's signature tampered → 403 capability_denied"
	keyTypeAuthorNoneRef  = "core PROPOSAL-POST-0.8.4-C Am. 9 §15 row 69 (ENTITY-CORE-PROTOCOL §1.5 Where this binds, §5.2 step 2) — a request whose author is a system/peer naming no key_type, signed with random bytes → 401 authentication_failed, never 400 unsupported_key_type: an identity that names no key_type string verifies nothing. Control: the same request, the author's key_type a string §1.5 does not list → 400 unsupported_key_type"
	keyTypeGranterNoneRef = "core PROPOSAL-POST-0.8.4-C Am. 9 §15 row 69 (ENTITY-CORE-PROTOCOL §1.5 Where this binds, §5.5's single-sig signature) — a two-link chain whose delegating link's single-sig granter is a system/peer naming no key_type → 403 capability_denied, never 400 unsupported_key_type. Control: the same chain, that granter's key_type a string §1.5 does not list → 400 unsupported_key_type"
	keyTypeMultiRef       = "ENTITY-CORE-PROTOCOL 0.8.4.14 §1.5 Where this binds, §5.5 (M4, the multi-sig loop; core -L L2, folded at 0.8.4.14), row KEYTYPE-MULTI-1 — a 2-of-3 multi-granter root co-signed by the peer and one Ed25519 signer, the third signer's key_type ml-dsa-65, listed first, with a signature by it carried → admitted (a signer whose key_type the peer does not verify is not counted). Control: the Ed25519 signer's signature removed → 403 capability_denied"
)

// unverifiableIdentity is a system/peer with key_type ml-dsa-65: allocated
// (§1.5), and verified by no peer today (§7.3). Its key is random bytes of
// ML-DSA-65's public-key width; nothing verifies under it. It is authored at the
// floor whatever the run's format (§4.5a item 1a): built at the process default,
// it was refused under 0x01 and the three rows failed at every peer there.
func unverifiableIdentity() (entity.Entity, error) {
	return identityOfKeyType("ml-dsa-65", 1952)
}

// unlistedKeyType is a key_type string §1.5's table does not list: §7.4's
// key_type_code maps it to null, so no peer verifies under it (core -L Am. 1,
// KEYTYPE-AUTHOR-1 arm b).
const unlistedKeyType = "x-unlisted-key-type"

// identityOfKeyType is a system/peer with key_type keyType and a random key of
// width n, authored at the floor whatever the run's format (§4.5a item 1a).
func identityOfKeyType(keyType string, n int) (entity.Entity, error) {
	pub := make([]byte, n)
	if _, err := rand.Read(pub); err != nil {
		return entity.Entity{}, err
	}
	raw, err := ecf.Encode(peerMap(pub, keyType, nil))
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypePeer, cbor.RawMessage(raw))
}

// garbageSignatureBy is a signature entity over target by signer whose bytes are
// random: under a key type the peer does not verify, nothing reads them.
func garbageSignatureBy(target, signer hash.Hash) (entity.Entity, error) {
	b := make([]byte, 3309)
	if _, err := rand.Read(b); err != nil {
		return entity.Entity{}, err
	}
	return types.SignatureData{Target: target, Signer: signer, Signature: b}.ToEntity()
}

func probeKeyTypeAuthor(client *PeerClient) CheckOutcome {
	arm := func(label string, m entity.Entity) (string, bool) {
		build := func(carryAuthor bool) (entity.Envelope, error) {
			ch, err := mintSelfChain(client, validChainCaps(nil, 1))
			if err != nil {
				return entity.Envelope{}, err
			}
			env, err := executeAs(client, ch, m.ContentHash, ch.links[len(ch.links)-1])
			if err != nil {
				return entity.Envelope{}, err
			}
			sig, err := garbageSignatureBy(env.Root.ContentHash, m.ContentHash)
			if err != nil {
				return entity.Envelope{}, err
			}
			env.Included[sig.ContentHash] = sig
			if carryAuthor {
				env.Included[m.ContentHash] = m
			}
			return env, nil
		}
		ctl, err := build(false)
		if err != nil {
			return label + ": control: build: " + err.Error(), false
		}
		if o := scoreNamed(client, ctl, 401, "authentication_failed", false, keyTypeAuthorRef); o.Severity() != Pass {
			return label + ": control (the author not carried): " + o.message, false
		}
		env, err := build(true)
		if err != nil {
			return label + ": build: " + err.Error(), false
		}
		if o := scoreNamed(client, env, 400, "unsupported_key_type", true, keyTypeAuthorRef); o.Severity() != Pass {
			return label + ": " + o.message, false
		}
		return "", true
	}
	m, err := unverifiableIdentity()
	if err != nil {
		return FailCheck(err.Error())
	}
	if msg, ok := arm("an ml-dsa-65 author", m); !ok {
		return FailCheck(msg)
	}
	u, err := identityOfKeyType(unlistedKeyType, 32)
	if err != nil {
		return FailCheck(err.Error())
	}
	if msg, ok := arm("arm b, an author whose key_type §1.5 does not list", u); !ok {
		return FailCheck(msg)
	}
	return PassCheck("an ml-dsa-65 author, and (arm b) an author whose key_type string §1.5 does not list → 400 unsupported_key_type, named; control per arm (not carried) → 401 authentication_failed")
}

// keyTypeGranterEnv is a two-link chain whose delegating link's single-sig
// granter is delegate, carried in included, with a signature whose bytes are
// random. A nil delegate is the control: the delegating link granted by this
// client's own Ed25519 identity, its signature tampered.
func keyTypeGranterEnv(client *PeerClient, delegateID *entity.Entity) (entity.Envelope, error) {
	identity := client.IdentityEntity()
	grant := validChainCaps(nil, 1)[0].grant
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60*1000
	delegate := identity.ContentHash
	if delegateID != nil {
		delegate = delegateID.ContentHash
	}
	conn := client.CapEntity().ContentHash
	l0, l0Sig, err := createCapabilityToken(types.CapabilityTokenData{
		Grants: []types.GrantEntry{grant}, Granter: types.SingleSigGranter(identity.ContentHash),
		Grantee: delegate, Parent: &conn, CreatedAt: nextSelfChainCreatedAt(now), ExpiresAt: &exp,
	}, client.Keypair(), identity)
	if err != nil {
		return entity.Envelope{}, err
	}
	p := l0.ContentHash
	l1, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{grant}, Granter: types.SingleSigGranter(delegate),
		Grantee: identity.ContentHash, Parent: &p, CreatedAt: nextSelfChainCreatedAt(now), ExpiresAt: &exp,
	}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	var l1Sig entity.Entity
	if delegateID != nil {
		l1Sig, err = garbageSignatureBy(l1.ContentHash, delegate)
	} else {
		// Ed25519, tampered: a signature by the granter that does not verify.
		sd := types.SignatureData{Target: l1.ContentHash, Signer: identity.ContentHash, Signature: client.Keypair().Sign(l1.ContentHash.Bytes())}
		sd.Signature[0] ^= 0xff
		l1Sig, err = sd.ToEntity()
	}
	if err != nil {
		return entity.Envelope{}, err
	}
	inc := map[hash.Hash]entity.Entity{l0.ContentHash: l0, l0Sig.ContentHash: l0Sig, l1.ContentHash: l1, l1Sig.ContentHash: l1Sig}
	if delegateID != nil {
		inc[delegate] = *delegateID
	}
	return executeWithSelfChain(client, selfChain{links: []hash.Hash{l0.ContentHash, l1.ContentHash}, included: inc}, serverTreeURI(client), "get", admitResource())
}

func probeKeyTypeGranter(client *PeerClient) CheckOutcome {
	m, err := unverifiableIdentity()
	if err != nil {
		return FailCheck(err.Error())
	}
	ctl, err := keyTypeGranterEnv(client, nil)
	if err != nil {
		return FailCheck("control: build: " + err.Error())
	}
	if o := scoreNamed(client, ctl, 403, "capability_denied", false, keyTypeGranterRef); o.Severity() != Pass {
		return FailCheck("control (Ed25519, signature tampered): " + o.message)
	}
	env, err := keyTypeGranterEnv(client, &m)
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if o := scoreNamed(client, env, 400, "unsupported_key_type", true, keyTypeGranterRef); o.Severity() != Pass {
		return FailCheck("an ml-dsa-65 granter at the delegating link: " + o.message)
	}
	return PassCheck("an ml-dsa-65 single-sig granter → 400 unsupported_key_type, named; control → 403 capability_denied")
}

// identityNamingNoKeyType is a system/peer whose data has a public_key and no
// key_type member (core -C Am. 9 row 69), authored at the floor (§4.5a item 1a).
func identityNamingNoKeyType() (entity.Entity, error) {
	pub := make([]byte, 32)
	if _, err := rand.Read(pub); err != nil {
		return entity.Entity{}, err
	}
	raw, err := ecf.Encode(map[string]any{"public_key": pub})
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypePeer, cbor.RawMessage(raw))
}

// keyTypeAuthorEnv is a request authored by m, m carried, its signature over
// the root random bytes, under a self-chain this client holds.
func keyTypeAuthorEnv(client *PeerClient, m entity.Entity) (entity.Envelope, error) {
	ch, err := mintSelfChain(client, validChainCaps(nil, 1))
	if err != nil {
		return entity.Envelope{}, err
	}
	env, err := executeAs(client, ch, m.ContentHash, ch.links[len(ch.links)-1])
	if err != nil {
		return entity.Envelope{}, err
	}
	sig, err := garbageSignatureBy(env.Root.ContentHash, m.ContentHash)
	if err != nil {
		return entity.Envelope{}, err
	}
	env.Included[sig.ContentHash] = sig
	env.Included[m.ContentHash] = m
	return env, nil
}

func probeKeyTypeAuthorNamesNone(client *PeerClient) CheckOutcome {
	u, err := identityOfKeyType(unlistedKeyType, 32)
	if err != nil {
		return FailCheck(err.Error())
	}
	ctl, err := keyTypeAuthorEnv(client, u)
	if err != nil {
		return FailCheck("control: build: " + err.Error())
	}
	if o := scoreNamed(client, ctl, 400, "unsupported_key_type", true, keyTypeAuthorNoneRef); o.Severity() != Pass {
		return FailCheck("control (a key_type string no peer verifies): " + o.message)
	}
	m, err := identityNamingNoKeyType()
	if err != nil {
		return FailCheck(err.Error())
	}
	env, err := keyTypeAuthorEnv(client, m)
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if o := scoreNamed(client, env, 401, "authentication_failed", false, keyTypeAuthorNoneRef); o.Severity() != Pass {
		return FailCheck("an author whose system/peer names no key_type: " + o.message)
	}
	return PassCheck("an author naming no key_type → 401 authentication_failed; control (a key_type string no peer verifies) → 400 unsupported_key_type")
}

func probeKeyTypeGranterNamesNone(client *PeerClient) CheckOutcome {
	u, err := identityOfKeyType(unlistedKeyType, 32)
	if err != nil {
		return FailCheck(err.Error())
	}
	ctl, err := keyTypeGranterEnv(client, &u)
	if err != nil {
		return FailCheck("control: build: " + err.Error())
	}
	if o := scoreNamed(client, ctl, 400, "unsupported_key_type", true, keyTypeGranterNoneRef); o.Severity() != Pass {
		return FailCheck("control (a key_type string no peer verifies): " + o.message)
	}
	m, err := identityNamingNoKeyType()
	if err != nil {
		return FailCheck(err.Error())
	}
	env, err := keyTypeGranterEnv(client, &m)
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	if o := scoreNamed(client, env, 403, "capability_denied", false, keyTypeGranterNoneRef); o.Severity() != Pass {
		return FailCheck("a delegating link whose single-sig granter names no key_type: " + o.message)
	}
	return PassCheck("a single-sig granter naming no key_type → 403 capability_denied; control (a key_type string no peer verifies) → 400 unsupported_key_type")
}

func probeKeyTypeMulti(client *PeerClient) CheckOutcome {
	peerKP, _, err := harnessPeerKey(client)
	if err != nil {
		return SkipCheck("needs the peer's key to co-sign the root (M6): " + err.Error())
	}
	peerID, err := peerKP.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	m, err := unverifiableIdentity()
	if err != nil {
		return FailCheck(err.Error())
	}
	self := multiSigSigner{kp: client.Keypair(), identity: client.IdentityEntity()}
	peer := multiSigSigner{kp: peerKP, identity: peerID}
	listed := []hash.Hash{m.ContentHash, peer.identity.ContentHash, self.identity.ContentHash}
	build := func(signWith []multiSigSigner) (entity.Envelope, error) {
		env, root, err := buildMultiSigExecuteOpts(client, []multiSigSigner{peer, self}, 2, signWith, nil, "get", "system/type/system/peer", multiSigBuild{listed: listed})
		if err != nil {
			return entity.Envelope{}, err
		}
		sig, err := garbageSignatureBy(root.ContentHash, m.ContentHash)
		if err != nil {
			return entity.Envelope{}, err
		}
		env.Included[m.ContentHash] = m
		env.Included[sig.ContentHash] = sig
		return env, nil
	}
	ctl, err := build([]multiSigSigner{peer})
	if err != nil {
		return FailCheck("control: build: " + err.Error())
	}
	if o := scoreNamed(client, ctl, 403, "capability_denied", false, keyTypeMultiRef); o.Severity() != Pass {
		return FailCheck("control (the Ed25519 signer's signature removed): " + o.message)
	}
	env, err := build([]multiSigSigner{peer, self})
	if err != nil {
		return FailCheck("build: " + err.Error())
	}
	resp, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return FailCheck(err.Error())
	}
	if st, code, _, err := extractStatusAndCode(resp); err != nil || st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("a 2-of-3 root met by the peer and an Ed25519 signer, an ml-dsa-65 signer listed first with a signature carried, answered %d/%q (%v); want it admitted (%s)", st, code, err, keyTypeMultiRef))
	}
	return PassCheck("the ml-dsa-65 signer is not counted; the threshold met by the other two admits; control → 403 capability_denied")
}

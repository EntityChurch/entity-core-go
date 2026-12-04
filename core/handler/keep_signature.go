package handler

import (
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The refusals of system/signature:keep (core §6.2, post-0.8.3.30 C DRAFT 7
// item 3c), in the order keep checks them. The handler maps them to 400
// invalid_params, 400 signature_unverified, 400 unsupported_key_type and 404
// target_not_held.
var (
	ErrKeepInvalidParams   = errors.New("invalid_params")
	ErrSignatureUnverified = errors.New("signature_unverified")
	ErrUnsupportedKeyType  = errors.New("unsupported_key_type")
	ErrTargetNotHeld       = errors.New("target_not_held")
)

// KeptSignature is the outcome of a keep: the invariant pointer, and whether
// this keep stored anything (false when a signature that verifies there was
// already held).
type KeptSignature struct {
	Path   string
	Stored bool
}

// KeepSignature is system/signature:keep, in process: it stores sig at its
// invariant pointer, and stores nothing that does not verify.
//
// sig is a system/signature and identity a system/peer, each with its data
// exactly as carried: identity is judged as carried, its members as received
// and the hash of the entity whose data is that map (C DRAFT 7, A-K40-9). A
// decode-and-rebuild would drop a member it does not model and judge a
// different identity.
//
// The fields locate: the key is identity's, which must be the floor identity
// sig's `signer` names, and the pointer is /{its peer_id}/system/signature/
// {hex(target)}. The checks run in the order the draft fixes, and the first
// that fails is the answer (C DRAFT 6, A-K40-2): the request against its
// types → ErrKeepInvalidParams; identity is `signer`'s, exactly
// {public_key, key_type} → ErrSignatureUnverified; its key type is one this
// peer verifies → ErrUnsupportedKeyType; the bytes verify, strictly →
// ErrSignatureUnverified; the target is held → ErrTargetNotHeld. Everything
// the request alone decides comes before the one check that reads the peer.
//
// Held is a binding at a path or a retention a specification declares
// (store.Held), read from the durable store: never the request overlay, and
// never bare content-store presence (C DRAFT 6, A-K40-1). Where sig came from
// is not asked: verification is the whole admission. The identity is stored
// with the signature, so a later reader can verify a SHA-256-form signer.
//
// No keeper removes what this stores: a kept signature lasts while its target
// is held. The write is the peer's own, under this contract; no grant over a
// system/signature/ path is involved.
func (hctx *HandlerContext) KeepSignature(sig, identity entity.Entity) (KeptSignature, error) {
	if hctx.Store == nil || hctx.LocationIndex == nil {
		return KeptSignature{}, errors.New("keep signature: no store or tree in this context")
	}
	return Keep(store.DurableContent(hctx.Store), store.DurableIndex(hctx.LocationIndex), func(path string, h hash.Hash) error {
		_, err := hctx.TreeSet(path, h, "signature-keep")
		return err
	}, sig, identity)
}

// Keep is system/signature:keep's contract (KeepSignature) for a writer of
// the peer's own that runs outside any request, and so has no handler
// context: it reads durable and idx, and bind writes the pointer. The checks,
// their order and what is stored are KeepSignature's, which calls it.
func Keep(durable store.ContentStore, idx store.LocationIndex, bind func(path string, h hash.Hash) error, sig, identity entity.Entity) (KeptSignature, error) {
	if durable == nil || idx == nil || bind == nil {
		return KeptSignature{}, errors.New("keep signature: no store, tree or writer")
	}
	sd, id, err := keepRequestShape(sig, identity)
	if err != nil {
		return KeptSignature{}, err
	}
	idEnt, err := entity.NewEntityFormat(hash.AlgorithmSHA256, types.TypePeer, identity.Data)
	if err != nil || idEnt.ContentHash != sd.Signer || !floorMembers(identity.Data) {
		return KeptSignature{}, ErrSignatureUnverified
	}
	kt, ok := id.KeyTypeByte()
	if !ok || !crypto.Verifies(kt) {
		return KeptSignature{}, ErrUnsupportedKeyType
	}
	if !crypto.Verify(kt, id.PublicKey, sd.Target.Bytes(), sd.Signature) {
		return KeptSignature{}, ErrSignatureUnverified
	}
	if !store.Held(durable, idx, sd.Target) {
		return KeptSignature{}, ErrTargetNotHeld
	}
	pid, err := crypto.PeerIDFromPublicKey(id.PublicKey, kt)
	if err != nil {
		return KeptSignature{}, ErrSignatureUnverified
	}
	sigEnt, err := entity.NewEntityFormat(sig.ContentHash.Algorithm, types.TypeSignature, sig.Data)
	if err != nil {
		return KeptSignature{}, ErrKeepInvalidParams
	}

	path := types.InvariantSignaturePath(string(pid), sd.Target)
	if cur, bound := idx.Get(path); bound {
		if curEnt, ok := durable.Get(cur); ok && capability.IsSignatureBy(curEnt, idEnt, sd.Target) {
			return KeptSignature{Path: path}, nil
		}
	}
	for _, e := range []entity.Entity{idEnt, sigEnt} {
		if !durable.Has(e.ContentHash) {
			if _, err := durable.Put(e); err != nil {
				return KeptSignature{}, fmt.Errorf("keep signature %s: %w", sigEnt.ContentHash, err)
			}
		}
	}
	if err := bind(path, sigEnt.ContentHash); err != nil {
		return KeptSignature{}, fmt.Errorf("keep signature at %s: %w", path, err)
	}
	return KeptSignature{Path: path, Stored: true}, nil
}

// KeepAhead keeps sig over a statement its writer has stored and will bind
// next, for a writer that binds what is referenced before the reference that
// makes it reachable (publishedroot, a relay advertise): a reader that sees the
// statement can then always resolve its signature. keep refuses a target that
// is not held, so the statement is retained until the writer's binding holds
// it, and the binding is the event that ends that retention (companion DRAFT
// 8 item 6; DRAFT 9: a statement is not reachable before it is verifiable).
// The caller calls release once it has bound the statement, or has failed to.
// release is never nil.
func KeepAhead(durable store.ContentStore, idx store.LocationIndex, bind func(path string, h hash.Hash) error, sig, identity entity.Entity) (kept KeptSignature, release func(), err error) {
	release = func() {}
	sd, err := types.SignatureDataFromEntity(sig)
	if err != nil {
		return KeptSignature{}, release, ErrKeepInvalidParams
	}
	release, err = RetainAhead(durable, sd.Target)
	if err != nil {
		return KeptSignature{}, release, err
	}
	kept, err = Keep(durable, idx, bind, sig, identity)
	return kept, release, err
}

// keepRequestShape is keep's first check: sig is a system/signature with
// target, signer and signature bytes, and identity is a system/peer with a
// byte-string public_key and a text key_type. A member beyond those is not a
// shape failure; the next check refuses it.
func keepRequestShape(sig, identity entity.Entity) (types.SignatureData, types.PeerData, error) {
	if sig.Type != types.TypeSignature || identity.Type != types.TypePeer {
		return types.SignatureData{}, types.PeerData{}, ErrKeepInvalidParams
	}
	sd, err := types.SignatureDataFromEntity(sig)
	if err != nil || sd.Target.IsZero() || sd.Signer.IsZero() || len(sd.Signature) == 0 {
		return types.SignatureData{}, types.PeerData{}, ErrKeepInvalidParams
	}
	var members map[string]cbor.RawMessage
	if err := ecf.Decode(identity.Data, &members); err != nil {
		return types.SignatureData{}, types.PeerData{}, ErrKeepInvalidParams
	}
	var id types.PeerData
	pk, okPK := members["public_key"]
	kt, okKT := members["key_type"]
	if !okPK || !okKT || ecf.Decode(pk, &id.PublicKey) != nil || ecf.Decode(kt, &id.KeyType) != nil {
		return types.SignatureData{}, types.PeerData{}, ErrKeepInvalidParams
	}
	return sd, id, nil
}

// floorMembers reports whether the identity map as carried has exactly the
// members {public_key, key_type} (§3.5, "two fields and not three").
func floorMembers(data cbor.RawMessage) bool {
	var members map[string]cbor.RawMessage
	if ecf.Decode(data, &members) != nil || len(members) != 2 {
		return false
	}
	_, pk := members["public_key"]
	_, kt := members["key_type"]
	return pk && kt
}

// KeepChain is what a handler that stores authority for later keeps (core
// §6.5's second bullet; companion DRAFT 7 item 20): every link of chain,
// stored and retained, and then, through keep, each link's signatures by the
// signers its granter entitles, each with its signer's identity, which keep
// stores. No identity is stored as a separate step (companion DRAFT 5 dropped
// it). Links are stored first, so each signature's target is held when kept.
// A granter's signature that is not carried is not an error: it may already be
// kept, or be fetched later. A carried signature by anyone else is not kept.
//
// The links are retained under effect (store.EffectAt), the stored authority
// that relies on them, and the event that ends that authority releases them
// (ReleaseEffect; companion DRAFT 8 item 20). A link another effect retains
// stays held.
func (hctx *HandlerContext) KeepChain(chain []entity.Entity, effect string) error {
	if hctx.Store == nil || hctx.LocationIndex == nil {
		return errors.New("keep chain: no store or tree in this context")
	}
	durable := store.DurableContent(hctx.Store)
	put := func(e entity.Entity) error {
		if durable.Has(e.ContentHash) {
			return nil
		}
		_, err := durable.Put(e)
		return err
	}
	type link struct {
		hash    hash.Hash
		signers []hash.Hash
	}
	var links []link
	for _, l := range chain {
		if err := put(l); err != nil {
			return fmt.Errorf("keep chain: store link %s: %w", l.ContentHash, err)
		}
		// The stored chain is a retention this handler's specification
		// declares, so each link is held (C DRAFT 6) and its signatures can
		// be kept over it.
		if err := store.Retain(durable, l.ContentHash, effect); err != nil {
			return fmt.Errorf("keep chain: retain link %s: %w", l.ContentHash, err)
		}
		data, err := types.CapabilityTokenDataFromEntity(l)
		if err != nil {
			continue
		}
		var signers []hash.Hash
		if g, single := data.Granter.SingleHash(); single {
			signers = []hash.Hash{g}
		} else if mg, ok := data.Granter.Multi(); ok {
			signers = mg.Signers
		}
		links = append(links, link{l.ContentHash, signers})
	}
	for _, l := range links {
		for _, s := range l.signers {
			if _, err := hctx.KeepCarriedSignature(l.hash, s); err != nil {
				return fmt.Errorf("keep chain: link %s: %w", l.hash, err)
			}
		}
	}
	return nil
}

// KeepCapability is KeepChain for cap's whole authority chain, its parents
// resolved from this request's `included`, then the store.
func (hctx *HandlerContext) KeepCapability(cap entity.Entity, effect string) error {
	chain, err := capability.CollectAuthorityChain(cap, func(h hash.Hash) (entity.Entity, bool) {
		if e, ok := hctx.Included[h]; ok && e.ContentHash == h {
			return e, true
		}
		if hctx.Store == nil {
			return entity.Entity{}, false
		}
		return hctx.Store.Get(h)
	})
	if err != nil {
		return fmt.Errorf("keep capability %s: %w", cap.ContentHash, err)
	}
	return hctx.KeepChain(chain, effect)
}

// ReleaseEffect is a stored authority's end event (companion DRAFT 8 item 20):
// it ends the retentions effect declared. What another effect retains, or a
// path binds, stays held. Kept signatures are not unbound: a signature lasts
// while its target is held, and collecting one whose target is no longer held
// is the implementation's choice (core §6.2).
func (hctx *HandlerContext) ReleaseEffect(effect string) error {
	if hctx.Store == nil {
		return errors.New("release: no store in this context")
	}
	return store.Release(store.DurableContent(hctx.Store), effect)
}

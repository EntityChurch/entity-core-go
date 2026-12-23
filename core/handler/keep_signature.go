package handler

import (
	"errors"
	"fmt"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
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

// The further refusals of a remote caller's keep (DRAFT 1 §2.4, X-2): the
// resource's §3.3 cardinality codes, and 403 capability_denied when the
// caller's presented capability does not authorize system/tree:get on P.
var (
	ErrPathRequired       = errors.New("path_required")
	ErrAmbiguousResource  = errors.New("ambiguous_resource")
	ErrMalformedResource  = errors.New("malformed_resource")
	ErrKeepCannotReadPath = errors.New("capability_denied")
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

// KeepAtCallersRequest is system/signature:keep for a remote caller (DRAFT
// 2 §2.4, X-2): an EXECUTE whose author is not this peer
// (capability.AtCallersRequest). keep answers held only at a path the caller
// may read, so its last answer is one `get P` would already have given. In
// order, the first failure is the answer: the request's shape →
// ErrKeepInvalidParams; the request's resource names exactly one concrete
// path P → ErrPathRequired / ErrAmbiguousResource / ErrMalformedResource
// (§3.3, on the effective targets); `signer` is the request's author and P
// is under no system/signature/ path → ErrKeepInvalidParams; identity, key
// type and bytes as KeepSignature; the caller's presented capability
// authorizes system/tree:get on P, its resources read in its granter's frame
// (§5.5a surface 3), and system/tree's serve bound (DRAFT 2) →
// ErrKeepCannotReadPath; the entity bound at P, in the durable tree, is the
// one `target` names → ErrTargetNotHeld. Every check before the last reads
// the request, the caller's capability and the serve bound, never the peer's
// state. A retention does not hold a target for a remote caller, and
// a signature pointer is never a held location, so a kept signature is never
// itself kept at a remote caller's request. The pointer is the author's,
// since signer is the author.
func (hctx *HandlerContext) KeepAtCallersRequest(sig, identity entity.Entity) (KeptSignature, error) {
	if hctx.Store == nil || hctx.LocationIndex == nil {
		return KeptSignature{}, errors.New("keep signature: no store or tree in this context")
	}
	durable, idx := store.DurableContent(hctx.Store), store.DurableIndex(hctx.LocationIndex)
	var p string
	return keep(durable, idx, func(path string, h hash.Hash) error {
		_, err := hctx.TreeSet(path, h, "signature-keep")
		return err
	}, sig, identity, keepGate{
		afterShape: func(sd types.SignatureData) error {
			subject, err := resourceSubject(hctx.EffectiveTargets())
			if err != nil {
				return err
			}
			p = subject
			if hctx.AuthorHash.IsZero() || sd.Signer != hctx.AuthorHash || underSignatureSubtree(p, hctx.LocalPeerID) {
				return ErrKeepInvalidParams
			}
			return nil
		},
		afterVerify: func() error {
			if !hctx.callerMayGet(p) {
				return ErrKeepCannotReadPath
			}
			return nil
		},
		held: func(t hash.Hash) (bool, error) {
			bound, ok := idx.Get(p)
			return ok && bound == t, nil
		},
	})
}

// callerMayGet is the remote keep's reach check (post-0.8.3.31-A DRAFT 2
// §2.4): a system/tree:get of path by this caller would pass
// check_caller_path (§6.3) — the authority the keep runs under
// (ActAuthority: the presented capability, else a sub-dispatching handler's
// own grant; B-466), its resources read in its granter's frame, AND system/tree's serve bound, which is system/tree's
// and not this handler's (ServeBoundOf). DRAFT 1 read the capability alone,
// so a system/tree bound narrower than the caller's grant answered held where
// `get P` refuses. No capability, one that does not decode, a granter that
// does not resolve, or a system/tree bound this context cannot read refuses:
// an unknown bound is never "no ceiling".
func (hctx *HandlerContext) callerMayGet(path string) bool {
	authority, own := hctx.ActAuthority()
	if own {
		return false
	}
	capData, err := capability.DecodeCapability(authority)
	if err != nil {
		return false
	}
	frame, err := hctx.callerGranterFrame(capData)
	if err != nil {
		return false
	}
	if hctx.ServeBoundOf == nil {
		return false
	}
	bound, err := hctx.ServeBoundOf("system/tree")
	if err != nil || bound == nil {
		return false
	}
	return capability.CheckCallerPath("get", path, capData, types.CapabilityTokenData{Grants: bound}, "system/tree", hctx.LocalPeerID, frame)
}

// underSignatureSubtree reports whether path is under any peer's
// system/signature/ subtree (DRAFT 1 §2.3 rule 5).
func underSignatureSubtree(path string, localPeerID crypto.PeerID) bool {
	rest := strings.TrimPrefix(capability.Canonicalize(path, localPeerID), "/")
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return false
	}
	return strings.HasPrefix(rest[i+1:], "system/signature/")
}

// Keep is system/signature:keep's contract (KeepSignature) for a writer of
// the peer's own that runs outside any request, and so has no handler
// context: it reads durable and idx, and bind writes the pointer. The checks,
// their order and what is stored are KeepSignature's, which calls it.
func Keep(durable store.ContentStore, idx store.LocationIndex, bind func(path string, h hash.Hash) error, sig, identity entity.Entity) (KeptSignature, error) {
	return keep(durable, idx, bind, sig, identity, keepGate{held: func(t hash.Hash) (bool, error) { return store.Held(durable, idx, t) }})
}

// keepGate is what differs between the two roads into keep (DRAFT 1 §2.3).
// afterShape runs after the request's shape and before the identity;
// afterVerify after the bytes verify and before held; held is the last
// check. The peer's own keep sets only held (store.Held).
type keepGate struct {
	afterShape  func(sd types.SignatureData) error
	afterVerify func() error
	held        func(target hash.Hash) (bool, error)
}

func keep(durable store.ContentStore, idx store.LocationIndex, bind func(path string, h hash.Hash) error, sig, identity entity.Entity, gate keepGate) (KeptSignature, error) {
	if durable == nil || idx == nil || bind == nil || gate.held == nil {
		return KeptSignature{}, errors.New("keep signature: no store, tree, writer or held test")
	}
	sd, id, err := keepRequestShape(sig, identity)
	if err != nil {
		return KeptSignature{}, err
	}
	if gate.afterShape != nil {
		if err := gate.afterShape(sd); err != nil {
			return KeptSignature{}, err
		}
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
	if gate.afterVerify != nil {
		if err := gate.afterVerify(); err != nil {
			return KeptSignature{}, err
		}
	}
	// A store that cannot say whether the target is held refuses with a
	// storage error: keep acts on neither answer it could not establish
	// (core -K K8; workbench-go K-4).
	held, err := gate.held(sd.Target)
	if err != nil {
		return KeptSignature{}, ecerrors.Storage("keep signature: held", err)
	}
	if !held {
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
	chain, err := capability.CollectAuthorityChain(cap, hctx.ChainResolver())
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

// ChainResolver resolves a capability chain's links as the request sees them:
// the request's `included`, an entry only under the hash it recomputes to,
// then the store (the request's view).
func (hctx *HandlerContext) ChainResolver() capability.EntityResolver {
	return func(h hash.Hash) (entity.Entity, bool) {
		if e, ok := hctx.Included[h]; ok && e.ContentHash == h {
			return e, true
		}
		if hctx.Store == nil {
			return entity.Entity{}, false
		}
		return hctx.Store.Get(h)
	}
}

// MintCaveats is core -N rule 4 for a mint this dispatch makes under
// presented (§6.2 Mints at a caller's request; §5.7 mint_caveats), its chain
// resolved through ChainResolver: what the minted authority carries, or
// capability.ErrMintCaveatDenied (403 capability_denied). The caller applies
// the empty-grants exemption.
func (hctx *HandlerContext) MintCaveats(presented entity.Entity, createdAt uint64) (capability.MintCarry, error) {
	return capability.MintCaveatsFor(presented, hctx.ChainResolver(), createdAt)
}

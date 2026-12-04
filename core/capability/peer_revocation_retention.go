package capability

import (
	"encoding/hex"
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// KeyHoldsAuthority is S-9's retention test (core rev 5): whether the key
// whose system/peer hash is `peer` holds authority here that a fresh identity
// does not get, so that its revocation is bound rather than cached. It does
// when it is named in a policy or deny entry, or holds or granted a
// capability link bound under system/capability/grants/ (go's reading of "a
// stored capability link": the content store holds every envelope's
// `included`, so presence there is evidence any caller can manufacture). A
// live session, a record, the floor, and a floor-minted capability — anything
// any fresh identity gets — confer nothing: rev 4 counted a live session, and
// that let any identity grow the permanent store.
//
// go keeps no S-10 floors in core, so "signed a statement whose floor the
// peer keeps" has nothing to consult. Durable and expiring authority are both
// bound; go performs no discards yet, and keeping everything is safe.
func KeyHoldsAuthority(cs store.ContentStore, li store.LocationIndex, peer hash.Hash) bool {
	if li == nil || peer.IsZero() {
		return false
	}
	if li.Has(types.PeerDenyPath(peer)) {
		return true
	}
	if cs == nil {
		return false
	}
	// Core rev 7 S-9: an exact-match policy entry counts only with non-empty
	// `grants` — the `default` entry, and an entry that withdraws authority,
	// name no one.
	if h, ok := li.Get("system/capability/policy/" + hex.EncodeToString(peer.Bytes())); ok {
		if ent, ok := cs.Get(h); ok {
			var entry types.CapabilityPolicyEntryData
			if ecf.Decode(ent.Data, &entry) == nil && len(entry.Grants) > 0 {
				return true
			}
		}
	}
	for _, e := range li.List(CapabilityGrantsRoot + "/") {
		ent, ok := cs.Get(e.Hash)
		if !ok || ent.Type != types.TypeCapToken {
			continue
		}
		if LinkNamesKey(ent, peer) {
			return true
		}
	}
	// Core rev 9 S-9 names "a held group" in the configuration tier.
	for _, e := range li.List(types.MultiGrantersRoot + "/") {
		ent, ok := cs.Get(e.Hash)
		if !ok || ent.Type != types.TypeMultiGranterGroup {
			continue
		}
		var g types.MultiGranterGroup
		if ecf.Decode(ent.Data, &g) != nil {
			continue
		}
		for _, s := range g.Signers {
			if s == peer {
				return true
			}
		}
	}
	if extensionConfigNames(li, peer) {
		return true
	}
	return KeyHasBoundStatements(cs, li, peer)
}

// KeyHasBoundStatements reports whether a signature by peer is bound at one of
// its invariant-pointer slots here. Rev 9 S-10 binds the verified signatures an
// operation's `included` carries over the entity it binds, and such a
// statement goes on counting (§7.8 (a)) until its key is revoked. A revocation
// of that key held only in S-9's evictable cache would, once evicted, let the
// bound statements count again — which is not "nothing a fresh identity could
// not already have here". go binds such a revocation (routed to arch as G-1 in
// ROUTING-2026-10-09-a-entity-system-architecture-revision-9-built-...).
func KeyHasBoundStatements(cs store.ContentStore, li store.LocationIndex, peer hash.Hash) bool {
	if cs == nil || li == nil {
		return false
	}
	ent, ok := cs.Get(peer)
	if !ok {
		return false
	}
	pd, err := types.PeerDataFromEntity(ent)
	if err != nil {
		return false
	}
	kt, ok := pd.KeyTypeByte()
	if !ok {
		return false
	}
	pid, err := crypto.PeerIDFromPublicKey(pd.PublicKey, kt)
	if err != nil {
		return false
	}
	prefix := "/" + string(pid) + "/system/signature/"
	if lp, ok := li.(interface{ LenPrefix(string) int }); ok {
		return lp.LenPrefix(prefix) > 0
	}
	return len(li.List(prefix)) > 0
}

// LinkNamesKey reports whether a capability link's grantee or single granter
// is peer. A multi-granter root's constituents are not named: a revoked
// constituent costs one signature, not the root (S-7).
func LinkNamesKey(capEnt entity.Entity, peer hash.Hash) bool {
	data, err := types.CapabilityTokenDataFromEntity(capEnt)
	if err != nil {
		return false
	}
	if data.Grantee == peer {
		return true
	}
	g, single := data.Granter.SingleHash()
	return single && g == peer
}

// BindPeerRevocation stores a verified revocation, its signature and the key's
// identity, binds the signature at the key's invariant-pointer slot if it is
// not already there, and binds the revocation in the grow-only subtree —
// after PeerRevocationBindable, the same check the tree's own guard applies.
// It reports whether a new binding was made.
func BindPeerRevocation(cs store.ContentStore, li store.LocationIndex, localPeerID string, rev CachedRevocation) bool {
	if cs == nil || li == nil {
		return false
	}
	var rd types.PeerRevocationData
	if ecf.Decode(rev.Revocation.Data, &rd) != nil || rd.Peer != rev.Peer.ContentHash {
		return false
	}
	path := types.PeerRevocationPath(rd.Peer)
	if li.Has(path) {
		return false
	}
	pd, err := types.PeerDataFromEntity(rev.Peer)
	if err != nil {
		return false
	}
	kt, ok := pd.KeyTypeByte()
	if !ok {
		return false
	}
	pid, err := crypto.PeerIDFromPublicKey(pd.PublicKey, kt)
	if err != nil {
		return false
	}
	sd, err := types.SignatureDataFromEntity(rev.Signature)
	if err != nil || sd.Target != rev.Revocation.ContentHash || sd.Signer != rd.Peer ||
		!crypto.Verify(kt, pd.PublicKey, rev.Revocation.ContentHash.Bytes(), sd.Signature) {
		return false
	}
	for _, e := range []entity.Entity{rev.Signature, rev.Peer, rev.Revocation} {
		if _, err := cs.Put(e); err != nil {
			return false
		}
	}
	slot := types.InvariantSignaturePath(string(pid), rev.Revocation.ContentHash)
	if !li.Has(slot) {
		if err := li.Set(slot, rev.Signature.ContentHash); err != nil {
			return false
		}
	}
	if !PeerRevocationBindable(cs, li, path, localPeerID, rev.Revocation.ContentHash) {
		return false
	}
	return li.Set(path, rev.Revocation.ContentHash) == nil
}

// KeysGainingAuthority names the keys a successful bind of h at path gives
// authority here (core rev 5 S-9): a policy entry's key, or a capability
// link's grantee and single granter bound under system/capability/grants/. A
// cached revocation of such a key is then bound.
func KeysGainingAuthority(cs store.ContentStore, path, localPeerID string, h hash.Hash) []hash.Hash {
	// Core rev 9 S-10: a bound signature makes its signer's revocation one
	// this peer keeps (KeyHasBoundStatements). A slot is under its signer's
	// namespace, local or foreign.
	if _, _, ok := SignatureSlot(path, localPeerID); ok {
		if cs == nil {
			return nil
		}
		if ent, ok := cs.Get(h); ok && ent.Type == types.TypeSignature {
			if sd, err := types.SignatureDataFromEntity(ent); err == nil && !sd.Signer.IsZero() {
				return []hash.Hash{sd.Signer}
			}
		}
		return nil
	}
	rel := path
	if strings.HasPrefix(rel, "/") {
		prefix := "/" + localPeerID + "/"
		if !strings.HasPrefix(rel, prefix) {
			return nil
		}
		rel = rel[len(prefix):]
	}
	switch {
	case strings.HasPrefix(rel, "system/capability/policy/"):
		raw, err := hex.DecodeString(strings.TrimPrefix(rel, "system/capability/policy/"))
		if err != nil {
			return nil
		}
		if k, err := hash.FromBytes(raw); err == nil {
			return []hash.Hash{k}
		}
	case strings.HasPrefix(rel, CapabilityGrantsRoot+"/"):
		if cs == nil {
			return nil
		}
		ent, ok := cs.Get(h)
		if !ok || ent.Type != types.TypeCapToken {
			return nil
		}
		data, err := types.CapabilityTokenDataFromEntity(ent)
		if err != nil {
			return nil
		}
		keys := []hash.Hash{data.Grantee}
		if g, single := data.Granter.SingleHash(); single {
			keys = append(keys, g)
		}
		return keys
	}
	return extensionKeysAt(rel)
}

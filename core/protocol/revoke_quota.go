package protocol

import (
	"encoding/binary"
	"encoding/hex"
	"sync"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// DefaultRevokeQuota is this peer's declared quota, per chosen party, on the
// durable writes a request causes beyond its operation's own effect (core
// S-7's durable-write bound, rev 7) when Dispatcher.RevokeQuota is 0.
const DefaultRevokeQuota = 1024

// quotaState is S-7's durable-write bound (core rev 7): every durable write a
// request causes beyond its operation's own authorized effect — a signature
// bound by ingestion (S-10), a case-(b) marker, a withdrawal, a peer
// revocation bound because a chain names its key (S-9) — is made only on
// behalf of a party the operator chose, and counted against that party's
// quota. Past it: 429 rate_limited. For anyone else the state is
// request-scoped or held in a bounded cache, and never bound.
//
// The counts are durable private state (rev 6 #5, S-5's "Private state"):
// kept in LocalState under quotaKeyPrefix, never in the tree. Markers and
// withdrawals also record their payer in `charged_to`; signature bindings and
// peer revocations cannot (each is its signer's own statement), so the count
// is the one record that covers all four.
type quotaState struct {
	mu     sync.Mutex
	loaded bool
	counts map[hash.Hash]uint64
}

const quotaKeyPrefix = "s7-quota/"

func (d *Dispatcher) quota() *quotaState {
	d.rqOnce.Do(func() {
		d.rq = &quotaState{counts: map[hash.Hash]uint64{}}
	})
	return d.rq
}

func (d *Dispatcher) revokeQuotaLimit() uint64 {
	if d.RevokeQuota > 0 {
		return uint64(d.RevokeQuota)
	}
	return DefaultRevokeQuota
}

func (d *Dispatcher) quotaLoad(q *quotaState) {
	if q.loaded {
		return
	}
	q.loaded = true
	ls := d.localState()
	for _, k := range ls.ListState(quotaKeyPrefix) {
		raw, err := hex.DecodeString(k[len(quotaKeyPrefix):])
		if err != nil {
			continue
		}
		h, err := hash.FromBytes(raw)
		if err != nil {
			continue
		}
		if v, ok := ls.GetState(k); ok && len(v) == 8 {
			q.counts[h] = binary.BigEndian.Uint64(v)
		}
	}
}

// quotaAdmits reports whether payer may make n more durable writes.
func (d *Dispatcher) quotaAdmits(payer hash.Hash, n int) bool {
	if n <= 0 {
		return true
	}
	q := d.quota()
	q.mu.Lock()
	defer q.mu.Unlock()
	d.quotaLoad(q)
	return q.counts[payer]+uint64(n) <= d.revokeQuotaLimit()
}

// quotaCharge counts n durable writes against payer, if they fit, and
// persists the count before reporting success — before the write it pays for,
// so a crash between the two over-counts, which can only refuse earlier.
func (d *Dispatcher) quotaCharge(payer hash.Hash, n int) bool {
	if n <= 0 {
		return true
	}
	q := d.quota()
	q.mu.Lock()
	defer q.mu.Unlock()
	d.quotaLoad(q)
	next := q.counts[payer] + uint64(n)
	if next > d.revokeQuotaLimit() {
		return false
	}
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], next)
	if err := d.localState().PutState(quotaKeyPrefix+hex.EncodeToString(payer.Bytes()), v[:]); err != nil {
		return false
	}
	q.counts[payer] = next
	return true
}

// policyChosen reports whether key is named by an EXACT-MATCH policy entry
// with non-empty `grants` (core rev 7 S-7's first kind of operator-chosen
// grantee). The `default` entry names no one, and an entry whose grants are
// empty is a withdrawal of authority, not a choice. Both spellings of an
// exact match are read: the canonical hex, and the Base58 peer_id an operator
// may have configured before first contact (§3.6 rule 3).
func (d *Dispatcher) policyChosen(key hash.Hash, included map[hash.Hash]entity.Entity) bool {
	if key.IsZero() || d.LocationIndex == nil || d.Store == nil {
		return false
	}
	paths := []string{"system/capability/policy/" + hex.EncodeToString(key.Bytes())}
	idEnt, ok := d.Store.Get(key)
	if !ok && included != nil {
		idEnt, ok = included[key]
		ok = ok && idEnt.ContentHash == key
	}
	if ok {
		if pd, err := types.PeerDataFromEntity(idEnt); err == nil {
			if kt, ok := pd.KeyTypeByte(); ok {
				if pid, err := crypto.PeerIDFromPublicKey(pd.PublicKey, kt); err == nil {
					paths = append(paths, "system/capability/policy/"+string(pid))
				}
			}
		}
	}
	for _, p := range paths {
		h, ok := d.LocationIndex.Get(p)
		if !ok {
			continue
		}
		ent, ok := d.Store.Get(h)
		if !ok {
			continue
		}
		var entry types.CapabilityPolicyEntryData
		if ecf.Decode(ent.Data, &entry) == nil && len(entry.Grants) > 0 {
			return true
		}
	}
	return false
}

// rootBoundByOperator reports whether root — a link this peer granted — is
// bound in this peer's own tree (core rev 7 S-7's second kind of chosen
// grantee: "the grantee of a root link this peer bound by an act of its
// operator"; rev 6 #4: bound = capability_path_for returns a path). The
// floor's mints are never bound: a session's capability lives in its session
// record, and capability:request returns its token without binding it. The
// observational index is consulted first; go's directory convention,
// system/capability/grants/, is scanned after it, so the answer survives a
// restart that emptied the index.
func (d *Dispatcher) rootBoundByOperator(root hash.Hash) bool {
	if d.CapabilityIndex != nil {
		if _, ok := d.CapabilityIndex.PathFor(root); ok {
			return true
		}
	}
	if d.LocationIndex == nil {
		return false
	}
	for _, e := range d.LocationIndex.List(capability.CapabilityGrantsRoot + "/") {
		if e.Hash == root {
			return true
		}
	}
	return false
}

// chainPayer decides who a durable write made possible by target's chain is
// charged to (core rev 7 S-7, "Who is charged"): the chain's ROOT GRANTEE,
// when that grantee is a party the operator chose. chosen=false means the
// chain is rooted at no one the operator chose — floor-minted, in the rev 7
// sense — and makes no durable write: the write is request-scoped or cached.
//
// A grantee is operator-chosen when (1) it is named by an exact-match policy
// entry with non-empty grants; (2) the root is a single-granter link this
// peer bound by an act of its operator; or (3) it is this peer itself. go also
// reads (4), the grantee of a multi-granter root that verifies here: M6
// requires this peer's own signature on it, and S-11 (1) lets this peer sign
// only for a group it holds, so that signature is the operator's choice of
// the grant — the reason rev 7 gives for counting a constituent of such a
// root. Routed to arch as a reading, not assumed to be text.
//
// The chain is resolved from `included` (rehashed) then the store; a chain
// that does not resolve has nobody to charge.
func (d *Dispatcher) chainPayer(target entity.Entity, included map[hash.Hash]entity.Entity) (hash.Hash, bool) {
	resolve := func(h hash.Hash) (entity.Entity, bool) {
		if e, ok := included[h]; ok && e.ContentHash == h {
			return e, true
		}
		if d.Store != nil {
			return d.Store.Get(h)
		}
		return entity.Entity{}, false
	}
	chain, err := capability.CollectAuthorityChain(target, resolve)
	if err != nil || len(chain) == 0 {
		return hash.Hash{}, false
	}
	rootEnt := chain[len(chain)-1]
	root, err := types.CapabilityTokenDataFromEntity(rootEnt)
	if err != nil || root.Grantee.IsZero() {
		return hash.Hash{}, false
	}
	if !d.LocalIdentityHash.IsZero() && root.Grantee == d.LocalIdentityHash {
		return root.Grantee, true
	}
	if d.policyChosen(root.Grantee, included) {
		return root.Grantee, true
	}
	if _, multi := root.Granter.Multi(); multi {
		return root.Grantee, capability.VerifyChainForRevoke(rootEnt, included, d.LocalPeerID) == nil
	}
	if d.rootBoundByOperator(rootEnt.ContentHash) {
		return root.Grantee, true
	}
	return hash.Hash{}, false
}

func (d *Dispatcher) peerRevocationCache() *capability.PeerRevocationCache {
	d.prOnce.Do(func() {
		if d.PeerRevocations == nil {
			d.PeerRevocations = capability.NewPeerRevocationCache(0)
		}
	})
	return d.PeerRevocations
}

func (d *Dispatcher) markerCache() *capability.MarkerCache {
	d.mcOnce.Do(func() {
		if d.MarkerCache == nil {
			d.MarkerCache = capability.NewMarkerCache(0)
		}
	})
	return d.MarkerCache
}

// withdrawalLocal is what a withdrawal's acceptance needs from this peer
// (core rev 7 S-7): its identity, whether it holds a root's group, and
// whether it has signed a root in its own tree.
func (d *Dispatcher) withdrawalLocal() capability.WithdrawalLocal {
	return capability.WithdrawalLocal{
		PeerID:   d.LocalPeerID,
		Identity: d.LocalIdentityHash,
		GroupHeld: func(mg types.MultiGranter) bool {
			return capability.GroupHeld(d.LocationIndex, d.Store, mg)
		},
		SignedHere: func(root hash.Hash) bool {
			return capability.SignedByLocal(d.LocationIndex, d.Store, root, d.LocalIdentityHash)
		},
	}
}

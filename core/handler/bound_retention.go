package handler

import (
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// A retention ends when the authority it serves is no longer bound
// (companion DRAFT 9 item 6): by the extension's own ending operation, by a
// plain removal of the authority's binding, or by a write that replaces it.
// The release follows the write that ends the binding, never precedes it, so a
// write that fails leaves the bound authority holding what it held, and a
// target the replacing authority also retains stays held.
//
// go names each retention by the path that binds the authority AND the
// authority itself (store.BoundEffect): one generation per authority bound at
// a path. An installer retains its chain under the new generation BEFORE it
// binds (BeginBoundRetention), and then:
//
//   - the write commits → every other generation at the path ends (Bound,
//     and RetentionEndObserver on the committed change);
//   - the write fails → the new generation ends, unless the path already
//     binds that same authority (Abandon); the old generation is untouched;
//   - any later committed change at the path — a plain tree:put removal, a
//     replacement by anything — ends every generation but the one naming the
//     authority the path now binds (RetentionEndObserver).
//
// The authority is not the bound entity's hash: an installation is rebound
// with a new status (a frozen COMPUTE subgraph, a CONTINUATION's decremented
// remaining_executions, a SUBSCRIPTION renewal that changes only its limits)
// and stays the same authority. BoundAuthority says what it is, per type.

// InstallationAuthority names a COMPUTE installation's authority: the
// subgraph record install wrote, every member of it but its status. A freeze
// rebinds the record with a new status and stays the same authority. A record
// that names the same grant beside a result path, a root or a sealed set of
// another's choosing is another authority, and no generation exists under it
// unless install wrote it: that is what arms a record (binding-admits Am. 7
// §20.1, "only a record the validating operation itself wrote arms anything").
// Until 2026-12-10 the name was the grant and the expression alone, so a
// record planted by tree put beside a retained installation token passed.
// "" for a record that does not encode.
func InstallationAuthority(d types.ComputeSubgraphData) string {
	d.Status = ""
	ent, err := d.ToEntity()
	if err != nil {
		return ""
	}
	return "compute:" + ent.ContentHash.String()
}

// DeliveryAuthority names a SUBSCRIPTION's authority: its deliver_token, and
// the capability its subscriber carried (A-67 DRAFT 3 Amendment 1 §13.1),
// whose chain the subscription keeps beside the token's. A renewal that
// changes either is a different authority, so the chain it replaced ends.
func DeliveryAuthority(token, subscriberCap hash.Hash) string {
	if subscriberCap.IsZero() {
		return "subscription:" + token.String()
	}
	return "subscription:" + token.String() + "/" + subscriberCap.String()
}

// ContinuationAuthority names a CONTINUATION's authority: the record install
// wrote, every member of it but those its life changes — a forward
// continuation's remaining_executions; a join's remaining_executions and its
// round (received, received_status, round_started_ms, round_id). Its
// dispatch_capability beside a target, an operation, params or a deliver_to
// of another's choosing is another authority, and no generation exists under
// it unless install wrote it: that is what arms a record (the never-armed
// row, binding-admits Am. 1 §4, as Am. 7 §20.1 sharpens it). Until
// 2026-12-10 the name was the dispatch_capability alone, so a record planted
// by tree put beside a retained capability advanced. "" for an entity that is
// neither, or does not decode.
func ContinuationAuthority(e entity.Entity) string {
	var norm entity.Entity
	var err error
	switch e.Type {
	case types.TypeContinuation:
		d, derr := types.ContinuationDataFromEntity(e)
		if derr != nil || d.DispatchCapability.IsZero() {
			return ""
		}
		d.RemainingExecutions = nil
		norm, err = d.ToEntity()
	case types.TypeContinuationJoin:
		d, derr := types.ContinuationJoinDataFromEntity(e)
		if derr != nil || d.DispatchCapability.IsZero() {
			return ""
		}
		d.RemainingExecutions, d.Received, d.ReceivedStatus, d.RoundStartedMs, d.RoundID = nil, nil, nil, nil, 0
		norm, err = d.ToEntity()
	default:
		return ""
	}
	if err != nil {
		return ""
	}
	return "continuation:" + norm.ContentHash.String()
}

// GrantAuthority names the authority `register` stores at a caller's
// request: the handler's grant, minted under the registrant's capability
// (core §6.2, S-15 rule 3). Bound at system/capability/grants/{pattern}.
func GrantAuthority(mintedUnder hash.Hash) string {
	return "register:" + mintedUnder.String()
}

// PolicyAuthority names the authority `configure` stores at a caller's
// request: a policy entry minted under the caller's capability (core
// §6.9a). Bound at the entry's policy path.
func PolicyAuthority(mintedUnder hash.Hash) string {
	return "configure:" + mintedUnder.String()
}

// ApplyAuthority names the authority a REVISION `applying` record keeps: the
// capability the apply ran under (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-
// NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX §3j.2), whose chain the record's
// completion re-verifies. It is named by the RECORD's content hash, not the
// capability's alone: a generation under it exists only because REVISION
// wrote that exact record (prefix, version, from and capability), so a record
// written or altered by anyone else has none, and its completion binds nothing.
// Bound at system/revision/{H}/applying.
func ApplyAuthority(record hash.Hash) string {
	return "revision-apply:" + record.String()
}

// BoundAuthority reports the authority e binds, for an entity whose binding
// is a stored authority a retention serves; ok is false for any other entity.
// The core's own retentions end by the same rule as an extension's (core C
// DRAFT 10 item 3c): a grant or policy entry minted under a caller's
// capability is the authority its chain's retention serves, and one the peer
// minted for itself serves none.
func BoundAuthority(e entity.Entity) (string, bool) {
	switch e.Type {
	case types.TypeCapToken:
		d, err := types.CapabilityTokenDataFromEntity(e)
		if err != nil || d.MintedUnder == nil || d.MintedUnder.IsZero() {
			return "", false
		}
		return GrantAuthority(*d.MintedUnder), true
	case types.TypeCapPolicyEntry:
		d, err := types.CapabilityPolicyEntryDataFromEntity(e)
		if err != nil || d.MintedUnder == nil || d.MintedUnder.IsZero() {
			return "", false
		}
		return PolicyAuthority(*d.MintedUnder), true
	case types.TypeIdentityPeerConfig:
		var d types.IdentityPeerConfigData
		if ecf.Decode(e.Data, &d) != nil {
			return "", false
		}
		return capability.PeerConfigAuthority(e.ContentHash), true
	case types.TypeComputeSubgraph:
		var d types.ComputeSubgraphData
		if ecf.Decode(e.Data, &d) != nil || d.InstallationGrant.IsZero() {
			return "", false
		}
		a := InstallationAuthority(d)
		return a, a != ""
	case types.TypeSubscription:
		d, err := types.SubscriptionDataFromEntity(e)
		if err != nil || d.DeliverToken.IsZero() {
			return "", false
		}
		return DeliveryAuthority(d.DeliverToken, d.SubscriberCapability), true
	case types.TypeRevisionApplying:
		var d types.RevisionApplyingData
		if ecf.Decode(e.Data, &d) != nil || d.Capability.IsZero() {
			return "", false
		}
		return ApplyAuthority(e.ContentHash), true
	case types.TypeContinuation, types.TypeContinuationJoin:
		a := ContinuationAuthority(e)
		return a, a != ""
	}
	return "", false
}

// RetentionEndObserver is the commit observer that ends a bound authority's
// retention at the write that unbinds it (store.NotifyingLocationIndex
// AddCommitObserver; the peer wires it). On a committed change at a path with
// any retention generation, every generation ends except the one naming the
// authority the path now binds: a removal, or a replacement by an entity that
// binds no authority, ends them all. durable is the peer's own content store.
func RetentionEndObserver(durable store.ContentStore) func(store.TreeChangeEvent) {
	return func(evt store.TreeChangeEvent) {
		prefix := store.BoundPrefix(evt.Path)
		// RetainsUnder is a shortcut. If the store cannot say, the release
		// runs anyway: it is this committed change's own act, and its
		// failure is the store's.
		if retains, err := store.RetainsUnder(durable, prefix); err != nil || retains {
			_ = store.ReleaseExcept(durable, prefix, boundEffectOf(durable, evt.Path, evt.Hash))
		}
		// The written mark ends with the record (binding-admission §24.1):
		// every mark at the path ends but the one naming the record the path
		// now binds. A handler marks a record before it binds it, so its own
		// write keeps its own mark; any other write ends the proof, and the
		// same bytes bound again later carry none.
		wprefix := store.WrittenPrefix(evt.Path)
		if retains, err := store.RetainsUnder(durable, wprefix); err != nil || retains {
			except := ""
			if !evt.Hash.IsZero() {
				except = store.WrittenEffect(evt.Path, evt.Hash)
			}
			_ = store.ReleaseExcept(durable, wprefix, except)
		}
	}
}

// boundEffectOf is the generation the entity h binds at path, or "" when h
// is zero or binds no authority.
func boundEffectOf(durable store.ContentStore, path string, h hash.Hash) string {
	if h.IsZero() {
		return ""
	}
	e, ok := durable.Get(h)
	if !ok {
		return ""
	}
	a, ok := BoundAuthority(e)
	if !ok {
		return ""
	}
	return store.BoundEffect(path, a)
}

// BoundRetention is one generation of a stored authority's retention, begun
// before the binding that stores the authority (BeginBoundRetention).
type BoundRetention struct {
	durable store.ContentStore
	idx     store.LocationIndex
	path    string // canonical, /{peer_id}/rest: the effect's name
	written string // as the binding site writes it, to read it back the same way
	effect  string
	settled bool
}

// BeginBoundRetention begins the retention generation for authority, about
// to be bound at path (peer-relative or absolute). Retain under Effect() — a
// KeepChain or KeepCapability — then bind, then call Bound; call Abandon on
// every path that does not reach Bound (a deferred Abandon after Bound is a
// no-op).
func (hctx *HandlerContext) BeginBoundRetention(path, authority string) (*BoundRetention, error) {
	return BeginBoundRetentionIn(hctx.Store, hctx.LocationIndex, hctx.LocalPeerID, path, authority)
}

// BeginBoundRetentionIn is BeginBoundRetention for a write made with no
// handler context: a peer's startup configuration, against its own store and
// tree. local is the peer whose namespace path is in.
func BeginBoundRetentionIn(cs store.ContentStore, li store.LocationIndex, local crypto.PeerID, path, authority string) (*BoundRetention, error) {
	if cs == nil || li == nil {
		return nil, errors.New("bound retention: no store or tree in this context")
	}
	if authority == "" {
		return nil, errors.New("bound retention: no authority")
	}
	abs := capability.Canonicalize(path, local)
	return &BoundRetention{
		durable: store.DurableContent(cs),
		idx:     store.DurableIndex(li),
		path:    abs,
		written: path,
		effect:  store.BoundEffect(abs, authority),
	}, nil
}

// Effect is the generation's effect name, to retain under.
func (b *BoundRetention) Effect() string { return b.effect }

// Bound is called once the binding has committed: the authority it replaced,
// if any, is no longer bound, and every other generation at the path ends. A
// link this generation also retains stays held. RetentionEndObserver does the
// same on the committed change; this is the binding site's own half, so a
// store with no observer wired ends them too.
//
// The path is read, not trusted: a write refused without an error (a cascade
// depth refusal commits nothing and returns none) leaves the path binding
// something else, and then this is Abandon — the old generation is not
// released for a binding that never happened.
func (b *BoundRetention) Bound() error {
	if cur, ok := b.idx.Get(b.written); !ok || boundEffectOf(b.durable, b.path, cur) != b.effect {
		b.Abandon()
		return nil
	}
	b.settled = true
	return store.ReleaseExcept(b.durable, store.BoundPrefix(b.path), b.effect)
}

// Abandon is called when the binding did not commit: this generation ends,
// unless the path already binds the same authority (a re-install of what is
// installed, whose generation this is). The generation the path binds is
// untouched, so the bound authority holds what it held.
func (b *BoundRetention) Abandon() {
	if b.settled {
		return
	}
	b.settled = true
	if cur, ok := b.idx.Get(b.written); ok && boundEffectOf(b.durable, b.path, cur) == b.effect {
		return
	}
	_ = store.Release(b.durable, b.effect)
}

// ReleaseBound ends every retention generation of the authority bound at path
// (peer-relative or absolute): an extension's own ending operation (uninstall,
// unsubscribe, a continuation's last execution).
func (hctx *HandlerContext) ReleaseBound(path string) error {
	if hctx.Store == nil {
		return errors.New("release: no store in this context")
	}
	abs := capability.Canonicalize(path, hctx.LocalPeerID)
	durable := store.DurableContent(hctx.Store)
	if err := store.ReleaseExcept(durable, store.WrittenPrefix(abs), ""); err != nil {
		return err
	}
	return store.ReleaseExcept(durable, store.BoundPrefix(abs), "")
}

var aheadSeq atomic.Uint64

// RetainAhead retains h until the binding that makes it reachable has
// committed or failed, for a keeper that keeps a statement's signature
// before that binding (companion DRAFT 9 item 6: retain, keep, bind,
// release). keep refuses a target that is not held, and the statement is not
// held until it is bound. The caller calls release once the binding has
// committed or failed; release is never nil. Each call is its own effect, so
// two keepers ahead of one statement do not release each other's.
func RetainAhead(durable store.ContentStore, h hash.Hash) (release func(), err error) {
	effect := store.EffectAt("keep-ahead", h.String()+"#"+strconv.FormatUint(aheadSeq.Add(1), 10))
	if err := store.Retain(durable, h, effect); err != nil {
		return func() {}, fmt.Errorf("retain %s until it is bound: %w", h, err)
	}
	return func() { _ = store.Release(durable, effect) }, nil
}

// KeepSignatureAhead is KeepSignature for a statement this handler has stored
// and is about to bind (KeepAhead): the statement is retained until the caller
// calls release, after the binding that makes it reachable. release is never
// nil.
func (hctx *HandlerContext) KeepSignatureAhead(sig, identity entity.Entity) (KeptSignature, func(), error) {
	if hctx.Store == nil || hctx.LocationIndex == nil {
		return KeptSignature{}, func() {}, errors.New("keep signature: no store or tree in this context")
	}
	return KeepAhead(store.DurableContent(hctx.Store), store.DurableIndex(hctx.LocationIndex), func(path string, h hash.Hash) error {
		_, err := hctx.TreeSet(path, h, "signature-keep")
		return err
	}, sig, identity)
}

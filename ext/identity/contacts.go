package identity

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/attestation"
	"go.entitychurch.org/entity-core-go/ext/quorum"
)

// The contacts cache: contacts/{hex(h)}/quorum-publish holds the publish a
// contact anchors h's recovery on (§5.1, §9.4). Companion DRAFT 14 item 46:
// a cached anchor belongs to the handle's quorum, is set once, and moves only
// along its chain. Companion DRAFT 15 item 54: what proves "h's recovery
// authority is Q" is h's own signature over the publish, never a cert Q
// issued — a quorum certifies any key without that key signing. Item 50: an
// entry whose publish its quorum revoked is dead, not absent.

// cacheQuorumPublishOp tags the cache write; isInternalProcessAttestationOp
// lists it, so the write never re-enters the hook.
const cacheQuorumPublishOp = "process_attestation-cache-quorum-publish"

// seedContactsCache is seed_contacts_cache for quorumID (§6.3 phase 2). With
// h the published_handle of the head of the quorum's publish chain (items 41
// and 50):
//
//   - no entry for h: the head seeds it only when h has signed the head —
//     a system/signature by h over the head's content hash, core §3.5's
//     read recipe (item 54). DRAFT 14 asked instead for a live handle cert
//     verified as the quorum's, which proved only the quorum's claim: Q′
//     certifies the victim's handle as its own controller and seeds every
//     contact with no entry for it, and in the four-key shape the
//     identifier cert is internal, so no contact ever held it.
//   - a live entry: the head replaces it only if its supersedes chain runs
//     back to the cached publish, every link verifying over its
//     predecessor's keys as written (item 46). Agreement with the contact's
//     current set never replaces an entry.
//   - a dead entry (item 50): a successor that links back to it, or a head
//     of the same quorum's chain that h has signed — h's signature over
//     that head, not an earlier one. A dead entry that read as empty would
//     reopen the first-seed race item 54 closes.
//
// It runs when a quorum-publish arrives under system/quorum/{q}/event/
// (OnTreeChange). It returns the hash it seeded, or zero.
func (h *Handler) seedContactsCache(quorumID hash.Hash) hash.Hash {
	h.mu.RLock()
	cs, li, q := h.cs, h.li, h.q
	h.mu.RUnlock()
	if cs == nil || li == nil || q == nil || !quorum.IsQuorumID(cs, li, quorumID) {
		return hash.Hash{}
	}
	head, err := q.PublishHead(context.Background(), quorumID, 0)
	if err != nil || head == nil {
		// No head, or two: a fork determines nothing (item 41).
		return hash.Hash{}
	}
	handle, ok := publishedHandleOf(head.Data)
	if !ok {
		return hash.Hash{}
	}
	handleSigned := func() bool { return attestation.VerifySpecificSigner(cs, li, head.Hash, handle) }
	path := contactsQuorumPublishPath(handle)
	if cur, ok := li.Get(path); ok {
		if cur == head.Hash {
			return hash.Hash{}
		}
		linked := q.PublishLinksBack(quorumID, *head, cur)
		revived := false
		if !linked && entryDead(cs, q, cur) {
			curPub, ok := cachedPublish(cs, cur)
			revived = ok && curPub.Attesting == quorumID && handleSigned()
		}
		if !linked && !revived {
			return hash.Hash{}
		}
	} else if !handleSigned() {
		return hash.Hash{}
	}
	// IDENTITY's own code, under its grant (core -C Am. 8 §14): this runs
	// from the sync hook, on a publish another party sent.
	own := h.ownCode()
	if err := setContactsEntry(own.LocationIndex, handle, head.Hash); err != nil {
		_, _, _ = emitControllerEvent(own, types.EventSubkindFailureObservation, HandlerIDSeedContactsCache,
			head.Hash, types.KindQuorumPublish, "contacts_write_failed", err.Error())
		return hash.Hash{}
	}
	return head.Hash
}

// ownCode is IDENTITY's own-code context (handler.OwnCodeContext): what its
// hooks write, they write under its grant.
func (h *Handler) ownCode() *handler.HandlerContext {
	h.mu.RLock()
	cs, li, peerID := h.cs, h.li, h.peerID
	h.mu.RUnlock()
	return handler.OwnCodeContext(cs, li, peerID, h.identityHash(), handlerPattern)
}

// setContactsEntry binds contacts/{hex(handle)}/quorum-publish to p under
// cacheQuorumPublishOp.
func setContactsEntry(li store.LocationIndex, handle, p hash.Hash) error {
	path := contactsQuorumPublishPath(handle)
	ctx := &store.MutationContext{HandlerPattern: handlerPattern, Operation: cacheQuorumPublishOp}
	if cw, ok := li.(store.ContextualWriter); ok {
		_, err := cw.SetWithContext(path, p, ctx)
		return err
	}
	return li.Set(path, p)
}

// publishedHandleOf is a quorum-publish's published_handle.
func publishedHandleOf(a types.AttestationData) (hash.Hash, bool) {
	var props types.QuorumPublishProperties
	if err := types.DecodeProperties(a.Properties, &props); err != nil ||
		props.PublishedHandle == nil || props.PublishedHandle.IsZero() {
		return hash.Hash{}, false
	}
	return *props.PublishedHandle, true
}

// rotationEntitled names the signers an identity rotation's type entitles
// beyond its attesting party's set, so that the creating operation and a
// sync arrival keep them (companion DRAFT 3 item 22: the receiving side keeps
// each synced statement's entitled signatures). Found by the two-peer rows
// of companion DRAFT 17 §4: go's keeper kept the attesting party's set only,
// so over a sync —
//
//   - a handoff kept k0's half of its dual signature and never k1's, and was
//     never applied (§4.3; item 54's entry never followed);
//   - a recovery kept its quorum's current set and never K of the cached
//     publish's set, so after an update a correct recovery was refused at
//     every contact (item 49: both anchors);
//   - a recovery never kept its attested key's signature, so the entry never
//     followed a recovery the new key signed (item 54).
//
// The in-process rows wrote signatures straight into the store and could not
// see any of it. Every signer named here is bounded by the statement itself:
// the caller cannot add one.
func (h *Handler) rotationEntitled(a types.AttestationData, _ func(hash.Hash) bool) []hash.Hash {
	switch a.Kind() {
	case types.KindIdentityRotationHandoff:
		return []hash.Hash{a.Attested}
	case types.KindIdentityRotationRecovery:
		out := []hash.Hash{a.Attested}
		var props types.IdentityRotationRecoveryProperties
		if err := types.DecodeProperties(a.Properties, &props); err != nil || props.OldHandle == nil {
			return out
		}
		h.mu.RLock()
		cs, li := h.cs, h.li
		h.mu.RUnlock()
		if cs == nil || li == nil {
			return out
		}
		if p, ok := li.Get(contactsQuorumPublishPath(*props.OldHandle)); ok {
			if pub, ok := cachedPublish(cs, p); ok {
				var pp types.QuorumPublishProperties
				if types.DecodeProperties(pub.Properties, &pp) == nil {
					out = append(out, pp.Signers...)
				}
			}
		}
		return out
	}
	return nil
}

// cachedPublish decodes the quorum-publish a contacts entry names.
func cachedPublish(cs store.ContentStore, p hash.Hash) (types.AttestationData, bool) {
	ent, ok := cs.Get(p)
	if !ok || ent.Type != types.TypeAttestation {
		return types.AttestationData{}, false
	}
	pub, err := types.AttestationDataFromEntity(ent)
	if err != nil || pub.Kind() != types.KindQuorumPublish {
		return types.AttestationData{}, false
	}
	return pub, true
}

// entryDead: the publish a contacts entry names has been revoked by its own
// quorum (item 50). Revocation is final (item 33), so deadness is a property
// of the publish and travels with the hash: an entry copied to a new handle
// (followHandle) stays dead.
func entryDead(cs store.ContentStore, q *quorum.Handler, p hash.Hash) bool {
	pub, ok := cachedPublish(cs, p)
	return ok && q.PublishRevoked(pub.Attesting, p)
}

// followHandle is item 54's "the entry follows its handle, only where the
// new handle signed". After an applied identity-rotation-handoff of h's cert
// (its dual signature already carries h′'s), or an applied recovery that
// also carries a signature by its attested key over the recovery, the entry
// for h′ is set to the entry for h — the same publish, so a dead entry stays
// dead — replacing any entry h′ had, because h′ consented. The entry for h
// is kept (§5.1's cache-lifetime rule). Without h′'s signature a recovery
// moves nothing: Q′ would otherwise recover a cert of its own onto the
// victim's key v and seed the victim's empty contacts/{hex(v)}.
//
// h is the target's attested — for a recovery, its old_handle, which item 55
// binds to the same key. It returns whether an entry moved, and the write's
// error when the move was due and did not land.
func followHandle(cs store.ContentStore, li store.LocationIndex, evHash hash.Hash, a types.AttestationData) (bool, error) {
	var oldHandle hash.Hash
	switch a.Kind() {
	case types.KindIdentityRotationHandoff:
		oldHandle = a.Attesting
	case types.KindIdentityRotationRecovery:
		var props types.IdentityRotationRecoveryProperties
		if err := types.DecodeProperties(a.Properties, &props); err != nil || props.OldHandle == nil || props.OldHandle.IsZero() {
			return false, nil
		}
		if !attestation.VerifySpecificSigner(cs, li, evHash, a.Attested) {
			return false, nil
		}
		oldHandle = *props.OldHandle
	default:
		return false, nil
	}
	if oldHandle == a.Attested {
		return false, nil
	}
	entry, ok := li.Get(contactsQuorumPublishPath(oldHandle))
	if !ok {
		return false, nil
	}
	if err := setContactsEntry(li, a.Attested, entry); err != nil {
		return false, err
	}
	return true, nil
}

// quorumOfEventPath parses system/quorum/{hex(q)}/event/{hex(h)}.
func quorumOfEventPath(barePath string) (hash.Hash, bool) {
	rest, ok := strings.CutPrefix(barePath, "system/quorum/")
	if !ok {
		return hash.Hash{}, false
	}
	qHex, ev, ok := strings.Cut(rest, "/event/")
	if !ok || ev == "" || strings.Contains(ev, "/") {
		return hash.Hash{}, false
	}
	raw, err := hex.DecodeString(qHex)
	if err != nil {
		return hash.Hash{}, false
	}
	q, err := hash.FromBytes(raw)
	if err != nil {
		return hash.Hash{}, false
	}
	return q, true
}

// recoveryAnchored is §9.4 as companion DRAFT 14 item 46 and DRAFT 15 items
// 49 and 50 amend it: an
// arriving identity-rotation-recovery for a handle-bearing cert is validated
// K-of-N against the cached quorum-publish for its old_handle, over the
// publish's signers and threshold as written — the anchor holds keys and
// needs no resolution (item 41) — and only against a cached publish whose
// attesting is the recovery's. No cached publish: rejected (fail-closed).
//
// A recovery with no old_handle is not for a handle-bearing cert, and §9.4
// does not reach it. This check is in addition to identity_verify_cert, never
// in place of it (item 49: both anchors). A dead entry refuses (item 50).
func recoveryAnchored(cs store.ContentStore, li store.LocationIndex, q *quorum.Handler, recHash hash.Hash, a types.AttestationData) error {
	if a.Kind() != types.KindIdentityRotationRecovery {
		return nil
	}
	var props types.IdentityRotationRecoveryProperties
	if err := types.DecodeProperties(a.Properties, &props); err != nil {
		return fmt.Errorf("recovery_properties: %w", err)
	}
	if props.OldHandle == nil || props.OldHandle.IsZero() {
		return nil
	}
	cached, ok := li.Get(contactsQuorumPublishPath(*props.OldHandle))
	if !ok {
		return fmt.Errorf("recovery_no_cached_publish: old_handle=%s", props.OldHandle)
	}
	pub, ok := cachedPublish(cs, cached)
	if !ok {
		return fmt.Errorf("recovery_no_cached_publish: old_handle=%s", props.OldHandle)
	}
	if q != nil && q.PublishRevoked(pub.Attesting, cached) {
		// Item 50: a dead anchor refuses every recovery.
		return fmt.Errorf("recovery_cached_publish_revoked: old_handle=%s", props.OldHandle)
	}
	if pub.Attesting != a.Attesting {
		return fmt.Errorf("recovery_anchor_not_its_quorum: cached=%s recovery=%s", pub.Attesting, a.Attesting)
	}
	var pp types.QuorumPublishProperties
	if err := types.DecodeProperties(pub.Properties, &pp); err != nil || len(pp.Signers) == 0 || pp.Threshold == 0 {
		return fmt.Errorf("recovery_cached_publish_malformed")
	}
	if _, ok := quorum.VerifyKOfNSignatures(cs, li, recHash, pp.Signers, pp.Threshold); !ok {
		return fmt.Errorf("recovery_k_of_n_failed_against_cached_publish")
	}
	return nil
}

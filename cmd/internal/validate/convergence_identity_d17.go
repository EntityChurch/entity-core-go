package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/identity"
	identitysdk "go.entitychurch.org/entity-core-go/ext/identity/sdk"
)

// Companion DRAFT 17 §4, "Driven across two peers" (items 49, 50, 54 and
// 58). These rows are satisfied only where the publish reaches the reader by
// sync from the identity's peer and the events arrive the same way: a wrong
// build of one of them hands a handle to a party that does not own it, and a
// seat's in-process row is that seat's own reading of the item, so it cannot
// show the reading is wrong (py's item 49).
//
// The reader is the target (peer A). Every statement is authored at another
// peer — the identity's at B, an attacker's at C — through that peer's own
// operations, read back from it with system/tree:get, and delivered to A by
// one system/tree:merge that binds it at its spec path and carries its
// signatures and their signers' identities: the arrival a sync produces. A
// quorum's revocation of its own publish has no QUORUM path, so it binds at
// a fixture path and its signature pointer binds in a second merge. Nothing
// is written to A except by merge, and, for item 58, A's own :configure.
//
// Each verdict is read at A over the wire: an event the reader applies stays
// bound at its path and one it refuses is unbound (§6.3 phase 2a), and the
// contacts entry is the hash bound at contacts/{hex(h)}/quorum-publish.
const (
	rowID17BothAnchors   = "identity_d17_two_peer_a_recovery_passes_both_anchors"
	rowID17RevokedNoHead = "identity_d17_two_peer_a_revoked_publish_is_no_head"
	rowID17HandleAlone   = "identity_d17_two_peer_a_quorum_cannot_name_a_handle_alone"
	rowID17EntryFollows  = "identity_d17_two_peer_the_entry_follows_its_handle"
	rowID17OwnQuorum     = "identity_d17_two_peer_the_readers_own_quorum_decides"
	// One peer: a create, not a contact's verdict.
	rowID17RotationTier  = "identity_d17_an_event_of_a_rotation_binds_at_its_certs_tier"
	rowID17CarriedCreate = "identity_d17_a_recovery_created_with_its_signature_carried_is_200"
	rowID17PutKeeps      = "identity_d17_a_put_keeps_its_carried_entitled_signatures"
	// Two peers: what one merge binds.
	rowID17OneMerge = "identity_d17_two_peer_one_merge_is_judged_after_its_last_binding"
	// Companion DRAFT 18 §0 / §4, and the repair set's §7.2 and §7.4.
	rowID17EntitledSigners = "identity_d17_two_peer_a_rotations_entitled_signers_by_sync"
	rowID17OneEntry        = "identity_d17_two_peer_two_statements_reading_one_entry_in_both_orders"
	rowID17RevocationAhead = "identity_d17_two_peer_a_revocation_ahead_of_its_chain"
	rowID17Confinement     = "identity_d17_two_peer_9_2_confines_the_controllers_that_are_not_the_handle"
)

func addIdentityD17Rows(r *CheckRunner, ctx context.Context, a, b, c *PeerClient, suffix string) {
	r.Declare(rowID17BothAnchors, "EXTENSION-IDENTITY §9.4 with companion DRAFT 15 item 49 — at a contact holding U (S → [N]) and a cached publish naming S, a recovery signed by S only → refused. Control: signed by K of N and K of S → applied. At a contact holding the republish naming N and no U, a recovery signed by N only → refused. Two peers: every statement is authored at another peer and reaches the target by system/tree:merge, its signatures carried; an in-process arm does not count (DRAFT 17 §4).")
	r.Declare(rowID17RevokedNoHead, "EXTENSION-QUORUM §3.3, EXTENSION-IDENTITY §9.4 with companion DRAFT 15 item 50 — P1 ← P2 with P2 revoked by the quorum → no head, nothing seeded; control: P3 continuing P1 → seeded. A contact whose cached P2 is revoked → a recovery that verifies is refused (control: the same recovery at a contact whose entry is live → applied), and a first publish anchored at the current set without the handle's signature does not replace the dead entry; control: its successor signed by the handle does. Two peers: every statement is authored at another peer and reaches the target by system/tree:merge, its signatures carried; an in-process arm does not count (DRAFT 17 §4).")
	r.Declare(rowID17HandleAlone, "EXTENSION-IDENTITY §5.1, §6.3 seed_contacts_cache with companion DRAFT 15 item 54 — Q′ certifies h as its controller and publishes for h without h's signature, to a contact with no entry for h → nothing is seeded, and Q′'s recovery of h is refused. Control: h's own quorum's publish, signed by h → seeded. Two peers: every statement is authored at another peer and reaches the target by system/tree:merge, its signatures carried; an in-process arm does not count (DRAFT 17 §4).")
	r.Declare(rowID17EntryFollows, "EXTENSION-IDENTITY §5.1, §6.3 update_handle_cache_to with companion DRAFT 15 item 54 — after a handoff k0 → k1 signed by both, the entry for k1 is Q's publish, and Q's recovery naming old_handle k1 is applied; a handoff onto a k1 Q′ pre-seeded → the entry for k1 is Q's; a handoff of a dead entry → k1's entry is Q's revoked publish and a recovery naming k1 is refused; Q′ recovering its own cert onto w without w's signature → no entry for w, and Q′'s recovery naming old_handle w is refused (control: with the new key's signature the entry follows); a four-key publish signed by the identifier key, at a contact holding no identifier cert → seeded. Two peers: every statement is authored at another peer and reaches the target by system/tree:merge, its signatures carried; an in-process arm does not count (DRAFT 17 §4).")
	r.Declare(rowID17OwnQuorum, "EXTENSION-IDENTITY §9.4 with companion DRAFT 16 item 58 — at identity X's agent (trusts_quorum = Q, Q certified handle h, h unpublished), Q′'s publish signed by h arrives and seeds the entry for h; Q′'s recovery of h → refused and Q's → applied. The same for a retirement. No contacts entry is consulted for a handle the reader's own quorum certified. Two peers: every statement is authored at another peer and reaches the target by system/tree:merge, its signatures carried; an in-process arm does not count (DRAFT 17 §4).")

	r.Declare(rowID17RotationTier, "EXTENSION-IDENTITY §5.3 with companion DRAFT 15 item 55 — at a peer trusting Q, Q's controller cert C (mode internal) is handed off C → C′, signed by both; Q's identity-rotation-recovery whose target_cert is that handoff is created and bound at the tier of the cert its chain ends at (system/identity/internal/cert/). Control: Q's recovery of C itself → bound at the same tier. The verdict is not this row's subject (200, or 400 attestation_not_verified with the binding kept, both place the statement). A rotation carries no properties.mode, so a peer reading the tier off the target alone cannot place a recovery of a handoff; every seat read it this way (rust A-R37-1, py SA-PY-115)")
	r.Declare(rowID17CarriedCreate, "EXTENSION-IDENTITY §6.3 phase 1 with companion DRAFT 15 item 52 and DRAFT 16 item 58 — at a peer trusting Q = [m] (1-of-1), create_attestation of Q's identity-rotation-recovery of Q's controller cert C, with m's signature carried in included → 200: the local create keeps the carried signature and the recovery verifies over Q, the reader's own quorum. Control: Q's second controller cert created the same way, its signature carried → 200")
	r.Declare(rowID17PutKeeps, "EXTENSION-IDENTITY §6.3 with the identity repair set §7.3 and companion items 34 and 42, the put keeper ruled keep — Q = [m] (1-of-1); Q's public controller cert arriving by system/tree:put, m's signature over it and a stranger's both carried in included → 200, the cert stays bound, m's signature is kept at m's invariant pointer, and the stranger's is not (the caller does not choose who is entitled). Control: Q's cert for another handle arriving by system/tree:merge with m's signature carried → bound and kept, so a FAIL on the put arm is the put road, not the fixture")
	r.Declare(rowID17OneMerge, "EXTENSION-IDENTITY §6.3 with companion DRAFT 13 item 42 and DRAFT 15 items 49 and 54 — one system/tree:merge binds a statement together with what its verdict reads, and the order in which the merge binds them changes no verdict: (1) Q, Q's controller cert for h and Q's publish signed by h, in one merge, at a contact with nothing for Q → the cert stays bound and the entry for h is the publish; (2) at a contact holding Q and its cert, Q's publish and Q's recovery of h in one merge → the recovery stays bound and the entry is the publish. Each arm four times over fresh identities, so a reader judging per binding in map order fails it. Control: the same merge with the recovery signed by a key outside Q → the recovery is unbound. Two peers: every statement is authored at another peer and reaches the target by system/tree:merge, its signatures carried (DRAFT 17 §4)")
	r.Declare(rowID17EntitledSigners, "EXTENSION-IDENTITY §4.3, §9.4 with companion DRAFT 18 (a rotation's entitled signers, in its working rule) and items 49 and 54 — at a contact holding U (Q: [a] → [n]) and Q's cached publish naming [a], Q's recovery of h onto w signed by n, a and w, delivered by sync → applied, and the entry for w is Q's publish: the receiving side kept all three sets. Signed by a and w only → refused; by n and w only → refused (both anchors). Control: signed by n and a, w's signature dropped → applied, and no entry for w. A handoff k0 → k1 signed by both → applied and the entry for k1 is Q's publish; signed by k0 only → refused. Two peers: every statement is authored at another peer and reaches the target by system/tree:merge, its signatures carried (DRAFT 17 §4)")
	r.Declare(rowID17OneEntry, "EXTENSION-IDENTITY §6.3 with the identity repair set §7.2 and companion DRAFT 15 item 54 — one system/tree:merge carries Q's recovery of h onto k1, signed by Q and k1 (it moves the entry for k1), and Q′'s recovery naming old_handle k1, against the entry for k1 Q′'s publish signed by k1 seeded before the merge. Driven in both bind orders (at least four rounds over fresh identities, and until each order of the two paths has occurred): Q's recovery is bound and the entry for k1 is Q's publish in both, and Q′'s recovery has the same verdict in both. A reader that judges a statement once and never again after another one moves the entry it read fails one order. Two peers: every statement is authored at another peer and reaches the target by system/tree:merge, its signatures carried (DRAFT 17 §4)")
	r.Declare(rowID17RevocationAhead, "EXTENSION-IDENTITY §6.3 phase 2a with the identity repair set §7.4 and companion items 15, 18 and 56 — Q's revocation of Q's controller cert for h reaches a contact by sync while the contact holds neither Q nor an entry for h, so it cannot verify → it stays bound. Q and Q's publish signed by h arrive in later syncs, with the revocation's signature bound at its pointer (a keeper selects from bound state, item 42, so the signature carried with the revocation ahead of Q is not kept), then the cert → the cert is unbound: the revocation verifies now and answers to the entry's quorum. Control: the same with the revocation signed by a key outside Q → the revocation is still bound and the cert is kept. Two peers: every statement is authored at another peer and reaches the target by system/tree:merge, its signatures carried (DRAFT 17 §4)")
	r.Declare(rowID17Confinement, "EXTENSION-IDENTITY §9.2 as the identity repair set §7.1 scopes it, with companion items 55 and 60 — at the identity's agent (trusts_quorum = Q), by sync. Three-key: Q's public controller cert for c; a public agent cert c signs, and a handoff of c's cert signed by c and k1 → both bound (c is the handle and is not confined). Four-key: Q's controller cert for c mode internal and c's identifier cert for i mode internal; a public agent cert c signs → unbound; control: one i signs → bound. A public agent cert signed by c after Q retires c's cert → unbound. Two peers: every statement is authored at another peer and reaches the target by system/tree:merge, its signatures carried (DRAFT 17 §4). Read literally, §9.2 refused the three-key arms; this row FAILs a reader that confines the handle")
	r.Run(rowID17RotationTier, func() CheckOutcome { return id17RotationTier(ctx, a, "validate/id17/"+suffix+"/tier") })
	r.Run(rowID17CarriedCreate, func() CheckOutcome { return id17CarriedCreate(ctx, a, "validate/id17/"+suffix+"/carried") })
	r.Run(rowID17PutKeeps, func() CheckOutcome { return id17PutKeeps(ctx, a, "validate/id17/"+suffix+"/putkeeps") })

	atk := c
	if atk == nil {
		atk = b
	}
	base := "validate/id17/" + suffix
	run := func(row, leg string, f func(*xp) CheckOutcome) {
		r.Run(row, func() CheckOutcome { return f(newXP(ctx, a, b, atk, base+"/"+leg)) })
	}
	run(rowID17BothAnchors, "anchors", id17BothAnchors)
	run(rowID17RevokedNoHead, "revoked", id17RevokedNoHead)
	run(rowID17HandleAlone, "alone", id17HandleAlone)
	run(rowID17EntryFollows, "follows", id17EntryFollows)
	run(rowID17EntitledSigners, "entitled", id17EntitledSigners)
	run(rowID17OneEntry, "oneentry", id17OneEntry)
	run(rowID17RevocationAhead, "revahead", id17RevocationAhead)
	// Last: it rewrites the target's peer-config.
	run(rowID17OneMerge, "onemerge", id17OneMerge)
	run(rowID17OwnQuorum, "own", id17OwnQuorum)
	// After the row above: it rewrites the target's peer-config too.
	run(rowID17Confinement, "confine", id17Confinement)
}

// --- the two-peer fixture -------------------------------------------------

// xp drives one reader, a, from two source peers: the identity's (id) and an
// attacker's (atk), which may be the same peer.
type xp struct {
	ctx     context.Context
	a       *PeerClient
	id, atk *xpSource
	base    string
	n       int
}

// xpSource authors statements at one peer through its own operations.
type xpSource struct {
	x *xp
	q *qd11
}

// xpStmt is a statement held at a source: where it is bound (peer-relative,
// the same at the source and the reader), what it is, and who signed it.
type xpStmt struct {
	bare    string
	h       hash.Hash
	signers []multiSigSigner
}

func newXP(ctx context.Context, a, id, atk *PeerClient, base string) *xp {
	x := &xp{ctx: ctx, a: a, base: base}
	x.id = &xpSource{x: x, q: newQD11(ctx, id, base+"/id")}
	x.atk = &xpSource{x: x, q: newQD11(ctx, atk, base+"/atk")}
	return x
}

func (x *xp) tag(s string) string {
	x.n++
	return fmt.Sprintf("%s-%d", s, x.n)
}

func peerPath(c *PeerClient, bare string) string { return "/" + string(c.RemotePeerID()) + "/" + bare }

func sigPointer(k multiSigSigner, target hash.Hash) string {
	return "/" + string(k.kp.PeerID()) + "/system/signature/" + hex.EncodeToString(target.Bytes())
}

// keys stages n fresh keys' identities at the source and syncs them to the
// reader, as a sync of the source's tree would carry them.
func (s *xpSource) keys(n int) ([]multiSigSigner, error) {
	ks, err := makeNAuxSigners(n)
	if err != nil {
		return nil, err
	}
	var sts []xpStmt
	for _, k := range ks {
		bare := s.q.base + "/" + s.x.tag("key")
		if _, err := s.q.a.TreePut(s.x.ctx, bare, k.identity); err != nil {
			return nil, fmt.Errorf("stage key at the source: %w", err)
		}
		sts = append(sts, xpStmt{bare: bare, h: k.identity.ContentHash})
	}
	if err := s.x.syncOK(s, sts...); err != nil {
		return nil, err
	}
	return ks, nil
}

// quorum is a 1-of-1 quorum over k, created at the source by quorum:create.
func (s *xpSource) quorum(k multiSigSigner) (xpStmt, error) {
	id, path, err := s.q.quorum(ids(k), 1, "")
	if err != nil {
		return xpStmt{}, err
	}
	return xpStmt{bare: strings.TrimPrefix(path, "/"), h: id}, nil
}

// identityStmt binds att at the source by identity:create_attestation, its
// signatures carried and kept (a 400 that keeps the binding counts, item 52:
// the source is not the reader under test), at the public tier. Every cert in
// these rows is public, and a lifecycle event takes its target's tier.
func (s *xpSource) identityStmt(att types.AttestationData, by ...multiSigSigner) (xpStmt, error) {
	return s.identityStmtAt(identity.PublicCertPath, att, by...)
}

// identityStmtAt is identityStmt at the tier tierPath names.
func (s *xpSource) identityStmtAt(tierPath func(hash.Hash) string, att types.AttestationData, by ...multiSigSigner) (xpStmt, error) {
	st, res, err := identitysdk.NewClient(s.q.a).CreateAttestation(s.x.ctx, att, carry(by...)...)
	if err != nil || !fixtureCreated(st, res.AttestationHash) {
		return xpStmt{}, fmt.Errorf("identity:create_attestation of a %s at the source: status=%d err=%v", att.Kind(), st, err)
	}
	if err := signAttestationKofN(s.x.ctx, s.q.a, res.AttestationHash, by); err != nil {
		return xpStmt{}, err
	}
	return xpStmt{bare: tierPath(res.AttestationHash), h: res.AttestationHash, signers: by}, nil
}

// cert is q's public controller cert for handle, signed by k.
func (s *xpSource) cert(q, handle hash.Hash, k multiSigSigner) (xpStmt, error) {
	props, err := types.EncodeProperties(types.IdentityCertProperties{
		Kind: types.KindIdentityCert, Function: types.FunctionController, Mode: types.ModePublic})
	if err != nil {
		return xpStmt{}, err
	}
	return s.identityStmt(types.AttestationData{Attesting: q, Attested: handle, Properties: props}, k)
}

// lifecycle is an identity lifecycle event of kind by attesting, of target.
func (s *xpSource) lifecycle(kind string, attesting, attested, target hash.Hash, oldHandle *hash.Hash, by ...multiSigSigner) (xpStmt, error) {
	var props map[string]cbor.RawMessage
	var err error
	switch kind {
	case types.KindIdentityRotationRecovery:
		props, err = types.EncodeProperties(types.IdentityRotationRecoveryProperties{Kind: kind, TargetCert: target, OldHandle: oldHandle})
	case types.KindIdentityRotationHandoff:
		props, err = types.EncodeProperties(types.IdentityRotationHandoffProperties{Kind: kind, TargetCert: target})
	case types.KindIdentityRetirement:
		props, err = types.EncodeProperties(types.IdentityRetirementProperties{Kind: kind, TargetCert: target})
	default:
		return xpStmt{}, fmt.Errorf("lifecycle kind %q", kind)
	}
	if err != nil {
		return xpStmt{}, err
	}
	return s.identityStmt(types.AttestationData{Attesting: attesting, Attested: attested, Properties: props}, by...)
}

// publish is q's quorum-publish naming [named] (K = 1) and handle,
// superseding supersedes when set, written at its event path at the source
// by attestation:create and signed there by by.
func (s *xpSource) publish(q hash.Hash, named multiSigSigner, supersedes *hash.Hash, handle hash.Hash, by ...multiSigSigner) (xpStmt, error) {
	return s.publishNaming(q, ids(named), supersedes, handle, by...)
}

func (s *xpSource) publishNaming(q hash.Hash, named []hash.Hash, supersedes *hash.Hash, handle hash.Hash, by ...multiSigSigner) (xpStmt, error) {
	props, err := types.EncodeProperties(types.QuorumPublishProperties{
		Kind: types.KindQuorumPublish, Signers: named, Threshold: 1, PublishedHandle: &handle})
	if err != nil {
		return xpStmt{}, err
	}
	return s.event(types.AttestationData{Attesting: q, Attested: q, Properties: props, Supersedes: supersedes}, by...)
}

// update is q's quorum-update to [to], signed by by.
func (s *xpSource) update(q hash.Hash, to multiSigSigner, by ...multiSigSigner) (xpStmt, error) {
	props, err := types.EncodeProperties(types.QuorumUpdateProperties{Kind: types.KindQuorumUpdate, NewSigners: ids(to), NewThreshold: 1})
	if err != nil {
		return xpStmt{}, err
	}
	return s.event(types.AttestationData{Attesting: q, Attested: q, Properties: props}, by...)
}

func (s *xpSource) event(att types.AttestationData, by ...multiSigSigner) (xpStmt, error) {
	ent, err := att.ToEntity()
	if err != nil {
		return xpStmt{}, err
	}
	bare := "system/quorum/" + hex.EncodeToString(att.Attesting.Bytes()) + "/event/" + hex.EncodeToString(ent.ContentHash.Bytes())
	if _, err := s.q.create(att, peerPath(s.q.a, bare)); err != nil {
		return xpStmt{}, err
	}
	if err := s.q.sign(ent.ContentHash, by...); err != nil {
		return xpStmt{}, err
	}
	return xpStmt{bare: bare, h: ent.ContentHash, signers: by}, nil
}

// revocation is attesting's revocation of target, at a fixture path.
func (s *xpSource) revocation(attesting, target hash.Hash, by ...multiSigSigner) (xpStmt, error) {
	props, err := types.EncodeProperties(struct {
		Kind string `cbor:"kind"`
	}{Kind: types.KindRevocation})
	if err != nil {
		return xpStmt{}, err
	}
	att := types.AttestationData{Attesting: attesting, Attested: target, Properties: props}
	ent, err := att.ToEntity()
	if err != nil {
		return xpStmt{}, err
	}
	bare := s.q.base + "/" + s.x.tag("rev")
	if _, err := s.q.create(att, peerPath(s.q.a, bare)); err != nil {
		return xpStmt{}, err
	}
	if err := s.q.sign(ent.ContentHash, by...); err != nil {
		return xpStmt{}, err
	}
	return xpStmt{bare: bare, h: ent.ContentHash, signers: by}, nil
}

// revocationAt is attesting's revocation of target, bound at the tier path
// of its public target (§5.3 same_tier_path) by attestation:create: the
// source holds no anchor for the identity, so identity:revoke_attestation
// would refuse to author it there.
func (s *xpSource) revocationAt(attesting, target hash.Hash, by ...multiSigSigner) (xpStmt, error) {
	props, err := types.EncodeProperties(struct {
		Kind string `cbor:"kind"`
	}{Kind: types.KindRevocation})
	if err != nil {
		return xpStmt{}, err
	}
	att := types.AttestationData{Attesting: attesting, Attested: target, Properties: props}
	ent, err := att.ToEntity()
	if err != nil {
		return xpStmt{}, err
	}
	bare := identity.PublicCertPath(ent.ContentHash)
	if _, err := s.q.create(att, peerPath(s.q.a, bare)); err != nil {
		return xpStmt{}, err
	}
	if err := s.q.sign(ent.ContentHash, by...); err != nil {
		return xpStmt{}, err
	}
	return xpStmt{bare: bare, h: ent.ContentHash, signers: by}, nil
}

// sync reads each statement and its signatures back from the source and
// delivers them to the reader in one tree:merge, the statement bound at its
// path and its signatures and their signers' identities carried. It answers
// the merge's status and code: a reader may refuse an arrival either way.
func (x *xp) sync(from *xpSource, sts ...xpStmt) (uint, string, error) {
	bs, extras, err := x.read(from, sts)
	if err != nil {
		return 0, "", err
	}
	return mergeAt(x.ctx, x.a, bs, extras)
}

func (x *xp) syncOK(from *xpSource, sts ...xpStmt) error {
	st, code, err := x.sync(from, sts...)
	if err != nil {
		return err
	}
	if st != 200 {
		return fmt.Errorf("tree:merge at the reader answered %d %q; want 200", st, code)
	}
	return nil
}

// syncPinned is sync, then a second merge that binds each signature at its
// invariant pointer — for a statement no consumer's keeper holds signatures
// for (a quorum's revocation of its own publish).
func (x *xp) syncPinned(from *xpSource, st xpStmt) error {
	if err := x.syncOK(from, st); err != nil {
		return err
	}
	return x.pin(from, st)
}

// pin binds each of st's signatures at its invariant pointer at the reader,
// in one tree:merge.
func (x *xp) pin(from *xpSource, st xpStmt) error {
	var bs []mergeBinding
	for _, k := range st.signers {
		sig, _, err := from.q.a.TreeGet(x.ctx, sigPointer(k, st.h))
		if err != nil {
			return fmt.Errorf("tree:get the signature over %s at the source: %w", st.bare, err)
		}
		bs = append(bs, mergeBinding{path: sigPointer(k, st.h), ent: sig})
	}
	s, code, err := mergeAt(x.ctx, x.a, bs, nil)
	if err != nil {
		return err
	}
	if s != 200 {
		return fmt.Errorf("tree:merge of the signature pointers at the reader answered %d %q; want 200", s, code)
	}
	return nil
}

func (x *xp) read(from *xpSource, sts []xpStmt) ([]mergeBinding, []entity.Entity, error) {
	src := from.q.a
	var bs []mergeBinding
	var extras []entity.Entity
	for _, st := range sts {
		ent, _, err := src.TreeGet(x.ctx, peerPath(src, st.bare))
		if err != nil {
			return nil, nil, fmt.Errorf("tree:get %s at the source: %w", st.bare, err)
		}
		if ent.ContentHash != st.h {
			return nil, nil, fmt.Errorf("the source holds %s at %s, not %s", ent.ContentHash, st.bare, st.h)
		}
		bs = append(bs, mergeBinding{path: peerPath(x.a, st.bare), ent: ent})
		for _, k := range st.signers {
			sig, _, err := src.TreeGet(x.ctx, sigPointer(k, st.h))
			if err != nil {
				return nil, nil, fmt.Errorf("tree:get the signature over %s at the source: %w", st.bare, err)
			}
			extras = append(extras, sig, k.identity)
		}
	}
	return bs, extras, nil
}

// boundAt is the hash the reader binds at bare, or zero.
func (x *xp) boundAt(bare string) (hash.Hash, error) {
	ent, _, err := x.a.TreeGet(x.ctx, peerPath(x.a, bare))
	if err != nil {
		if contains404(err.Error()) {
			return hash.Hash{}, nil
		}
		return hash.Hash{}, fmt.Errorf("tree:get %s at the reader: %w", bare, err)
	}
	return ent.ContentHash, nil
}

// entry is the reader's contacts entry for handle.
func (x *xp) entry(handle hash.Hash) (hash.Hash, error) {
	return x.boundAt("system/identity/contacts/" + hex.EncodeToString(handle.Bytes()) + "/quorum-publish")
}

// applied syncs a lifecycle event and reports whether the reader kept it.
// A merge the reader refuses outright is a refusal too.
func (x *xp) applied(from *xpSource, st xpStmt) (bool, error) {
	s, _, err := x.sync(from, st)
	if err != nil {
		return false, err
	}
	if s != 200 {
		return false, nil
	}
	got, err := x.boundAt(st.bare)
	if err != nil {
		return false, err
	}
	return got == st.h, nil
}

// identity is a victim at the identity's peer, synced to the reader: quorum
// Q over a, handle hk, Q's public controller cert for hk, and Q's publish
// naming [a] and hk, signed by a and hk. The reader is a contact for it, so
// its entry for hk is the publish.
type xpIdentity struct {
	q         hash.Hash
	a, hk     multiSigSigner
	cert, pub xpStmt
	qst       xpStmt
}

func (x *xp) victim(s *xpSource) (xpIdentity, error) {
	ks, err := s.keys(2)
	if err != nil {
		return xpIdentity{}, err
	}
	v := xpIdentity{a: ks[0], hk: ks[1]}
	if v.qst, err = s.quorum(v.a); err != nil {
		return xpIdentity{}, err
	}
	v.q = v.qst.h
	if v.cert, err = s.cert(v.q, v.hk.identity.ContentHash, v.a); err != nil {
		return xpIdentity{}, err
	}
	if v.pub, err = s.publish(v.q, v.a, nil, v.hk.identity.ContentHash, v.a, v.hk); err != nil {
		return xpIdentity{}, err
	}
	for _, st := range []xpStmt{v.qst, v.cert, v.pub} {
		if err := x.syncOK(s, st); err != nil {
			return xpIdentity{}, err
		}
	}
	if got, err := x.entry(v.hk.identity.ContentHash); err != nil {
		return xpIdentity{}, err
	} else if got != v.pub.h {
		return xpIdentity{}, fmt.Errorf("the identity's publish, signed by its quorum and its handle, did not seed the reader's entry for the handle (entry %s): every other verdict in this row reads that entry", got)
	}
	return v, nil
}

func (x *xp) fresh() (hash.Hash, error) {
	ks, err := makeNAuxSigners(1)
	if err != nil {
		return hash.Hash{}, err
	}
	return ks[0].identity.ContentHash, nil
}

// --- item 49 ---------------------------------------------------------------

func id17BothAnchors(x *xp) CheckOutcome {
	s := x.id
	v, err := x.victim(s)
	if err != nil {
		return fixtureFail(err)
	}
	ns, err := s.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	n := ns[0]
	u, err := s.update(v.q, n, v.a)
	if err != nil {
		return fixtureFail(err)
	}
	if err := x.syncOK(s, u); err != nil {
		return fixtureFail(err)
	}
	old := v.hk.identity.ContentHash
	recoverWith := func(target hash.Hash, by ...multiSigSigner) (bool, error) {
		to, err := x.fresh()
		if err != nil {
			return false, err
		}
		st, err := s.lifecycle(types.KindIdentityRotationRecovery, v.q, to, target, &old, by...)
		if err != nil {
			return false, err
		}
		return x.applied(s, st)
	}
	// The refusal first: the control's applied recovery ends the target
	// (item 57), after which nothing about it discriminates.
	if ok, err := recoverWith(v.cert.h, v.a); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("a contact holding U (S → [N]) applied a recovery signed by S only: a recovery passes both anchors, K of the current set N and K of the cached publish's set S (item 49)")
	}
	if ok, err := recoverWith(v.cert.h, v.a, n); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("control: a recovery signed by K of N and K of S was refused at the contact, so the refusal above cannot discriminate")
	}

	// The second arm: a contact holding the republish naming N and no U.
	w, err := x.victim(s)
	if err != nil {
		return fixtureFail(err)
	}
	ns, err = s.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	n = ns[0]
	re, err := s.publish(w.q, n, &w.pub.h, w.hk.identity.ContentHash, w.a)
	if err != nil {
		return fixtureFail(err)
	}
	if err := x.syncOK(s, re); err != nil {
		return fixtureFail(err)
	}
	if got, err := x.entry(w.hk.identity.ContentHash); err != nil {
		return fixtureFail(err)
	} else if got != re.h {
		return FailCheck(fmt.Sprintf("a republish naming N, linked to the cached publish and signed by its set, did not move the contact's entry along its chain (entry %s; item 46)", got))
	}
	old = w.hk.identity.ContentHash
	to, err := x.fresh()
	if err != nil {
		return fixtureFail(err)
	}
	st, err := s.lifecycle(types.KindIdentityRotationRecovery, w.q, to, w.cert.h, &old, n)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := x.applied(s, st); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("a contact holding the republish naming N and no U applied a recovery signed by N only: N is not the quorum's current set there, and a recovery passes both anchors (item 49)")
	}
	return PassCheck("at a contact holding U, a recovery signed by S only was refused and one signed by N and S applied; with the republish naming N and no U, a recovery signed by N only was refused")
}

// --- item 50 ---------------------------------------------------------------

func id17RevokedNoHead(x *xp) CheckOutcome {
	s := x.id
	ks, err := s.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	a, hk := ks[0], ks[1]
	h := hk.identity.ContentHash
	qst, err := s.quorum(a)
	if err != nil {
		return fixtureFail(err)
	}
	p1, err := s.publish(qst.h, a, nil, h, a, hk)
	if err != nil {
		return fixtureFail(err)
	}
	p2, err := s.publish(qst.h, a, &p1.h, h, a, hk)
	if err != nil {
		return fixtureFail(err)
	}
	rev, err := s.revocation(qst.h, p2.h, a)
	if err != nil {
		return fixtureFail(err)
	}
	// The revocation arrives before P2, and P2 before P1, so no arrival
	// order inside one merge decides the verdict: when P1 arrives, P2 is held
	// and revoked, and P1 is superseded.
	if err := x.syncOK(s, qst); err != nil {
		return fixtureFail(err)
	}
	if err := x.syncPinned(s, rev); err != nil {
		return fixtureFail(err)
	}
	for _, st := range []xpStmt{p2, p1} {
		if err := x.syncOK(s, st); err != nil {
			return fixtureFail(err)
		}
	}
	if got, err := x.entry(h); err != nil {
		return fixtureFail(err)
	} else if !got.IsZero() {
		return FailCheck(fmt.Sprintf("P1 ← P2 with P2 revoked by its quorum seeded the contact's entry (%s): a revoked publish is no head, and P1 is superseded (item 50)", got))
	}
	// P3 continues P1 and differs from P2 by naming a second key.
	p3, err := s.publishNaming(qst.h, ids(a, hk), &p1.h, h, a, hk)
	if err != nil {
		return fixtureFail(err)
	}
	if err := x.syncOK(s, p3); err != nil {
		return fixtureFail(err)
	}
	if got, err := x.entry(h); err != nil {
		return fixtureFail(err)
	} else if got != p3.h {
		return FailCheck(fmt.Sprintf("control: P3 continuing P1, signed by the quorum and the handle, did not seed (entry %s); want P3, the sole head", got))
	}

	// The dead anchor.
	v, err := x.victim(s)
	if err != nil {
		return fixtureFail(err)
	}
	old := v.hk.identity.ContentHash
	vp2, err := s.publish(v.q, v.a, &v.pub.h, old, v.a, v.hk)
	if err != nil {
		return fixtureFail(err)
	}
	if err := x.syncOK(s, vp2); err != nil {
		return fixtureFail(err)
	}
	if got, err := x.entry(old); err != nil {
		return fixtureFail(err)
	} else if got != vp2.h {
		return fixtureFail(fmt.Errorf("P2 linked to the cached publish did not move the entry along its chain (entry %s)", got))
	}
	vrev, err := s.revocation(v.q, vp2.h, v.a)
	if err != nil {
		return fixtureFail(err)
	}
	if err := x.syncPinned(s, vrev); err != nil {
		return fixtureFail(err)
	}
	to, err := x.fresh()
	if err != nil {
		return fixtureFail(err)
	}
	rec, err := s.lifecycle(types.KindIdentityRotationRecovery, v.q, to, v.cert.h, &old, v.a)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := x.applied(s, rec); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("a contact whose cached publish its quorum revoked applied the quorum's recovery: a revoked anchor is dead, not absent, and refuses every recovery (item 50)")
	}
	// Control: the same recovery shape at a contact whose entry is live.
	c, err := x.victim(s)
	if err != nil {
		return fixtureFail(err)
	}
	cold := c.hk.identity.ContentHash
	if to, err = x.fresh(); err != nil {
		return fixtureFail(err)
	}
	crec, err := s.lifecycle(types.KindIdentityRotationRecovery, c.q, to, c.cert.h, &cold, c.a)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := x.applied(s, crec); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("control: the quorum's recovery at a contact whose entry is live was refused, so the refusal at the dead entry cannot discriminate")
	}
	// A first publish anchored at the current set, without the handle's
	// signature, does not replace the dead entry; its successor signed by the
	// handle does.
	ns, err := s.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	n := ns[0]
	u, err := s.update(v.q, n, v.a)
	if err != nil {
		return fixtureFail(err)
	}
	if err := x.syncOK(s, u); err != nil {
		return fixtureFail(err)
	}
	f, err := s.publish(v.q, n, nil, old, n)
	if err != nil {
		return fixtureFail(err)
	}
	if err := x.syncOK(s, f); err != nil {
		return fixtureFail(err)
	}
	if got, err := x.entry(old); err != nil {
		return fixtureFail(err)
	} else if got != vp2.h {
		return FailCheck(fmt.Sprintf("a first publish anchored at the current set, without the handle's signature, replaced a dead entry (entry %s): a dead entry read as empty reopens the first-seed race item 54 closes (item 50)", got))
	}
	f2, err := s.publish(v.q, n, &f.h, old, n, v.hk)
	if err != nil {
		return fixtureFail(err)
	}
	if err := x.syncOK(s, f2); err != nil {
		return fixtureFail(err)
	}
	if got, err := x.entry(old); err != nil {
		return fixtureFail(err)
	} else if got != f2.h {
		return FailCheck(fmt.Sprintf("control: the quorum's head, signed by the handle, did not replace the dead entry (entry %s); want it", got))
	}
	return PassCheck("a revoked P2 left no head and seeded nothing, and P3 seeded; at a dead entry the quorum's recovery was refused (applied at a live one), and an unsigned first publish did not replace it while its handle-signed successor did")
}

// --- item 54 ---------------------------------------------------------------

func id17HandleAlone(x *xp) CheckOutcome {
	ks, err := x.id.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	a, hk := ks[0], ks[1]
	h := hk.identity.ContentHash
	bs, err := x.atk.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	b := bs[0]
	qq, err := x.atk.quorum(b)
	if err != nil {
		return fixtureFail(err)
	}
	hostile, err := x.atk.cert(qq.h, h, b)
	if err != nil {
		return fixtureFail(err)
	}
	hp, err := x.atk.publish(qq.h, b, nil, h, b)
	if err != nil {
		return fixtureFail(err)
	}
	for _, st := range []xpStmt{qq, hostile, hp} {
		if err := x.syncOK(x.atk, st); err != nil {
			return fixtureFail(err)
		}
	}
	if got, err := x.boundAt(hostile.bare); err != nil {
		return fixtureFail(err)
	} else if got != hostile.h {
		return fixtureFail(fmt.Errorf("Q′'s cert for h, signed by Q′'s set, was not kept at the reader, so the row cannot show it seeds nothing"))
	}
	if got, err := x.entry(h); err != nil {
		return fixtureFail(err)
	} else if !got.IsZero() {
		return FailCheck(fmt.Sprintf("Q′'s publish naming handle h, which h never signed, seeded the contact's empty entry for h (entry %s): only h's own signature over a publish seeds (item 54)", got))
	}
	to, err := x.fresh()
	if err != nil {
		return fixtureFail(err)
	}
	rec, err := x.atk.lifecycle(types.KindIdentityRotationRecovery, qq.h, to, hostile.h, &h, b)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := x.applied(x.atk, rec); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("Q′'s recovery of h, a handle Q′ certified without h's signature, was applied at a contact with no entry for h (item 54)")
	}
	q, err := x.id.quorum(a)
	if err != nil {
		return fixtureFail(err)
	}
	p, err := x.id.publish(q.h, a, nil, h, a, hk)
	if err != nil {
		return fixtureFail(err)
	}
	for _, st := range []xpStmt{q, p} {
		if err := x.syncOK(x.id, st); err != nil {
			return fixtureFail(err)
		}
	}
	if got, err := x.entry(h); err != nil {
		return fixtureFail(err)
	} else if got != p.h {
		return FailCheck(fmt.Sprintf("control: h's own quorum's publish, signed by h, did not seed (entry %s)", got))
	}
	return PassCheck("Q′'s publish for h without h's signature seeded nothing and Q′'s recovery of h was refused; h's own quorum's publish signed by h seeded")
}

func id17EntryFollows(x *xp) CheckOutcome {
	s := x.id
	handoff := func(v xpIdentity, k1 multiSigSigner) (xpStmt, error) {
		st, err := s.lifecycle(types.KindIdentityRotationHandoff, v.hk.identity.ContentHash, k1.identity.ContentHash, v.cert.h, nil, v.hk, k1)
		if err != nil {
			return xpStmt{}, err
		}
		if ok, err := x.applied(s, st); err != nil {
			return xpStmt{}, err
		} else if !ok {
			return xpStmt{}, fmt.Errorf("the handoff k0 → k1, signed by both, was not applied at the contact")
		}
		return st, nil
	}

	// A verified handoff moves the entry, and a recovery names the new handle.
	v, err := x.victim(s)
	if err != nil {
		return fixtureFail(err)
	}
	k1s, err := s.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	k1 := k1s[0].identity.ContentHash
	ho, err := handoff(v, k1s[0])
	if err != nil {
		return fixtureFail(err)
	}
	if got, err := x.entry(k1); err != nil {
		return fixtureFail(err)
	} else if got != v.pub.h {
		return FailCheck(fmt.Sprintf("after a handoff k0 → k1 signed by both, the contact's entry for k1 is %s; want Q's publish (item 54: the entry follows its handle)", got))
	}
	to, err := x.fresh()
	if err != nil {
		return fixtureFail(err)
	}
	rec, err := s.lifecycle(types.KindIdentityRotationRecovery, v.q, to, ho.h, &k1, v.a)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := x.applied(s, rec); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("after the handoff, Q's recovery naming old_handle = k1 was refused at the contact (item 54)")
	}

	// A handoff onto a k1 that Q′ pre-seeded: the entry for k1 is Q's.
	v, err = x.victim(s)
	if err != nil {
		return fixtureFail(err)
	}
	k1s, err = x.atk.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	b, k1k := k1s[0], k1s[1]
	k1 = k1k.identity.ContentHash
	qq, err := x.atk.quorum(b)
	if err != nil {
		return fixtureFail(err)
	}
	hp, err := x.atk.publish(qq.h, b, nil, k1, b, k1k)
	if err != nil {
		return fixtureFail(err)
	}
	for _, st := range []xpStmt{qq, hp} {
		if err := x.syncOK(x.atk, st); err != nil {
			return fixtureFail(err)
		}
	}
	if got, err := x.entry(k1); err != nil {
		return fixtureFail(err)
	} else if got != hp.h {
		return fixtureFail(fmt.Errorf("Q′'s publish signed by k1 did not pre-seed the entry for k1 (entry %s), so the arm cannot show a handoff overrides it", got))
	}
	if _, err := handoff(v, k1k); err != nil {
		return fixtureFail(err)
	}
	if got, err := x.entry(k1); err != nil {
		return fixtureFail(err)
	} else if got != v.pub.h {
		return FailCheck(fmt.Sprintf("a handoff k0 → k1 signed by both, onto a k1 that Q′ pre-seeded, left the entry for k1 at %s; want Q's publish (item 54)", got))
	}

	// A handoff of a dead entry: k1's entry is the revoked publish.
	v, err = x.victim(s)
	if err != nil {
		return fixtureFail(err)
	}
	rev, err := s.revocation(v.q, v.pub.h, v.a)
	if err != nil {
		return fixtureFail(err)
	}
	if err := x.syncPinned(s, rev); err != nil {
		return fixtureFail(err)
	}
	k1s, err = s.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	k1 = k1s[0].identity.ContentHash
	ho, err = handoff(v, k1s[0])
	if err != nil {
		return fixtureFail(err)
	}
	if got, err := x.entry(k1); err != nil {
		return fixtureFail(err)
	} else if got != v.pub.h {
		return FailCheck(fmt.Sprintf("a handoff of a dead entry left the entry for k1 at %s; want the revoked publish, so k1's entry is dead too (item 54)", got))
	}
	if to, err = x.fresh(); err != nil {
		return fixtureFail(err)
	}
	if rec, err = s.lifecycle(types.KindIdentityRotationRecovery, v.q, to, ho.h, &k1, v.a); err != nil {
		return fixtureFail(err)
	}
	if ok, err := x.applied(s, rec); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("after a handoff of a dead entry, Q's recovery naming old_handle = k1 was applied: the entry for k1 is dead and refuses every recovery (items 50, 54)")
	}

	// Seeding by recovery: Q′ recovers its own cert onto w without w's
	// signature → no entry for w, and a recovery naming w is refused.
	qv, err := x.victim(x.atk)
	if err != nil {
		return fixtureFail(err)
	}
	ws, err := x.atk.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	w := ws[0].identity.ContentHash
	qold := qv.hk.identity.ContentHash
	r1, err := x.atk.lifecycle(types.KindIdentityRotationRecovery, qv.q, w, qv.cert.h, &qold, qv.a)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := x.applied(x.atk, r1); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return fixtureFail(fmt.Errorf("Q′'s recovery of its own cert, against its own live entry, was not applied"))
	}
	if got, err := x.entry(w); err != nil {
		return fixtureFail(err)
	} else if !got.IsZero() {
		return FailCheck(fmt.Sprintf("a recovery onto w that w never signed seeded the entry for w (entry %s): the entry follows only where the new key signed (item 54)", got))
	}
	if to, err = x.fresh(); err != nil {
		return fixtureFail(err)
	}
	r2, err := x.atk.lifecycle(types.KindIdentityRotationRecovery, qv.q, to, r1.h, &w, qv.a)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := x.applied(x.atk, r2); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("Q′'s recovery naming old_handle = w, a key that never consented, was applied (item 54)")
	}
	// Control: a recovery the new key signed moves the entry.
	cv, err := x.victim(x.atk)
	if err != nil {
		return fixtureFail(err)
	}
	cw := ws[1]
	cold := cv.hk.identity.ContentHash
	cr, err := x.atk.lifecycle(types.KindIdentityRotationRecovery, cv.q, cw.identity.ContentHash, cv.cert.h, &cold, cv.a, cw)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := x.applied(x.atk, cr); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return fixtureFail(fmt.Errorf("control: a recovery signed by the quorum and the new key was not applied"))
	}
	if got, err := x.entry(cw.identity.ContentHash); err != nil {
		return fixtureFail(err)
	} else if got != cv.pub.h {
		return FailCheck(fmt.Sprintf("control: a recovery the new key signed did not move the entry to it (entry %s), so the arm above cannot discriminate", got))
	}

	// The four-key shape: a publish signed by the identifier key, at a
	// contact holding no identifier cert, seeds.
	fk, err := s.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	fq, err := s.quorum(fk[0])
	if err != nil {
		return fixtureFail(err)
	}
	ik := fk[1].identity.ContentHash
	fp, err := s.publish(fq.h, fk[0], nil, ik, fk[0], fk[1])
	if err != nil {
		return fixtureFail(err)
	}
	for _, st := range []xpStmt{fq, fp} {
		if err := x.syncOK(s, st); err != nil {
			return fixtureFail(err)
		}
	}
	if got, err := x.entry(ik); err != nil {
		return fixtureFail(err)
	} else if got != fp.h {
		return FailCheck(fmt.Sprintf("a four-key publish signed by its identifier key, at a contact holding no identifier cert, did not seed (entry %s; item 54)", got))
	}
	return PassCheck("the entry followed a dual-signed handoff (a recovery naming k1 applied), overrode Q′'s pre-seed of k1, carried a dead entry dead; a recovery onto an unsigning key seeded nothing and one naming it was refused (control: a signed one moved it); a four-key publish seeded")
}

// --- item 58 ---------------------------------------------------------------

func id17OwnQuorum(x *xp) CheckOutcome {
	for _, kind := range []string{types.KindIdentityRotationRecovery, types.KindIdentityRetirement} {
		if o := id17OwnQuorumKind(x, kind); o.Severity() != Pass {
			return o
		}
	}
	return PassCheck("at X's agent, with Q′'s publish signed by h seeding the entry for h, Q′'s recovery and retirement of h were refused and Q's applied")
}

func id17OwnQuorumKind(x *xp, kind string) CheckOutcome {
	ks, err := x.id.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	a, hk := ks[0], ks[1]
	h := hk.identity.ContentHash
	q, err := x.id.quorum(a)
	if err != nil {
		return fixtureFail(err)
	}
	cert, err := x.id.cert(q.h, h, a)
	if err != nil {
		return fixtureFail(err)
	}
	for _, st := range []xpStmt{q, cert} {
		if err := x.syncOK(x.id, st); err != nil {
			return fixtureFail(err)
		}
	}
	st, _, err := identitysdk.NewClient(x.a).Configure(x.ctx, types.IdentityConfigureRequestData{
		TrustsQuorum: q.h,
		ControllerGrants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{x.base + "/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}},
	})
	if err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("configure the reader to trust Q: status=%d err=%v", st, err))
	}

	// The thief holds h: Q′ certifies h and publishes for it, signed by h.
	bs, err := x.atk.keys(1)
	if err != nil {
		return fixtureFail(err)
	}
	b := bs[0]
	qq, err := x.atk.quorum(b)
	if err != nil {
		return fixtureFail(err)
	}
	hostile, err := x.atk.cert(qq.h, h, b)
	if err != nil {
		return fixtureFail(err)
	}
	stolen, err := x.atk.publish(qq.h, b, nil, h, b, hk)
	if err != nil {
		return fixtureFail(err)
	}
	for _, st := range []xpStmt{qq, hostile, stolen} {
		if err := x.syncOK(x.atk, st); err != nil {
			return fixtureFail(err)
		}
	}
	// h's signature over Q′'s publish verifies: it seeded the entry. Without
	// that, a refusal below could be a reader with no entry at all.
	if got, err := x.entry(h); err != nil {
		return fixtureFail(err)
	} else if got != stolen.h {
		return fixtureFail(fmt.Errorf("Q′'s publish signed by h did not seed X's agent's entry for h (entry %s), so the row cannot show the entry is not consulted", got))
	}
	var oh *hash.Hash
	if kind == types.KindIdentityRotationRecovery {
		oh = &h
	}
	to, err := x.fresh()
	if err != nil {
		return fixtureFail(err)
	}
	attested := to
	if kind == types.KindIdentityRetirement {
		attested = h
	}
	theirs, err := x.atk.lifecycle(kind, qq.h, attested, hostile.h, oh, b)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := x.applied(x.atk, theirs); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck(fmt.Sprintf("Q′'s %s of h was applied at X's agent (trusts_quorum = Q, Q certified h): the reader's own quorum alone decides for the handles it certified, and no contacts entry is consulted (item 58)", kind))
	}
	if kind == types.KindIdentityRetirement {
		attested = h
	} else if attested, err = x.fresh(); err != nil {
		return fixtureFail(err)
	}
	ours, err := x.id.lifecycle(kind, q.h, attested, cert.h, oh, a)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := x.applied(x.id, ours); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck(fmt.Sprintf("Q's own %s of h was refused at X's agent, where Q′'s publish seeded the entry for h: the entry decided it (item 58)", kind))
	}
	return PassCheck(kind)
}

// mergeAt sends dst one tree:merge whose source_envelope binds bs, with
// extras in the request's included, and answers its status and code.
func mergeAt(ctx context.Context, dst *PeerClient, bs []mergeBinding, extras []entity.Entity) (uint, string, error) {
	cs := store.NewMemoryContentStore()
	var bindings []tree.Binding
	var targets []string
	for _, b := range bs {
		if _, err := cs.Put(b.ent); err != nil {
			return 0, "", err
		}
		bindings = append(bindings, tree.Binding{Path: b.path, Hash: b.ent.ContentHash})
		targets = append(targets, b.path)
	}
	root, err := tree.BuildTrie(cs, bindings)
	if err != nil {
		return 0, "", fmt.Errorf("build trie: %w", err)
	}
	snap, err := types.SnapshotData{Root: root}.ToEntity()
	if err != nil {
		return 0, "", err
	}
	included := make(map[hash.Hash]entity.Entity)
	tree.CollectTrieEntitiesExcept(cs, root, nil, included)
	envEnt, err := entity.Envelope{Root: snap, Included: included}.ToEntity()
	if err != nil {
		return 0, "", err
	}
	envRaw, err := ecf.Encode(envEnt)
	if err != nil {
		return 0, "", err
	}
	params, err := types.MergeRequestData{SourceEnvelope: cbor.RawMessage(envRaw), Strategy: "source-wins"}.ToEntity()
	if err != nil {
		return 0, "", err
	}
	carried := make(map[hash.Hash]entity.Entity, len(extras))
	for _, e := range extras {
		carried[e.ContentHash] = e
	}
	env, _, err := dst.SendExecuteWithIncluded(ctx, fmt.Sprintf("entity://%s/system/tree", dst.RemotePeerID()), "merge", params,
		&types.ResourceTarget{Targets: targets}, carried)
	if err != nil {
		return 0, "", fmt.Errorf("tree:merge: %w", err)
	}
	st, code, _, err := extractStatusAndCode(env)
	return st, code, err
}

// --- §5.3, a lifecycle event whose target is a rotation --------------------

func id17RotationTier(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	id, err := id15NewIdentity(ctx, a, q, "q")
	if err != nil {
		return fixtureFail(err)
	}
	idc := identitysdk.NewClient(a)
	if st, _, err := idc.Configure(ctx, types.IdentityConfigureRequestData{TrustsQuorum: id.q}); err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("configure trusting Q: status=%d err=%v", st, err))
	}
	ks, err := q.keys(3)
	if err != nil {
		return fixtureFail(err)
	}
	k1, toA, toB := ks[0], ks[1].identity.ContentHash, ks[2].identity.ContentHash
	bound := func(h hash.Hash) (bool, error) {
		got, _, err := a.TreeGet(ctx, identity.InternalCertPath(h))
		switch {
		case err == nil:
			return got.ContentHash == h, nil
		case strings.Contains(err.Error(), "status 404"):
			return false, nil
		}
		return false, err
	}
	recovery := func(target hash.Hash, to hash.Hash) (uint, hash.Hash, error) {
		props, err := types.EncodeProperties(types.IdentityRotationRecoveryProperties{
			Kind: types.KindIdentityRotationRecovery, TargetCert: target})
		if err != nil {
			return 0, hash.Hash{}, err
		}
		st, res, err := idc.CreateAttestation(ctx, types.AttestationData{Attesting: id.q, Attested: to, Properties: props}, carry(id.m)...)
		return st, res.AttestationHash, err
	}

	// Control: a recovery of the cert itself is placed at the cert's tier.
	st, ch, err := recovery(id.cert, toA)
	if err != nil || !fixtureCreated(st, ch) {
		return fixtureFail(fmt.Errorf("control: create_attestation of Q's recovery of C: status=%d err=%v, and nothing bound", st, err))
	}
	if ok, err := bound(ch); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("control: Q's recovery of C, created, is not bound at system/identity/internal/cert/ — C's tier — so the row cannot isolate a rotation's target")
	}

	// A fresh identity for the handoff: C above is recovered.
	id, err = id15NewIdentity(ctx, a, q, "h")
	if err != nil {
		return fixtureFail(err)
	}
	if st, _, err := idc.Configure(ctx, types.IdentityConfigureRequestData{TrustsQuorum: id.q}); err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("configure trusting the second Q: status=%d err=%v", st, err))
	}
	hprops, err := types.EncodeProperties(types.IdentityRotationHandoffProperties{
		Kind: types.KindIdentityRotationHandoff, TargetCert: id.cert})
	if err != nil {
		return fixtureFail(err)
	}
	hst, hres, err := idc.CreateAttestation(ctx, types.AttestationData{
		Attesting: id.c.identity.ContentHash, Attested: k1.identity.ContentHash, Properties: hprops}, carry(id.c, k1)...)
	if err != nil || !fixtureCreated(hst, hres.AttestationHash) {
		return fixtureFail(fmt.Errorf("create_attestation of the handoff C → C′, signed by both: status=%d err=%v, and nothing bound", hst, err))
	}
	st, rh, err := recovery(hres.AttestationHash, toB)
	if err != nil {
		return fixtureFail(err)
	}
	if !fixtureCreated(st, rh) {
		return FailCheck(fmt.Sprintf("create_attestation of Q's recovery whose target_cert is the handoff C → C′ answered %d and bound nothing; want it placed at the tier of the cert the chain ends at (§5.3, item 55)", st))
	}
	if ok, err := bound(rh); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("Q's recovery of the handoff C → C′, created, is not bound at system/identity/internal/cert/: an event of a rotation takes the tier of the cert its chain ends at (§5.3)")
	}
	return PassCheck("Q's recovery of C and Q's recovery of the handoff C → C′ are each created and bound at C's tier, system/identity/internal/cert/")
}

// --- item 52, a recovery's signature carried on its create -----------------

func id17CarriedCreate(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	id, err := id15NewIdentity(ctx, a, q, "q")
	if err != nil {
		return fixtureFail(err)
	}
	idc := identitysdk.NewClient(a)
	if st, _, err := idc.Configure(ctx, types.IdentityConfigureRequestData{TrustsQuorum: id.q}); err != nil || st != 200 {
		return fixtureFail(fmt.Errorf("configure trusting Q: status=%d err=%v", st, err))
	}
	ks, err := q.keys(2)
	if err != nil {
		return fixtureFail(err)
	}
	// Control: a controller cert, its K-of-N signature carried.
	cprops, err := types.EncodeProperties(types.IdentityCertProperties{
		Kind: types.KindIdentityCert, Function: types.FunctionController, Mode: types.ModeInternal})
	if err != nil {
		return fixtureFail(err)
	}
	if st, _, err := idc.CreateAttestation(ctx, types.AttestationData{Attesting: id.q, Attested: ks[0].identity.ContentHash, Properties: cprops}, carry(id.m)...); err != nil {
		return fixtureFail(err)
	} else if st != 200 {
		return fixtureFail(fmt.Errorf("control: create_attestation of Q's controller cert with m's signature carried answered %d; want 200 (item 52), so the row cannot isolate the recovery", st))
	}
	rprops, err := types.EncodeProperties(types.IdentityRotationRecoveryProperties{
		Kind: types.KindIdentityRotationRecovery, TargetCert: id.cert})
	if err != nil {
		return fixtureFail(err)
	}
	st, res, err := idc.CreateAttestation(ctx, types.AttestationData{Attesting: id.q, Attested: ks[1].identity.ContentHash, Properties: rprops}, carry(id.m)...)
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("create_attestation of Q's recovery of C, with m's signature carried, at a peer trusting Q answered %d (attestation_not_verified with the binding kept: %v); want 200 — the create keeps what it carries and the recovery verifies over the reader's own quorum (items 52, 58)", st, !res.AttestationHash.IsZero()))
	}
	return PassCheck("Q's controller cert and Q's recovery of C, each with m's signature carried, are created 200 at a peer trusting Q")
}

// --- the put keeper ---------------------------------------------------------

// id17PutKeeps is the put arm of "a synced statement arrives with its
// signature": a remote tree:put is an arrival as a merge is, and its keeper
// keeps the entitled signers' carried signatures over what the write binds
// (ruled keep; identity repair set §7.3). Without it the same bytes with the
// same carriage are kept by merge and refused by put. The in-process twin is
// ext/identity TestCompanionD4_SyncedCertKeepsItsSignature/put.
//
// Each arm reads the signer's invariant pointer at the reader, not only the
// cert's binding: a seat that treats a put as a local write leaves the cert
// bound and keeps nothing, and only the pointer tells the two apart.
func id17PutKeeps(ctx context.Context, a *PeerClient, base string) CheckOutcome {
	q := newQD11(ctx, a, base)
	ks, err := q.keys(4)
	if err != nil {
		return fixtureFail(err)
	}
	m, stranger, h1, h2 := ks[0], ks[1], ks[2], ks[3]
	qID, _, err := q.quorum(ids(m), 1, "")
	if err != nil {
		return fixtureFail(err)
	}
	cert := func(handle multiSigSigner) (entity.Entity, error) {
		props, err := types.EncodeProperties(types.IdentityCertProperties{
			Kind: types.KindIdentityCert, Function: types.FunctionController, Mode: types.ModePublic})
		if err != nil {
			return entity.Entity{}, err
		}
		return types.AttestationData{Attesting: qID, Attested: handle.identity.ContentHash, Properties: props}.ToEntity()
	}
	viaMerge, err := cert(h1)
	if err != nil {
		return fixtureFail(err)
	}
	viaPut, err := cert(h2)
	if err != nil {
		return fixtureFail(err)
	}
	if viaMerge.ContentHash == viaPut.ContentHash {
		return fixtureFail(fmt.Errorf("the two certs are one entity (%s), so the arms cannot differ", viaPut.ContentHash))
	}
	x := &xp{ctx: ctx, a: a}
	bare := func(c entity.Entity) string { return identity.PublicCertPath(c.ContentHash) }
	// kept is whether the reader binds k's signature over target at k's
	// invariant pointer.
	kept := func(k multiSigSigner, target hash.Hash) (bool, error) {
		got, _, err := a.TreeGet(ctx, sigPointer(k, target))
		if err != nil {
			if contains404(err.Error()) {
				return false, nil
			}
			return false, fmt.Errorf("tree:get %s: %w", sigPointer(k, target), err)
		}
		sd, err := types.SignatureDataFromEntity(got)
		if err != nil {
			return false, fmt.Errorf("%s holds a %s, not a signature: %w", sigPointer(k, target), got.Type, err)
		}
		return sd.Target == target, nil
	}

	// The control: the merge road keeps this carriage.
	mSig, err := signatureBy(m, viaMerge.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	st, code, err := mergeAt(ctx, a, []mergeBinding{{peerPath(a, bare(viaMerge)), viaMerge}}, []entity.Entity{mSig, m.identity})
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("control: Q's cert arriving by tree:merge with m's signature carried answered %d %q; want 200. The merge road does not take this carriage either, so the put arm cannot be attributed to the put road", st, code))
	}
	mergeBound, err := x.boundAt(bare(viaMerge))
	if err != nil {
		return fixtureFail(err)
	}
	mergeKept, err := kept(m, viaMerge.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	if mergeBound != viaMerge.ContentHash || !mergeKept {
		return FailCheck(fmt.Sprintf("control: Q's cert arriving by tree:merge with m's signature carried: bound %v, m's signature kept %v; want both (items 34, 42). The merge keeper does not keep it, so the put arm cannot be attributed to the put road", mergeBound == viaMerge.ContentHash, mergeKept))
	}

	// The arm: the same shape by put, with a stranger's signature carried too.
	mSig2, err := signatureBy(m, viaPut.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	sSig, err := signatureBy(stranger, viaPut.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	extras := map[hash.Hash]entity.Entity{}
	for _, e := range []entity.Entity{mSig2, m.identity, sSig, stranger.identity} {
		extras[e.ContentHash] = e
	}
	st, code, err = putEntityAt(ctx, a, peerPath(a, bare(viaPut)), viaPut, extras)
	if err != nil {
		return fixtureFail(err)
	}
	if st != 200 {
		return FailCheck(fmt.Sprintf("Q's cert arriving by tree:put with m's signature carried answered %d %q; want 200: a put arrival keeps its carried entitled signatures as a merge does, and the cert then verifies (repair set §7.3)", st, code))
	}
	putBound, err := x.boundAt(bare(viaPut))
	if err != nil {
		return fixtureFail(err)
	}
	putKept, err := kept(m, viaPut.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	if !putKept {
		return FailCheck(fmt.Sprintf("Q's cert arriving by tree:put with m's signature carried: m's signature was not kept at %s (cert still bound: %v), while the same carriage by tree:merge was. The put road keeps nothing (repair set §7.3, ruled keep)", sigPointer(m, viaPut.ContentHash), putBound == viaPut.ContentHash))
	}
	if putBound != viaPut.ContentHash {
		return FailCheck(fmt.Sprintf("Q's cert arriving by tree:put: m's signature was kept, and the cert is unbound at the reader (bound %s). A cert that verifies over Q with its kept signature was refused", putBound))
	}
	sKept, err := kept(stranger, viaPut.ContentHash)
	if err != nil {
		return fixtureFail(err)
	}
	if sKept {
		return FailCheck(fmt.Sprintf("Q's cert arriving by tree:put: a stranger's genuine signature carried with it was kept at %s. The keeper keeps the entitled signers' signatures only, never whatever the caller carries (core §6.5)", sigPointer(stranger, viaPut.ContentHash)))
	}
	return PassCheck("Q's cert by tree:put with m's signature carried stayed bound and m's signature was kept at its pointer; the stranger's carried signature was not kept; control: the same carriage by tree:merge was kept")
}

// --- items 42, 49, 54: one merge ----------------------------------------------

func id17OneMerge(x *xp) CheckOutcome {
	s := x.id
	const rounds = 4
	for i := 0; i < rounds; i++ {
		// (1) A quorum, its cert and its publish in one merge.
		ks, err := s.keys(2)
		if err != nil {
			return fixtureFail(err)
		}
		a, hk := ks[0], ks[1]
		qst, err := s.quorum(a)
		if err != nil {
			return fixtureFail(err)
		}
		cert, err := s.cert(qst.h, hk.identity.ContentHash, a)
		if err != nil {
			return fixtureFail(err)
		}
		pub, err := s.publish(qst.h, a, nil, hk.identity.ContentHash, a, hk)
		if err != nil {
			return fixtureFail(err)
		}
		if err := x.syncOK(s, qst, cert, pub); err != nil {
			return fixtureFail(err)
		}
		if got, err := x.boundAt(cert.bare); err != nil {
			return fixtureFail(err)
		} else if got != cert.h {
			return FailCheck(fmt.Sprintf("round %d: Q, Q's controller cert and Q's publish in one merge — the cert, which verifies over Q, was unbound at the reader (bound %s): the merge's order decided its verdict (§6.3, item 42)", i+1, got))
		}
		if got, err := x.entry(hk.identity.ContentHash); err != nil {
			return fixtureFail(err)
		} else if got != pub.h {
			return FailCheck(fmt.Sprintf("round %d: Q, its cert and its publish signed by h in one merge — the entry for h is %s, not the publish (item 54)", i+1, got))
		}
	}
	for i := 0; i < rounds; i++ {
		// (2) A publish and a recovery of its handle in one merge.
		ks, err := s.keys(2)
		if err != nil {
			return fixtureFail(err)
		}
		a, hk := ks[0], ks[1]
		qst, err := s.quorum(a)
		if err != nil {
			return fixtureFail(err)
		}
		cert, err := s.cert(qst.h, hk.identity.ContentHash, a)
		if err != nil {
			return fixtureFail(err)
		}
		for _, st := range []xpStmt{qst, cert} {
			if err := x.syncOK(s, st); err != nil {
				return fixtureFail(err)
			}
		}
		pub, err := s.publish(qst.h, a, nil, hk.identity.ContentHash, a, hk)
		if err != nil {
			return fixtureFail(err)
		}
		to, err := x.fresh()
		if err != nil {
			return fixtureFail(err)
		}
		old := hk.identity.ContentHash
		rec, err := s.lifecycle(types.KindIdentityRotationRecovery, qst.h, to, cert.h, &old, a)
		if err != nil {
			return fixtureFail(err)
		}
		if err := x.syncOK(s, pub, rec); err != nil {
			return fixtureFail(err)
		}
		if got, err := x.entry(hk.identity.ContentHash); err != nil {
			return fixtureFail(err)
		} else if got != pub.h {
			return fixtureFail(fmt.Errorf("round %d: the publish signed by h, in one merge with a recovery, did not seed the entry for h (entry %s)", i+1, got))
		}
		if got, err := x.boundAt(rec.bare); err != nil {
			return fixtureFail(err)
		} else if got != rec.h {
			return FailCheck(fmt.Sprintf("round %d: Q's publish and Q's correct recovery of h in one merge — the recovery was unbound at the reader (bound %s) though the publish seeded its anchor: it was judged before the publish it answers to (§6.3, items 49, 54)", i+1, got))
		}
	}
	// Control: deferral leaves no incorrect statement bound.
	ks, err := s.keys(3)
	if err != nil {
		return fixtureFail(err)
	}
	a, hk, stranger := ks[0], ks[1], ks[2]
	qst, err := s.quorum(a)
	if err != nil {
		return fixtureFail(err)
	}
	cert, err := s.cert(qst.h, hk.identity.ContentHash, a)
	if err != nil {
		return fixtureFail(err)
	}
	for _, st := range []xpStmt{qst, cert} {
		if err := x.syncOK(s, st); err != nil {
			return fixtureFail(err)
		}
	}
	pub, err := s.publish(qst.h, a, nil, hk.identity.ContentHash, a, hk)
	if err != nil {
		return fixtureFail(err)
	}
	to, err := x.fresh()
	if err != nil {
		return fixtureFail(err)
	}
	old := hk.identity.ContentHash
	bad, err := s.lifecycle(types.KindIdentityRotationRecovery, qst.h, to, cert.h, &old, stranger)
	if err != nil {
		return fixtureFail(err)
	}
	if err := x.syncOK(s, pub, bad); err != nil {
		return fixtureFail(err)
	}
	if got, err := x.boundAt(bad.bare); err != nil {
		return fixtureFail(err)
	} else if got == bad.h {
		return FailCheck("control: a recovery signed by a key outside Q, in one merge with Q's publish, stayed bound at the reader")
	}
	return PassCheck(fmt.Sprintf("over %d rounds each: a cert merged with its quorum stayed bound and its publish seeded; a recovery merged with the publish it answers to stayed bound; control: one signed outside Q, so merged, was unbound", rounds))
}

// --- companion DRAFT 18 §0: a rotation's entitled signers, by sync ---------

func id17EntitledSigners(x *xp) CheckOutcome {
	s := x.id
	// recover: a fresh victim whose quorum has updated [a] → [n], and Q's
	// recovery of its handle onto a fresh w, signed by the chosen sets.
	recover := func(withN, withA, withW bool) (bool, hash.Hash, hash.Hash, error) {
		v, err := x.victim(s)
		if err != nil {
			return false, hash.Hash{}, hash.Hash{}, err
		}
		ks, err := s.keys(2)
		if err != nil {
			return false, hash.Hash{}, hash.Hash{}, err
		}
		n, w := ks[0], ks[1]
		u, err := s.update(v.q, n, v.a)
		if err != nil {
			return false, hash.Hash{}, hash.Hash{}, err
		}
		if err := x.syncOK(s, u); err != nil {
			return false, hash.Hash{}, hash.Hash{}, err
		}
		var by []multiSigSigner
		if withN {
			by = append(by, n)
		}
		if withA {
			by = append(by, v.a)
		}
		if withW {
			by = append(by, w)
		}
		old := v.hk.identity.ContentHash
		rec, err := s.lifecycle(types.KindIdentityRotationRecovery, v.q, w.identity.ContentHash, v.cert.h, &old, by...)
		if err != nil {
			return false, hash.Hash{}, hash.Hash{}, err
		}
		ok, err := x.applied(s, rec)
		if err != nil {
			return false, hash.Hash{}, hash.Hash{}, err
		}
		got, err := x.entry(w.identity.ContentHash)
		return ok, got, v.pub.h, err
	}

	if ok, got, pub, err := recover(true, true, true); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("Q's recovery signed by its current set (n), its cached publish's set (a) and its attested key (w), delivered by sync, was refused: the receiving side did not keep every signer the recovery's rules judge it by (companion DRAFT 18 §0)")
	} else if got != pub {
		return FailCheck(fmt.Sprintf("Q's recovery signed by n, a and w was applied, but the entry for w is %s, not Q's publish: w's signature was not kept over the sync (DRAFT 18 §0, item 54)", got))
	}
	if ok, _, _, err := recover(false, true, true); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("a recovery signed by the cached publish's set and w, but not by Q's current set n, was applied (item 49: both anchors)")
	}
	if ok, _, _, err := recover(true, false, true); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("a recovery signed by Q's current set and w, but not by the cached publish's set a, was applied (item 49: both anchors)")
	}
	if ok, got, _, err := recover(true, true, false); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("control: a recovery signed by n and a, w's signature dropped, was refused; want applied, with no entry for w (DRAFT 18 §0's control)")
	} else if !got.IsZero() {
		return FailCheck(fmt.Sprintf("control: a recovery w never signed moved the entry to w (entry %s; item 54)", got))
	}

	// A handoff: both keys are entitled.
	for _, both := range []bool{true, false} {
		v, err := x.victim(s)
		if err != nil {
			return fixtureFail(err)
		}
		k1s, err := s.keys(1)
		if err != nil {
			return fixtureFail(err)
		}
		k1 := k1s[0]
		by := []multiSigSigner{v.hk}
		if both {
			by = append(by, k1)
		}
		ho, err := s.lifecycle(types.KindIdentityRotationHandoff, v.hk.identity.ContentHash, k1.identity.ContentHash, v.cert.h, nil, by...)
		if err != nil {
			return fixtureFail(err)
		}
		ok, err := x.applied(s, ho)
		if err != nil {
			return fixtureFail(err)
		}
		if both {
			if !ok {
				return FailCheck("a handoff k0 → k1 signed by both, delivered by sync, was refused: the receiving side did not keep k1's half of the dual signature (§4.3, DRAFT 18 §0)")
			}
			if got, err := x.entry(k1.identity.ContentHash); err != nil {
				return fixtureFail(err)
			} else if got != v.pub.h {
				return FailCheck(fmt.Sprintf("a handoff k0 → k1 signed by both was applied, but the entry for k1 is %s, not Q's publish (item 54)", got))
			}
		} else if ok {
			return FailCheck("a handoff k0 → k1 signed by k0 only was applied (§4.3: dual-signed)")
		}
	}
	return PassCheck("over sync: a recovery signed by Q's current set, its cached publish's set and its attested key was applied and moved the entry; dropping either set refused it; dropping the attested key's signature applied it and moved nothing; a dual-signed handoff was applied and moved the entry, a half-signed one refused")
}

// --- repair set §7.2: two statements reading one entry, both orders --------

func id17OneEntry(x *xp) CheckOutcome {
	// arm builds the fixture and sends R and X in one merge. It reports
	// whether R's path sorts before X's, X's verdict, and a failure if R was
	// not applied or did not move the entry.
	arm := func() (rFirst, xBound bool, fail *CheckOutcome, err error) {
		v, err := x.victim(x.id)
		if err != nil {
			return false, false, nil, err
		}
		ks, err := x.atk.keys(2)
		if err != nil {
			return false, false, nil, err
		}
		b, k1 := ks[0], ks[1]
		k1h := k1.identity.ContentHash
		qq, err := x.atk.quorum(b)
		if err != nil {
			return false, false, nil, err
		}
		qqCert, err := x.atk.cert(qq.h, k1h, b)
		if err != nil {
			return false, false, nil, err
		}
		qqPub, err := x.atk.publish(qq.h, b, nil, k1h, b, k1)
		if err != nil {
			return false, false, nil, err
		}
		for _, st := range []xpStmt{qq, qqCert, qqPub} {
			if err := x.syncOK(x.atk, st); err != nil {
				return false, false, nil, err
			}
		}
		if got, err := x.entry(k1h); err != nil {
			return false, false, nil, err
		} else if got != qqPub.h {
			return false, false, nil, fmt.Errorf("Q′'s publish signed by k1 did not seed the entry for k1 (entry %s), so the arm cannot show the move", got)
		}
		old := v.hk.identity.ContentHash
		rec, err := x.id.lifecycle(types.KindIdentityRotationRecovery, v.q, k1h, v.cert.h, &old, v.a, k1)
		if err != nil {
			return false, false, nil, err
		}
		to, err := x.fresh()
		if err != nil {
			return false, false, nil, err
		}
		xr, err := x.atk.lifecycle(types.KindIdentityRotationRecovery, qq.h, to, qqCert.h, &k1h, b)
		if err != nil {
			return false, false, nil, err
		}
		rbs, rex, err := x.read(x.id, []xpStmt{rec})
		if err != nil {
			return false, false, nil, err
		}
		xbs, xex, err := x.read(x.atk, []xpStmt{xr})
		if err != nil {
			return false, false, nil, err
		}
		st, code, err := mergeAt(x.ctx, x.a, append(rbs, xbs...), append(rex, xex...))
		if err != nil {
			return false, false, nil, err
		}
		if st != 200 {
			return false, false, nil, fmt.Errorf("tree:merge of the two recoveries answered %d %q; want 200", st, code)
		}
		rFirst = rec.bare < xr.bare
		if got, err := x.boundAt(rec.bare); err != nil {
			return false, false, nil, err
		} else if got != rec.h {
			o := FailCheck(fmt.Sprintf("Q's recovery of h onto k1, signed by Q and k1, in one merge with Q′'s recovery naming k1, was unbound (Q's first: %v)", rFirst))
			return rFirst, false, &o, nil
		}
		if got, err := x.entry(k1h); err != nil {
			return false, false, nil, err
		} else if got != v.pub.h {
			o := FailCheck(fmt.Sprintf("after one merge carrying Q's recovery onto k1, signed by k1, the entry for k1 is %s, not Q's publish (Q's first: %v; item 54)", got, rFirst))
			return rFirst, false, &o, nil
		}
		got, err := x.boundAt(xr.bare)
		if err != nil {
			return false, false, nil, err
		}
		return rFirst, got == xr.h, nil, nil
	}

	verdicts := map[bool]bool{} // rFirst → X bound
	// At least minRounds, and until both path orders have occurred: a seat
	// may bind in path order or in map order, and each needs both.
	const minRounds, maxRounds = 4, 12
	for i := 0; i < maxRounds && (i < minRounds || len(verdicts) < 2); i++ {
		rFirst, xBound, fail, err := arm()
		if err != nil {
			return fixtureFail(err)
		}
		if fail != nil {
			return *fail
		}
		if prev, seen := verdicts[rFirst]; seen && prev != xBound {
			return FailCheck(fmt.Sprintf("in the same bind order (Q's first: %v), Q′'s recovery was bound in one round and unbound in another", rFirst))
		}
		verdicts[rFirst] = xBound
	}
	if len(verdicts) < 2 {
		return fixtureFail(fmt.Errorf("%d rounds of fresh identities produced only one bind order of the two paths", maxRounds))
	}
	if verdicts[true] != verdicts[false] {
		return FailCheck(fmt.Sprintf("Q′'s recovery, judged against the entry for k1 that Q's recovery in the same merge moves, was bound=%v when Q's recovery bound first and bound=%v when Q′'s did: the merge's order decided a verdict (repair set §7.2)", verdicts[true], verdicts[false]))
	}
	return PassCheck(fmt.Sprintf("in both bind orders: Q's recovery onto k1 was bound and moved the entry for k1 to Q's publish, and Q′'s recovery naming k1 had one verdict (bound=%v)", verdicts[true]))
}

// --- repair set §7.4: a revocation ahead of its chain ----------------------

func id17RevocationAhead(x *xp) CheckOutcome {
	s := x.id
	for _, outsider := range []bool{false, true} {
		ks, err := s.keys(3)
		if err != nil {
			return fixtureFail(err)
		}
		a, hk, stranger := ks[0], ks[1], ks[2]
		h := hk.identity.ContentHash
		qst, err := s.quorum(a)
		if err != nil {
			return fixtureFail(err)
		}
		cert, err := s.cert(qst.h, h, a)
		if err != nil {
			return fixtureFail(err)
		}
		pub, err := s.publish(qst.h, a, nil, h, a, hk)
		if err != nil {
			return fixtureFail(err)
		}
		// The cert as the source holds it now: its revocation unbinds it there.
		cbs, cex, err := x.read(s, []xpStmt{cert})
		if err != nil {
			return fixtureFail(err)
		}
		by := a
		if outsider {
			by = stranger
		}
		rev, err := s.revocationAt(qst.h, cert.h, by)
		if err != nil {
			return fixtureFail(err)
		}

		if err := x.syncOK(s, rev); err != nil {
			return fixtureFail(err)
		}
		if got, err := x.boundAt(rev.bare); err != nil {
			return fixtureFail(err)
		} else if got != rev.h {
			return FailCheck(fmt.Sprintf("outsider=%v: a revocation that arrived before its revoker's quorum was unbound on arrival (bound %s): unbinding a revocation fails open — when its chain arrives, it is gone and its target live (repair set §7.4)", outsider, got))
		}
		// The chain: Q, then Q's publish signed by h. A keeper selects from
		// bound state (item 42), so the revocation's signature, carried while
		// the reader held no Q, was not kept; the later sync binds it at its
		// pointer, one way a signature reaches a reader beside carrying.
		for _, st := range []xpStmt{qst, pub} {
			if err := x.syncOK(s, st); err != nil {
				return fixtureFail(err)
			}
		}
		if err := x.pin(s, rev); err != nil {
			return fixtureFail(err)
		}
		if got, err := x.entry(h); err != nil {
			return fixtureFail(err)
		} else if got != pub.h {
			return fixtureFail(fmt.Errorf("outsider=%v: Q's publish signed by h did not seed the entry for h (entry %s)", outsider, got))
		}
		if st, code, err := mergeAt(x.ctx, x.a, cbs, cex); err != nil {
			return fixtureFail(err)
		} else if st != 200 {
			return fixtureFail(fmt.Errorf("tree:merge of the cert answered %d %q; want 200", st, code))
		}
		certAt, err := x.boundAt(cert.bare)
		if err != nil {
			return fixtureFail(err)
		}
		if got, err := x.boundAt(rev.bare); err != nil {
			return fixtureFail(err)
		} else if got != rev.h {
			return FailCheck(fmt.Sprintf("outsider=%v: the revocation was unbound once its chain and its target arrived (bound %s); want bound (repair set §7.4)", outsider, got))
		}
		if !outsider && certAt == cert.h {
			return FailCheck("Q's revocation arrived ahead of Q and the entry for h, then both arrived, then the cert: the cert was kept, so the revocation counted for nothing once it could verify (repair set §7.4, items 15, 56)")
		}
		if outsider && certAt != cert.h {
			return FailCheck("control: a revocation signed by a key outside Q ended the cert at the contact (bound " + certAt.String() + ")")
		}
	}
	return PassCheck("a revocation that arrived ahead of its quorum stayed bound and ended the cert once its chain arrived; control: one signed outside Q stayed bound and ended nothing")
}

// --- repair set §7.1: §9.2 confines the controllers that are not the handle -

func id17Confinement(x *xp) CheckOutcome {
	s := x.id
	trust := func(q hash.Hash) error {
		st, _, err := identitysdk.NewClient(x.a).Configure(x.ctx, types.IdentityConfigureRequestData{
			TrustsQuorum: q,
			ControllerGrants: []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{x.base + "/*"}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			}},
		})
		if err != nil || st != 200 {
			return fmt.Errorf("configure the reader to trust Q: status=%d err=%v", st, err)
		}
		return nil
	}
	certOf := func(tier func(hash.Hash) string, attesting, attested hash.Hash, function, mode string, by multiSigSigner) (xpStmt, error) {
		props, err := types.EncodeProperties(types.IdentityCertProperties{Kind: types.KindIdentityCert, Function: function, Mode: mode})
		if err != nil {
			return xpStmt{}, err
		}
		return s.identityStmtAt(tier, types.AttestationData{Attesting: attesting, Attested: attested, Properties: props}, by)
	}
	agentBy := func(k multiSigSigner) (bool, error) {
		to, err := x.fresh()
		if err != nil {
			return false, err
		}
		st, err := certOf(identity.PublicCertPath, k.identity.ContentHash, to, types.FunctionAgent, types.ModePublic, k)
		if err != nil {
			return false, err
		}
		return x.applied(s, st)
	}

	// Three-key: c is the handle.
	ks, err := s.keys(3)
	if err != nil {
		return fixtureFail(err)
	}
	a, c, k1 := ks[0], ks[1], ks[2]
	q, err := s.quorum(a)
	if err != nil {
		return fixtureFail(err)
	}
	cert, err := s.cert(q.h, c.identity.ContentHash, a)
	if err != nil {
		return fixtureFail(err)
	}
	for _, st := range []xpStmt{q, cert} {
		if err := x.syncOK(s, st); err != nil {
			return fixtureFail(err)
		}
	}
	if err := trust(q.h); err != nil {
		return fixtureFail(err)
	}
	if ok, err := agentBy(c); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("three-key: a public agent cert signed by the controller, which is the handle, was refused at the identity's agent: §9.2 confines only controllers that are not handle-bearing (repair set §7.1; §4.1, §4.2)")
	}
	ho, err := s.lifecycle(types.KindIdentityRotationHandoff, c.identity.ContentHash, k1.identity.ContentHash, cert.h, nil, c, k1)
	if err != nil {
		return fixtureFail(err)
	}
	if ok, err := x.applied(s, ho); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("three-key: a handoff of the handle, signed by both keys, was refused at the identity's agent (§4.3; repair set §7.1)")
	}

	// Four-key: c4 is an internal controller, i its identifier.
	ks, err = s.keys(3)
	if err != nil {
		return fixtureFail(err)
	}
	a4, c4, i := ks[0], ks[1], ks[2]
	q4, err := s.quorum(a4)
	if err != nil {
		return fixtureFail(err)
	}
	ctl, err := certOf(identity.InternalCertPath, q4.h, c4.identity.ContentHash, types.FunctionController, types.ModeInternal, a4)
	if err != nil {
		return fixtureFail(err)
	}
	idc, err := certOf(identity.InternalCertPath, c4.identity.ContentHash, i.identity.ContentHash, types.FunctionIdentifier, types.ModeInternal, c4)
	if err != nil {
		return fixtureFail(err)
	}
	if err := x.syncOK(s, q4); err != nil {
		return fixtureFail(err)
	}
	if err := trust(q4.h); err != nil {
		return fixtureFail(err)
	}
	for _, st := range []xpStmt{ctl, idc} {
		if ok, err := x.applied(s, st); err != nil {
			return fixtureFail(err)
		} else if !ok {
			return fixtureFail(fmt.Errorf("four-key: %s was refused at the identity's agent", st.bare))
		}
	}
	if ok, err := agentBy(c4); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("four-key: a public agent cert signed by the internal controller was kept at the identity's agent (§9.2)")
	}
	if ok, err := agentBy(i); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return FailCheck("four-key control: a public agent cert signed by the identifier was refused, so the refusal above cannot be §9.2's")
	}
	ret, err := s.lifecycle(types.KindIdentityRetirement, q4.h, c4.identity.ContentHash, ctl.h, nil, a4)
	if err != nil {
		return fixtureFail(err)
	}
	ret.bare = identity.InternalCertPath(ret.h)
	if ok, err := x.applied(s, ret); err != nil {
		return fixtureFail(err)
	} else if !ok {
		return fixtureFail(fmt.Errorf("four-key: Q's retirement of c's cert was refused at the identity's agent"))
	}
	if ok, err := agentBy(c4); err != nil {
		return fixtureFail(err)
	} else if ok {
		return FailCheck("four-key: a public agent cert signed by a retired internal controller was kept (repair set §7.1: an ended controller stays confined)")
	}
	return PassCheck("three-key: the handle's public agent cert and its handoff were kept; four-key: a public agent cert signed by the internal controller was refused, retired or not, and one signed by the identifier kept")
}

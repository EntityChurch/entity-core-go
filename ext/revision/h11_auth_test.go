package revision

import (
	"github.com/fxamacker/cbor/v2"

	"context"
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-
// ITS-PREFIX §3j: completing an unfinished apply is not the peer's own act. It
// runs under the capability the apply ran under, kept in the record, checked
// again now; when that no longer holds, the completion binds nothing more, the
// record is removed under REVISION's own grant, and head stays at `from`.

// stoppedApply starts a merge of an n-path version into data/ under the
// applier's capability and stops it before binding n/2. It returns the
// version, its paths, and the capability.
func stoppedApply(t *testing.T, f *autoVersionFixture, h *Handler, n int) (hash.Hash, map[string]hash.Hash, hash.Hash) {
	t.Helper()
	hctx := newTestContextWithFixture(f)
	hctx.LocalIdentityHash = f.identity.ContentHash
	ahctx := f.underApplier(t, hctx)
	v, added := remoteVersion(t, f, "remote", n, hash.Hash{})
	applyStopHook = func(at string, i int) bool { return at == "bind" && i == n/2 }
	resp := mergeSupplied(t, h, ahctx, "data/", v)
	applyStopHook = nil
	if resp.Status != 500 {
		t.Fatalf("rig: the stopped merge answered %d, want 500", resp.Status)
	}
	if rec, ok := f.applying(t, f.prefixHash("data/")); !ok || rec.Capability != ahctx.CallerCapability.ContentHash {
		t.Fatalf("rig: the record is %+v (bound=%v), want one carrying the apply's capability", rec, ok)
	}
	return v, added, ahctx.CallerCapability.ContentHash
}

// landedSplit reports how many of added are bound at data/, and whether any
// is bound to something else.
func landedSplit(t *testing.T, f *autoVersionFixture, added map[string]hash.Hash) int {
	t.Helper()
	landed := 0
	for p, want := range added {
		if got, ok := f.li.Get("data/" + p); ok {
			if got != want {
				t.Errorf("data/%s is %s, want %s or unbound", p, got, want)
			}
			landed++
		}
	}
	return landed
}

// TestH11Auth2_ARevokedCapabilityCompletesNothingMore — H11-AUTH-2 (in
// process): an apply interrupted after its first binding, its caller's
// capability then revoked, then a restart. The remaining bindings are not
// written, the landed ones stay, head is `from`, the record is gone. The
// control (no revocation) completes, and head advances to the version.
func TestH11Auth2_ARevokedCapabilityCompletesNothingMore(t *testing.T) {
	const n = 20
	for _, revoke := range []bool{true, false} {
		t.Run(fmt.Sprintf("revoked=%v", revoke), func(t *testing.T) {
			f := newAutoVersionFixture(t)
			drain(t, f)
			h := NewHandler()
			h.SetAutoVersioner(f.av)
			v, added, applyCap := stoppedApply(t, f, h, n)
			if before := landedSplit(t, f, added); before != n/2 {
				t.Fatalf("rig: %d of %d bound after the stop, want %d", before, n, n/2)
			}
			if revoke {
				hctx := newTestContextWithFixture(f)
				if _, err := hctx.RevokeCapability(applyCap, "h11-auth-2"); err != nil {
					t.Fatal(err)
				}
			}

			f.av.Load() // the restart

			ph := f.prefixHash("data/")
			if _, ok := f.applying(t, ph); ok {
				t.Error("the apply record survived the restart")
			}
			head, hasHead := f.head("data/")
			landed := landedSplit(t, f, added)
			if revoke {
				if hasHead {
					t.Errorf("head is %s after a withdrawn completion, want `from` (none)", head)
				}
				if landed != n/2 {
					t.Errorf("%d of %d paths bound after a withdrawn completion, want the %d that landed before the stop and no more", landed, n, n/2)
				}
				return
			}
			if head != v {
				t.Errorf("control: head is %s, want the version applied %s", head, v)
			}
			if landed != n {
				t.Errorf("control: %d of %d paths bound, want all", landed, n)
			}
		})
	}
}

// TestH11Auth1_ARecordREVISIONDidNotWriteCompletesNothing — H11-AUTH-1 (in
// process; the oracle row drives it on the wire): an `applying` record
// written directly by a principal whose capability covers the record's path
// and nothing under the prefix, naming a version that binds data/x. At the
// next start data/x is not bound and the record is removed. Three shapes:
// no capability; a capability of the writer's own; and a capability held
// here that does cover the prefix, which the writer named but did not apply
// under. The third is the field read as authority, the hole §3j left open.
// The fourth is H11-AUTH-3 (kept-version §3l): a capability REVISION retains
// for another principal's apply.
func TestH11Auth1_ARecordREVISIONDidNotWriteCompletesNothing(t *testing.T) {
	for _, shape := range []string{"no capability", "the writer's own", "another principal's", "retained for another apply"} {
		t.Run(shape, func(t *testing.T) {
			f := newAutoVersionFixture(t)
			drain(t, f)
			v, added := remoteVersion(t, f, "remote", 3, hash.Hash{})
			rec := types.RevisionApplyingData{Prefix: resolvePrefix("data/", f.nsID), Version: v}
			switch shape {
			case "the writer's own":
				// Standing, and covering the record's path and nothing under
				// the prefix: H11-AUTH-1's principal, naming itself.
				rec.Capability = f.issuedCap(t, []types.GrantEntry{{
					Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
					Operations: types.CapabilityScope{Include: []string{"put"}},
					Resources:  types.CapabilityScope{Include: []string{applyingPath(f.prefixHash("data/"))}},
				}}).ContentHash
			case "another principal's":
				rec.Capability = f.applierCap(t).ContentHash // standing and covering data/*
			case "retained for another apply":
				// H11-AUTH-3 (kept-version §3l): the capability is one REVISION
				// really retains, for another principal's apply at another
				// prefix. The retention proves that record, never this one.
				capEnt := f.applierCap(t)
				rec.Capability = capEnt.ContentHash
				other, err := types.RevisionApplyingData{Prefix: resolvePrefix("other/", f.nsID), Version: v, Capability: capEnt.ContentHash}.ToEntity()
				if err != nil {
					t.Fatal(err)
				}
				abs := capability.Canonicalize(applyingPath(f.prefixHash("other/")), f.kp.PeerID())
				if err := store.Retain(store.DurableContent(f.cs), capEnt.ContentHash, store.BoundEffect(abs, handler.ApplyAuthority(other.ContentHash))); err != nil {
					t.Fatal(err)
				}
			}
			ent, err := rec.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			f.cs.Put(ent)
			ph := f.prefixHash("data/")
			if err := f.li.Set(applyingPath(ph), ent.ContentHash); err != nil {
				t.Fatal(err)
			}

			f.av.Load()

			if _, ok := f.applying(t, ph); ok {
				t.Error("the record survived the start")
			}
			if n := landedSplit(t, f, added); n != 0 {
				t.Errorf("%d paths bound by a record REVISION did not write", n)
			}
			if head, ok := f.head("data/"); ok {
				t.Errorf("head moved to %s", head)
			}
		})
	}
}

// TestH11Auth_TheWithdrawalRemovesTheRecordUnderREVISIONsGrant — §3j.2: the
// record is removed under REVISION's own grant (system/revision/* is its
// managed namespace). A grant that does not cover it removes nothing, and the
// completion fails rather than reading the removal as done.
func TestH11Auth_TheWithdrawalRemovesTheRecordUnderREVISIONsGrant(t *testing.T) {
	f := newAutoVersionFixture(t)
	drain(t, f)
	h := NewHandler()
	h.SetAutoVersioner(f.av)
	_, _, applyCap := stoppedApply(t, f, h, 10)
	hctx := newTestContextWithFixture(f)
	if _, err := hctx.RevokeCapability(applyCap, "withdraw"); err != nil {
		t.Fatal(err)
	}
	// REVISION's grant without its own namespace: the pull and merge entries only.
	scope := (&Handler{}).Manifest().InternalScope[:2]
	if _, err := peer.InstallHandlerGrant(f.kp, f.identity, f.cs, f.li, handlerPattern, scope); err != nil {
		t.Fatal(err)
	}
	ph := f.prefixHash("data/")
	own := handler.OwnCodeContext(f.cs, f.li, hctx.LocalPeerID, f.identity.ContentHash, handlerPattern)
	var warnings []types.RevisionCascadeWarningData
	if err := completePending(own, ph, func(c entity.Entity) *handler.HandlerContext { return standingContext(hctx, c) }, &warnings); err == nil {
		t.Error("a withdrawal whose record removal was refused reported success")
	}
	if _, ok := f.applying(t, ph); !ok {
		t.Error("the record was removed without REVISION's grant covering it")
	}
}

// TestH11Auth_ABindingTheCapabilityDoesNotCoverStopsTheCompletion — §3j.2:
// "When the capability no longer holds, or does not cover a binding, the
// completion binds nothing more." The record is REVISION's (its chain kept
// under the record, as transcribe keeps it), its capability standing, and it
// covers put on data/remote-000..009 only: the completion binds what it covers in
// order, stops at the first binding it does not, removes the record, and head
// stays at `from`. The control covers all of data/ and completes.
func TestH11Auth_ABindingTheCapabilityDoesNotCoverStopsTheCompletion(t *testing.T) {
	for _, narrow := range []bool{true, false} {
		t.Run(fmt.Sprintf("narrow=%v", narrow), func(t *testing.T) {
			f := newAutoVersionFixture(t)
			drain(t, f)
			v, added := remoteVersion(t, f, "remote", 20, hash.Hash{})
			put := []string{"data/*"}
			if narrow {
				put = nil
				for i := 0; i < 10; i++ {
					put = append(put, fmt.Sprintf("data/remote-%03d", i))
				}
			}
			capEnt := f.issuedCap(t, []types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Operations: types.CapabilityScope{Include: []string{"get", "put"}},
				Resources:  types.CapabilityScope{Include: put},
			}})
			hctx := newTestContextWithFixture(f)
			hctx.LocalIdentityHash = f.identity.ContentHash
			ph := f.prefixHash("data/")
			rec, err := types.RevisionApplyingData{Prefix: resolvePrefix("data/", f.nsID), Version: v, Capability: capEnt.ContentHash}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			retention, err := hctx.BeginBoundRetention(applyingPath(ph), handler.ApplyAuthority(rec.ContentHash))
			if err != nil {
				t.Fatal(err)
			}
			if err := hctx.KeepCapability(capEnt, retention.Effect()); err != nil {
				t.Fatal(err)
			}
			f.cs.Put(rec)
			if err := f.li.Set(applyingPath(ph), rec.ContentHash); err != nil {
				t.Fatal(err)
			}
			if err := retention.Bound(); err != nil {
				t.Fatal(err)
			}

			f.av.Load()

			if _, ok := f.applying(t, ph); ok {
				t.Error("the record survived the start")
			}
			landed := landedSplit(t, f, added)
			head, hasHead := f.head("data/")
			if !narrow {
				if landed != len(added) || head != v {
					t.Errorf("control: %d of %d bound, head %s; want all and %s", landed, len(added), head, v)
				}
				return
			}
			if landed != 10 {
				t.Errorf("%d of %d bound; want the 10 the capability covers (remote-000..009), then nothing more", landed, len(added))
			}
			if hasHead {
				t.Errorf("head moved to %s on a withdrawn completion", head)
			}
		})
	}
}

// TestH11Auth4_APeerRootApplyArmsItsOwnCompletion — H11-AUTH-4 (KEPT §3n.1,
// in process as H11-AUTH-2): a peer-root merge interrupted after its first
// binding, then a restart. The apply armed a standing capability for itself
// (granter and grantee the local peer, `put` on the prefix's bindings,
// recorded at issuance), so the completion runs: head advances to the
// version and every path is bound. Control: the peer revokes the armed
// capability before the restart, and §3j's withdrawal applies (head stays,
// no more paths, the record is gone). Before §3n.1 a peer-root apply recorded
// no capability and its completion bound nothing.
func TestH11Auth4_APeerRootApplyArmsItsOwnCompletion(t *testing.T) {
	const n = 20
	for _, revoke := range []bool{false, true} {
		t.Run(fmt.Sprintf("revoked=%v", revoke), func(t *testing.T) {
			f := newAutoVersionFixture(t)
			drain(t, f)
			h := NewHandler()
			h.SetAutoVersioner(f.av)
			h.SetupAuthority(f.kp, f.identity)
			hctx := newTestContextWithFixture(f)
			hctx.LocalIdentityHash = f.identity.ContentHash
			hctx.Origin = handler.OriginPeer
			hctx.CallerCapability = entity.Entity{}
			if !hctx.PeerOwnAct() {
				t.Fatal("rig: the merge is not the peer's own act")
			}
			v, added := remoteVersion(t, f, "remote", n, hash.Hash{})
			applyStopHook = func(at string, i int) bool { return at == "bind" && i == n/2 }
			resp := mergeSupplied(t, h, hctx, "data/", v)
			applyStopHook = nil
			if resp.Status != 500 {
				t.Fatalf("rig: the stopped merge answered %d, want 500", resp.Status)
			}
			ph := f.prefixHash("data/")
			rec, ok := f.applying(t, ph)
			if !ok || rec.Capability.IsZero() {
				t.Fatalf("a peer-root apply recorded %+v (bound=%v), want a capability it armed", rec, ok)
			}
			capEnt, held := f.cs.Get(rec.Capability)
			if !held {
				t.Fatal("the armed capability is not held")
			}
			tok, err := types.CapabilityTokenDataFromEntity(capEnt)
			if err != nil {
				t.Fatal(err)
			}
			if g, _ := tok.Granter.SingleHash(); g != f.identity.ContentHash || tok.Grantee != f.identity.ContentHash {
				t.Errorf("the armed capability is granted by %s to %s, want the local peer both", g, tok.Grantee)
			}
			if !capability.HoldsIssuanceRecord(f.li, capEnt.ContentHash) {
				t.Error("the armed capability was not recorded at issuance")
			}
			if before := landedSplit(t, f, added); before != n/2 {
				t.Fatalf("rig: %d of %d bound after the stop, want %d", before, n, n/2)
			}
			if revoke {
				if _, err := newTestContextWithFixture(f).RevokeCapability(rec.Capability, "h11-auth-4"); err != nil {
					t.Fatal(err)
				}
			}

			f.av.Load() // the restart

			if _, ok := f.applying(t, ph); ok {
				t.Error("the apply record survived the restart")
			}
			head, hasHead := f.head("data/")
			landed := landedSplit(t, f, added)
			if revoke {
				if hasHead || landed != n/2 {
					t.Errorf("control: after the armed capability was revoked, head=%s (bound=%v) and %d of %d bound; want no head and %d", head, hasHead, landed, n, n/2)
				}
				return
			}
			if head != v || landed != n {
				t.Errorf("head is %s with %d of %d bound, want the version %s and all of them", head, landed, n, v)
			}
		})
	}
}

// TestH11_AForeignHeadRemovesTheRecordAndBindsNothing — REV-APPLY-FOREIGN-HEAD
// (KEPT §3r.3 item 1): an apply stopped half way, then head moved by another
// act. The next revision operation removes the record, binds nothing more,
// leaves head where it is, and succeeds. go answered an error until
// 2026-12-11.
func TestH11_AForeignHeadRemovesTheRecordAndBindsNothing(t *testing.T) {
	const n = 10
	f := newAutoVersionFixture(t)
	drain(t, f)
	h := NewHandler()
	h.SetAutoVersioner(f.av)
	hctx := newTestContextWithFixture(f)
	ph := f.prefixHash("data/")

	v, added := remoteVersion(t, f, "remote", n, hash.Hash{})
	applyStopHook = func(at string, i int) bool { return at == "bind" && i == n/2 }
	if resp := mergeSupplied(t, h, f.underApplier(t, hctx), "data/", v); resp.Status != 500 {
		t.Fatalf("rig: the stopped merge answered %d, want 500", resp.Status)
	}
	applyStopHook = nil
	landed := landedSplit(t, f, added)
	if landed == 0 || landed == n {
		t.Fatalf("rig: %d of %d landed; want a half-applied tree", landed, n)
	}
	other := versionOf(t, f.cs, map[string]hash.Hash{"elsewhere": f.putEntity(t, "", "app/doc", map[string]string{"v": "x"})})
	if err := f.li.Set(headPath(ph), other); err != nil {
		t.Fatal(err)
	}

	resp, err := h.Handle(context.Background(), makeRequest(t, hctx, "status", types.RevisionStatusParamsData{Prefix: "data/"}))
	if err != nil || resp.Status != 200 {
		t.Fatalf("the next operation answered %v / %d; want 200", err, resp.Status)
	}
	if _, ok := f.applying(t, ph); ok {
		t.Error("the record survived")
	}
	if got := landedSplit(t, f, added); got != landed {
		t.Errorf("%d paths bound after the record was removed; %d had landed", got, landed)
	}
	if head, _ := f.head("data/"); head != other {
		t.Errorf("head is %s; want it where the other act left it, %s", head, other)
	}
}

// TestH11_ARecordNobodyArmedSuppressesNoVersion — REV-APPLY-FORGED-NO-SUPPRESS
// (KEPT §3r.3 item 3): a record §3l would not arm — written directly, naming
// a version and a from that head is neither of — then a live write under an
// auto-versioned prefix: the write is versioned. Before §3r.3 item 1 the
// record answered an error at every emit and the prefix stopped versioning.
func TestH11_ARecordNobodyArmedSuppressesNoVersion(t *testing.T) {
	f := newAutoVersionFixture(t)
	drain(t, f)
	f.enableTracking(t, "data/")
	f.enableAutoVersion(t, "data/", nil)
	ph := f.prefixHash("data/")
	f.putEntity(t, "data/a", "app/doc", map[string]string{"v": "1"})
	first, ok := f.head("data/")
	if !ok {
		t.Fatal("rig: the first write was not versioned")
	}

	v, _ := remoteVersion(t, f, "remote", 3, hash.Hash{})
	from := versionOf(t, f.cs, map[string]hash.Hash{"x": f.putEntity(t, "", "app/doc", map[string]string{"v": "from"})})
	ent, err := types.RevisionApplyingData{Prefix: resolvePrefix("data/", f.nsID), Version: v, From: from}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	f.cs.Put(ent)
	if err := f.li.Set(applyingPath(ph), ent.ContentHash); err != nil {
		t.Fatal(err)
	}

	f.putEntity(t, "data/b", "app/doc", map[string]string{"v": "2"})
	head, _ := f.head("data/")
	if head == first {
		t.Fatal("the live write was not versioned: a record nobody armed suppressed the prefix's versioning")
	}
	if _, ok := f.applying(t, ph); ok {
		t.Error("the record survived the emit")
	}
}

// TestARMReplay1_AnApplyRecordPutBackAfterItsCompletionCompletesNothing is
// ARM-REPLAY-1 at REVISION (binding-admission §24.1: a proof ends with its
// record). An apply stopped mid-way completes at a restart and its record is
// removed. A put then binds the record's bytes back and puts head back at the
// record's `from` (none), as rust measured on its own kernel: at the next
// restart the completion binds nothing, and head stays where the put left it.
// The fixture wires no commit observer, so the proof must end at the
// removal itself (endApplyRecord), not only on the observer's commit.
// Control: the stopped apply's own completion advances head to the version.
//
// Mutation: drop the release from endApplyRecord → red (the completion
// re-applies and head advances again).
func TestARMReplay1_AnApplyRecordPutBackAfterItsCompletionCompletesNothing(t *testing.T) {
	f := newAutoVersionFixture(t)
	drain(t, f)
	h := NewHandler()
	h.SetAutoVersioner(f.av)
	v, _, _ := stoppedApply(t, f, h, 6)
	ph := f.prefixHash("data/")
	recHash, ok := f.li.Get(applyingPath(ph))
	if !ok {
		t.Fatal("rig: no apply record after the stop")
	}

	f.av.Load() // the restart: the completion runs
	if head, _ := f.head("data/"); head != v {
		t.Fatalf("control: head is %s after the completion, want the version %s", head, v)
	}
	if _, ok := f.applying(t, ph); ok {
		t.Fatal("rig: the record survived its completion")
	}

	// The put: head back at `from` (none), the record bound again.
	f.li.Remove(headPath(ph))
	f.li.Set(applyingPath(ph), recHash)
	drain(t, f)

	f.av.Load() // the next restart
	if head, ok := f.head("data/"); ok {
		t.Fatalf("an apply record put back after its completion completed again: head is %s, want none, where the put left it", head)
	}
}

// TestARMReplay2_AnApplyRecordAnotherWriterEndedAndBoundBackCompletesNothing is
// ARM-REPLAY-2 at REVISION's apply record (binding-admission §25.1, §26). Its
// trigger is a restart, which no wire operation reaches, so it is driven here.
// A stopped apply's record is replaced by another writer's put, or removed,
// and its old bytes are bound back; the restart completes nothing. Control:
// the record left in place completes.
//
// Mutation, executed 2026-12-13: the fixture without RetentionEndObserver (a
// write pipeline with no commit observer) → both arms complete the apply, red.
// REVISION's own removals end the proof themselves (ARM-REPLAY-1); a foreign
// write is not one of them, so only the observer ends it.
func TestARMReplay2_AnApplyRecordAnotherWriterEndedAndBoundBackCompletesNothing(t *testing.T) {
	for _, arm := range []string{"control", "put", "remove"} {
		t.Run(arm, func(t *testing.T) {
			f := newAutoVersionFixture(t)
			drain(t, f)
			h := NewHandler()
			h.SetAutoVersioner(f.av)
			v, _, _ := stoppedApply(t, f, h, 6)
			ph := f.prefixHash("data/")
			recHash, ok := f.li.Get(applyingPath(ph))
			if !ok {
				t.Fatal("rig: no apply record after the stop")
			}
			switch arm {
			case "put":
				ent, err := entity.NewEntity("test/arm-replay-2", cbor.RawMessage{0x61, 'x'})
				if err != nil {
					t.Fatal(err)
				}
				other, err := f.cs.Put(ent)
				if err != nil {
					t.Fatal(err)
				}
				f.li.Set(applyingPath(ph), other)
			case "remove":
				f.li.Remove(applyingPath(ph))
			}
			if arm != "control" {
				drain(t, f)
				f.li.Set(applyingPath(ph), recHash)
				drain(t, f)
			}

			f.av.Load() // the restart: the trigger
			head, _ := f.head("data/")
			if arm == "control" {
				if head != v {
					t.Fatalf("control: head is %s after the restart, want the version %s", head, v)
				}
				return
			}
			if head == v {
				t.Fatalf("an apply record another writer's %s ended, bound back, completed on the restart", arm)
			}
		})
	}
}

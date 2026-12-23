package revision

import (
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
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
func TestH11Auth1_ARecordREVISIONDidNotWriteCompletesNothing(t *testing.T) {
	for _, shape := range []string{"no capability", "the writer's own", "another principal's"} {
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

package subscription

import (
	"errors"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// Delivery-time liveness — A-67 DRAFT 3 Amendment 1 §13.1 (arch
// ROUTING-2026-11-20-e G-20b-4 (b), answering go's ROUTING-2026-11-20-b L-5
// (b)), and its §13.3 row "a subscriber whose capability is revoked after
// subscribing: no further notification". At each delivery the engine checks
// that the stored capability is still live: not revoked, not expired, its
// -K record held. When it is not, the subscription delivers nothing further
// and ends. include_payload bodies ride the same check. A failed read of the
// revocation or record state is no verdict: it withholds that notification,
// marked lost with storage_error, and ends nothing (rust R-28f-1, go R-28f-2).

// liveRig subscribes under a capability with get (and include_payload when
// asked), delivers one notification as the control, and returns the rig and
// the capability.
func liveRig(t *testing.T, includePayload bool) (*leanRig, entity.Entity) {
	t.Helper()
	r := newLeanRig(t)
	c := MintSubscriberCap(t, r.engine.store, r.engine.locationIndex, r.identity.ContentHash, []string{"local/data/*"}, "get")
	if st := r.subscribe(t, "local/data/*", c, includePayload); st != 200 {
		t.Fatalf("subscribe: %d", st)
	}
	r.change("local/data/a")
	if n := len(r.notifications(t)); n != 1 {
		t.Fatalf("control: %d notifications delivered while the capability is live, want 1", n)
	}
	return r, c
}

// assertEnded: the next change delivers nothing, and the subscription is
// gone from the engine and the tree, as after unsubscribe.
func assertEnded(t *testing.T, r *leanRig) {
	t.Helper()
	r.change("local/data/b")
	r.change("local/data/c")
	if n := len(r.notifications(t)); n != 1 {
		t.Errorf("%d notifications delivered in all, want only the control's", n)
	}
	r.engine.mu.RLock()
	n := len(r.engine.subscriptions)
	r.engine.mu.RUnlock()
	if n != 0 {
		t.Errorf("%d subscriptions still registered", n)
	}
	if n := len(r.engine.locationIndex.List("system/subscription/")); n != 0 {
		t.Errorf("%d subscriptions still bound", n)
	}
}

func TestDeliveryLiveness_RevokedAfterSubscribingGetsNoFurtherNotification(t *testing.T) {
	r, c := liveRig(t, false)
	if err := r.engine.locationIndex.Set(capability.RevocationPathFor(c.ContentHash), c.ContentHash); err != nil {
		t.Fatal(err)
	}
	assertEnded(t, r)
}

// The body is covered by the same check: the control carries the body, and
// once the capability is revoked nothing leaves, so no body does.
func TestDeliveryLiveness_IncludePayloadBodyStopsWithTheRevocation(t *testing.T) {
	r := newLeanRig(t)
	c := MintSubscriberCap(t, r.engine.store, r.engine.locationIndex, r.identity.ContentHash, []string{"local/data/*"}, "get")
	if st := r.subscribe(t, "local/data/*", c, true); st != 200 {
		t.Fatalf("subscribe: %d", st)
	}
	body := func(seq int) hash.Hash {
		t.Helper()
		ent, err := entity.NewEntity("test/body", cbor.RawMessage([]byte{byte(seq)}))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.engine.store.Put(ent); err != nil {
			t.Fatal(err)
		}
		return ent.ContentHash
	}
	emit := func(path string, h hash.Hash) {
		r.engine.OnTreeChange(store.TreeChangeEvent{Path: "/" + string(r.kp.PeerID()) + "/" + path, Hash: h, ChangeType: store.ChangeCreated})
		time.Sleep(50 * time.Millisecond)
	}
	b1 := body(1)
	emit("local/data/a", b1)
	r.mu.Lock()
	if len(r.delivered) != 1 || r.delivered[0].Included[b1].ContentHash != b1 {
		r.mu.Unlock()
		t.Fatalf("control: want one delivery carrying the body, got %d", len(r.delivered))
	}
	r.mu.Unlock()
	if err := r.engine.locationIndex.Set(capability.RevocationPathFor(c.ContentHash), c.ContentHash); err != nil {
		t.Fatal(err)
	}
	emit("local/data/b", body(2))
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.delivered) != 1 {
		t.Fatalf("%d deliveries after the revocation, want none beyond the control", len(r.delivered)-1)
	}
}

func TestDeliveryLiveness_ExpiredCapabilityEndsTheSubscription(t *testing.T) {
	r := newLeanRig(t)
	past := uint64(time.Now().Add(-48 * time.Hour).UnixMilli())
	end := uint64(time.Now().Add(-24 * time.Hour).UnixMilli())
	c, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{
			{Handlers: types.CapabilityScope{Include: []string{"system/subscription"}}, Resources: types.CapabilityScope{Include: []string{"local/data/*"}}, Operations: types.CapabilityScope{Include: []string{"subscribe"}}},
			{Handlers: types.CapabilityScope{Include: []string{"system/tree"}}, Resources: types.CapabilityScope{Include: []string{"local/data/*"}}, Operations: types.CapabilityScope{Include: []string{"get"}}},
		},
		Granter: types.SingleSigGranter(r.identity.ContentHash), Grantee: r.identity.ContentHash,
		CreatedAt: past, ExpiresAt: &end,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	r.record(t, c)
	if st := r.subscribe(t, "local/data/*", c, false); st != 200 {
		t.Fatalf("subscribe: %d", st)
	}
	r.change("local/data/a")
	if n := len(r.notifications(t)); n != 0 {
		t.Fatalf("%d notifications delivered under an expired capability", n)
	}
	r.engine.mu.RLock()
	defer r.engine.mu.RUnlock()
	if len(r.engine.subscriptions) != 0 {
		t.Fatal("a subscription under an expired capability was not ended")
	}
}

func TestDeliveryLiveness_DroppedIssuanceRecordEndsTheSubscription(t *testing.T) {
	r, c := liveRig(t, false)
	if _, _, err := r.engine.locationIndex.Remove(capability.IssuancePathFor(c.ContentHash)); err != nil {
		t.Fatal(err)
	}
	assertEnded(t, r)
}

// failingIndex fails every checked read under prefix: the store could not
// read, which is not an answer of absence.
type failingIndex struct {
	store.LocationIndex
	prefix string
}

func (f failingIndex) GetErr(path string) (hash.Hash, bool, error) {
	if strings.HasPrefix(path, f.prefix) {
		return hash.Hash{}, false, errors.New("injected read failure")
	}
	return store.GetChecked(f.LocationIndex, path)
}

// TestDeliveryLiveness_AFailedReadWithholdsAndEndsNothing: while the
// revocation or record read fails, nothing is delivered and the subscription
// stays registered and bound; once the store reads again, the next change is
// delivered.
//
// Mutation: drop the storage_error arm at the liveAtDelivery call site → the
// subscription ends and the delivery after the store recovers never arrives.
func TestDeliveryLiveness_AFailedReadWithholdsAndEndsNothing(t *testing.T) {
	for _, prefix := range []string{capability.RevocationsRoot + "/", capability.IssuedRoot + "/"} {
		t.Run(prefix, func(t *testing.T) {
			r, _ := liveRig(t, false)
			healthy := r.engine.locationIndex
			r.engine.SetLocationIndex(failingIndex{LocationIndex: healthy, prefix: prefix})
			r.change("local/data/b")
			if n := len(r.notifications(t)); n != 1 {
				t.Fatalf("%d notifications in all while the read fails, want only the control's", n)
			}
			r.engine.mu.RLock()
			n := len(r.engine.subscriptions)
			r.engine.mu.RUnlock()
			if n != 1 {
				t.Fatalf("%d subscriptions registered after a failed read, want 1", n)
			}
			if n := len(healthy.List("system/subscription/")); n != 1 {
				t.Fatalf("%d subscriptions bound after a failed read, want 1", n)
			}
			r.engine.SetLocationIndex(healthy)
			r.change("local/data/c")
			if n := len(r.notifications(t)); n != 2 {
				t.Errorf("%d notifications in all once the store reads again, want 2", n)
			}
		})
	}
}

// A liveness end binds §4.7's `lost` marker, its {reason} the code the failed
// check answers (A-67 DRAFT 3 Amendment 2 §14.1, G-20d-3's liveness row): no
// new vocabulary.

// onlySubscription is the id of the rig's one subscription.
func onlySubscription(t *testing.T, r *leanRig) string {
	t.Helper()
	r.engine.mu.RLock()
	defer r.engine.mu.RUnlock()
	if len(r.engine.subscriptions) != 1 {
		t.Fatalf("%d subscriptions registered, want 1", len(r.engine.subscriptions))
	}
	for id := range r.engine.subscriptions {
		return id
	}
	return ""
}

// lostReasons is the {reason} of every `lost` marker bound for subscription
// id: system/runtime/chain-errors/lost/{chain_id}/{id}/{reason}/{marker}.
func lostReasons(r *leanRig, id string) []string {
	var out []string
	for _, entry := range r.engine.locationIndex.List("system/runtime/chain-errors/lost/") {
		segs := strings.Split(entry.Path, "/")
		for i := 0; i+2 < len(segs); i++ {
			if segs[i] == id {
				out = append(out, segs[i+1])
				break
			}
		}
	}
	return out
}

func TestDeliveryLiveness_ARevocationEndBindsALostMarkerWithItsCode(t *testing.T) {
	r, c := liveRig(t, false)
	id := onlySubscription(t, r)
	if got := lostReasons(r, id); len(got) != 0 {
		t.Fatalf("control: %v lost markers while the capability is live", got)
	}
	if err := r.engine.locationIndex.Set(capability.RevocationPathFor(c.ContentHash), c.ContentHash); err != nil {
		t.Fatal(err)
	}
	assertEnded(t, r)
	if got := lostReasons(r, id); len(got) != 1 || got[0] != "capability_revoked" {
		t.Errorf("lost markers %v, want one with reason capability_revoked", got)
	}
}

func TestDeliveryLiveness_AnExpiryEndBindsALostMarkerWithItsCode(t *testing.T) {
	r := newLeanRig(t)
	past := uint64(time.Now().Add(-48 * time.Hour).UnixMilli())
	end := uint64(time.Now().Add(-24 * time.Hour).UnixMilli())
	c, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{
			{Handlers: types.CapabilityScope{Include: []string{"system/subscription"}}, Resources: types.CapabilityScope{Include: []string{"local/data/*"}}, Operations: types.CapabilityScope{Include: []string{"subscribe"}}},
		},
		Granter: types.SingleSigGranter(r.identity.ContentHash), Grantee: r.identity.ContentHash,
		CreatedAt: past, ExpiresAt: &end,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	r.record(t, c)
	if st := r.subscribe(t, "local/data/*", c, false); st != 200 {
		t.Fatalf("subscribe: %d", st)
	}
	id := onlySubscription(t, r)
	r.change("local/data/a")
	if got := lostReasons(r, id); len(got) != 1 || got[0] != "capability_expired" {
		t.Errorf("lost markers %v, want one with reason capability_expired", got)
	}
}

func TestDeliveryLiveness_AWithheldNotificationBindsStorageError(t *testing.T) {
	r, _ := liveRig(t, false)
	id := onlySubscription(t, r)
	r.engine.SetLocationIndex(failingIndex{LocationIndex: r.engine.locationIndex, prefix: capability.RevocationsRoot + "/"})
	r.change("local/data/b")
	got := lostReasons(r, id)
	if len(got) == 0 {
		t.Fatalf("no lost marker for a withheld notification, want storage_error")
	}
	for _, g := range got {
		if g != "storage_error" {
			t.Errorf("lost markers %v, want every one with reason storage_error", got)
		}
	}
}

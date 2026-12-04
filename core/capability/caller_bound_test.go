package capability

import (
	"encoding/hex"
	"testing"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestParentLinkAndEntryLiveness pins core post-0.8.3.25 rev 14 S-15 rule 3's
// reader (K-38): a parent that is live passes; expired → capability_expired;
// revoked → capability_revoked; unresolvable → capability_revoked. A policy
// entry is live only while its expires_at has not passed and its parent link
// holds; an entry with neither field (the peer's own) is always live.
func TestParentLinkAndEntryLiveness(t *testing.T) {
	now := FreshnessNow()
	cs := store.NewMemoryContentStore()
	li := store.NewMemoryLocationIndex()
	mk := func(created uint64, exp *uint64) hash.Hash {
		t.Helper()
		e, err := types.CapabilityTokenData{Grants: []types.GrantEntry{}, CreatedAt: created, ExpiresAt: exp}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Put(e); err != nil {
			t.Fatal(err)
		}
		return e.ContentHash
	}
	future, past := now+3_600_000, now-3_600_000
	live := mk(now-1000, &future)
	expired := mk(now-7_200_000, &past)
	revoked := mk(now-2000, &future)
	if err := li.Set(RevocationsRoot+"/"+hex.EncodeToString(revoked.Bytes()), revoked); err != nil {
		t.Fatal(err)
	}
	var missing hash.Hash
	missing.Digest[0] = 1

	if err := CheckParentLink(live, cs, li); err != nil {
		t.Fatalf("a live parent was refused: %v", err)
	}
	for name, tc := range map[string]struct {
		h    hash.Hash
		code string
	}{
		"expired": {expired, "capability_expired"}, "revoked": {revoked, "capability_revoked"}, "unresolvable": {missing, "capability_revoked"},
	} {
		err := CheckParentLink(tc.h, cs, li)
		if err == nil || ParentLinkWireCode(err) != tc.code {
			t.Errorf("%s parent: %v, want %s", name, err, tc.code)
		}
	}

	if !PolicyEntryLive(types.CapabilityPolicyEntryData{}, cs, li) {
		t.Error("an entry with no expires_at and no parent read as dead")
	}
	if !PolicyEntryLive(types.CapabilityPolicyEntryData{ExpiresAt: &future, Parent: &live}, cs, li) {
		t.Error("a live entry read as dead")
	}
	if PolicyEntryLive(types.CapabilityPolicyEntryData{ExpiresAt: &past}, cs, li) {
		t.Error("an entry past its expires_at read as live")
	}
	if PolicyEntryLive(types.CapabilityPolicyEntryData{ExpiresAt: &future, Parent: &revoked}, cs, li) {
		t.Error("an entry whose parent is revoked read as live")
	}
	if got := ClampToEntry(nil, types.CapabilityPolicyEntryData{ExpiresAt: &future}); got == nil || *got != future {
		t.Errorf("a mint with no bound under an entry expiring at %d got %v", future, got)
	}
}

// TestEmptyOwnGrantServesNothing pins rev 14 §5 at the serve bound: a handler
// whose own grant is empty and which declares no max_scope serves no
// caller-directed path, even for a caller whose token covers it. A nil bound
// is the hand-built-context case and applies no ceiling, so ServeBound must
// never return one.
func TestEmptyOwnGrantServesNothing(t *testing.T) {
	bound := ServeBound(nil, types.CapabilityTokenData{}).Grants
	if bound == nil {
		t.Fatal("ServeBound returned a nil bound for an empty own grant — read as no ceiling")
	}
	caller := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers: types.CapabilityScope{Include: []string{"*"}}, Operations: types.CapabilityScope{Include: []string{"*"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}},
	}}}
	if CheckCallerPathBounded("get", "/p/app/x", caller, bound, "system/tree", "p", "p") {
		t.Fatal("a handler with an empty own grant and no max_scope served a caller-directed path")
	}
}

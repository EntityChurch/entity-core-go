package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// TestStalePickAndRevert_CarryNoVersionAndNameWhatWasAsked is REV-STALE-PICK-1
// (kept-version §3q.3, rust R-11e-1 taken): a stale cherry-pick or revert made
// no version, so its answer carries none, and source / reverted are as the
// request named them. go sent a zero hash for all three until 2026-12-11.
// Mutation: drop omitzero from either result's version → a version key, red;
// drop Source / Reverted from staleCherryPick / staleRevert → a zero hash, red.
func TestStalePickAndRevert_CarryNoVersionAndNameWhatWasAsked(t *testing.T) {
	asked := hash.Hash{Algorithm: hash.AlgorithmSHA256, Digest: hash.ExtendDigest([32]byte{0x5a})}
	for _, c := range []struct {
		name, field string
		resp        *handler.Response
	}{
		{"cherry-pick", "source", staleCherryPick(asked)},
		{"revert", "reverted", staleRevert(asked)},
	} {
		var m map[string]any
		if err := ecf.Decode(c.resp.Result.Data, &m); err != nil {
			t.Fatalf("%s: decode: %v", c.name, err)
		}
		if c.resp.Status != 200 || m["status"] != "stale_local_head_retry" {
			t.Fatalf("%s: %d %v, want 200 stale_local_head_retry", c.name, c.resp.Status, m["status"])
		}
		if _, has := m["version"]; has {
			t.Errorf("%s: a stale answer carries version %v; it made none", c.name, m["version"])
		}
		var got hash.Hash
		raw, _ := ecf.Encode(m[c.field])
		if err := ecf.Decode(raw, &got); err != nil || got != asked {
			t.Errorf("%s: %s = %v (%v), want the version the request named", c.name, c.field, got, err)
		}
	}
}

package revision

// core -L Amendment 3 item 6 at the REVISION responder (entity-core-protocol
// PROPOSAL-POST-0.8.3.33-L-A-HASH-THE-CALLER-NAMES-IS-AUTHORITY-TO-NOTHING
// §10 item 6): a version's binding at {prefix}/x is readable to a principal
// exactly when its `get` of {prefix}/x passes now. A principal whose `get`
// excludes {prefix}/private/ reads every version except what is bound there.

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// noPrivateCap may run every REVISION operation on data/ and `get` data/
// except data/private/.
func noPrivateCap(t *testing.T) entity.Entity {
	t.Helper()
	capEnt, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"data/*"}},
	}, {
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
		Resources:  types.CapabilityScope{Include: []string{"data/*"}, Exclude: []string{"data/private/*"}},
	}}, CreatedAt: 1003}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return capEnt
}

// fullDataCap is the same principal with `get` over the whole prefix.
func fullDataCap(t *testing.T) entity.Entity {
	t.Helper()
	capEnt, err := types.CapabilityTokenData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
		Operations: types.CapabilityScope{Include: []string{"*"}},
		Resources:  types.CapabilityScope{Include: []string{"data/*"}},
	}, {
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
		Resources:  types.CapabilityScope{Include: []string{"data/*"}},
	}}, CreatedAt: 1004}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return capEnt
}

// privateHistory is a remote history of data/: v0 binds only under
// data/private/ (its trie is wholly unreadable to noPrivateCap), v1 adds
// public bindings beside it.
type privateHistory struct {
	p              *revPair
	priv, priv2    hash.Hash // leaves under data/private/
	pub, pub2      hash.Hash // leaves elsewhere under data/
	v0, v1         hash.Hash
	root0, root1   hash.Hash
	remotePrefixAb string
}

func newPrivateHistory(t *testing.T) *privateHistory {
	t.Helper()
	h := &privateHistory{p: newRevPair(t)}
	h.priv = storeEntity(t, h.p.remote, "data/private/secret", "test/document", map[string]string{"c": "private"})
	h.priv2 = storeEntity(t, h.p.remote, "data/private/deep/er", "test/document", map[string]string{"c": "private too"})
	h.v0 = h.p.commitRemote(t)
	h.pub = storeEntity(t, h.p.remote, "data/pub/a", "test/document", map[string]string{"c": "public"})
	h.pub2 = storeEntity(t, h.p.remote, "data/top", "test/document", map[string]string{"c": "public top"})
	h.v1 = h.p.commitRemote(t)
	for v, r := range map[hash.Hash]*hash.Hash{h.v0: &h.root0, h.v1: &h.root1} {
		ver, ok := loadVersion(h.p.remote, v)
		if !ok {
			t.Fatal("remote version not held")
		}
		*r = ver.Root
	}
	h.remotePrefixAb = "/" + h.p.remoteID() + "/data/"
	return h
}

func (h *privateHistory) remoteDo(t *testing.T, cap entity.Entity, op string, params any) *handler.Response {
	t.Helper()
	h.p.remote.CallerCapability = cap
	defer func() { h.p.remote.CallerCapability = entity.Entity{} }()
	return h.p.do(t, h.p.remoteH, h.p.remote, op, params)
}

// TestFetchEntities_ServesOnlyWhatThePrincipalMayGetPerPath — a leaf bound
// under a path the principal may not `get` is answered `missing`, exactly as
// a hash not in the trie; so is any node with a binding beneath it bound
// there — a mixed node included (A-67 §14.1, the mixed-node row; arch -21-r
// G-20d-4). Readable leaves are still served. The full-prefix principal is
// served everything.
func TestFetchEntities_ServesOnlyWhatThePrincipalMayGetPerPath(t *testing.T) {
	h := newPrivateHistory(t)
	all := collectTrieHashes(h.p.remote, h.root1)
	var hashes []hash.Hash
	for x := range all {
		hashes = append(hashes, x)
	}
	ask := func(cap entity.Entity, snap hash.Hash, hs []hash.Hash) (types.RevisionFetchEntitiesResultData, map[hash.Hash]entity.Entity) {
		resp := h.remoteDo(t, cap, "fetch-entities", types.RevisionFetchEntitiesParamsData{
			Prefix: "data/", Snapshot: snap, Hashes: hs,
		})
		if resp.Status != 200 {
			t.Fatalf("fetch-entities: %d %s", resp.Status, errCode(t, resp))
		}
		root, inc := unwrapEnvelope(t, resp)
		var res types.RevisionFetchEntitiesResultData
		if err := ecf.Decode(root.Data, &res); err != nil {
			t.Fatal(err)
		}
		return res, inc
	}
	in := func(xs []hash.Hash, x hash.Hash) bool {
		for _, y := range xs {
			if y == x {
				return true
			}
		}
		return false
	}

	res, inc := ask(noPrivateCap(t), h.root1, hashes)
	for _, x := range []hash.Hash{h.priv, h.priv2} {
		if _, ok := inc[x]; ok || in(res.Found, x) {
			t.Error("fetch-entities served a leaf bound under data/private/ to a principal whose get excludes it")
		}
		if !in(res.Missing, x) {
			t.Error("an unservable leaf was not reported as missing")
		}
	}
	for _, x := range []hash.Hash{h.pub, h.pub2} {
		if _, ok := inc[x]; !ok {
			t.Error("fetch-entities withheld a readable leaf")
		}
	}
	// v1's root binds data/pub/a and data/top beside data/private/: a mixed
	// node. A hash is a read, so it names the private bindings' keys and
	// value hashes; it answers as not held.
	if _, ok := inc[h.root1]; ok || in(res.Found, h.root1) || !in(res.Missing, h.root1) {
		t.Error("fetch-entities served a mixed node (a readable and an unreadable binding beneath it)")
	}

	// A trie wholly under data/private/: its root is not served, and is
	// answered exactly as a hash not in the trie.
	absent, _ := entity.NewEntity("test/document", []byte{0x61, 'z'})
	res, inc = ask(noPrivateCap(t), h.root0, []hash.Hash{h.root0, absent.ContentHash})
	if len(inc) != 0 || len(res.Found) != 0 || !in(res.Missing, h.root0) || !in(res.Missing, absent.ContentHash) {
		t.Errorf("a node whose whole subtree is unreadable: found %d, included %d, want both missing", len(res.Found), len(inc))
	}

	// The full-prefix principal: everything, as before.
	res, inc = ask(fullDataCap(t), h.root1, hashes)
	if len(res.Missing) != 0 || len(inc) != len(hashes) {
		t.Errorf("full-prefix principal: %d missing, %d of %d served", len(res.Missing), len(inc), len(hashes))
	}
}

// TestFetch_OmitsARootWhoseWholeTrieIsUnreadable — the responder fetch
// includes each version's root node under fetch-entities' predicate: v0's
// root binds only under data/private/ and is omitted; v1's mixes readable
// and unreadable bindings and is omitted too (A-67 §14.1, the mixed-node
// row). The full-prefix principal receives both.
func TestFetch_OmitsARootWhoseWholeTrieIsUnreadable(t *testing.T) {
	h := newPrivateHistory(t)
	for _, c := range []struct {
		name      string
		cap       entity.Entity
		wantRoot0 bool
	}{{"get excludes private/", noPrivateCap(t), false}, {"get covers the prefix", fullDataCap(t), true}} {
		t.Run(c.name, func(t *testing.T) {
			resp := h.remoteDo(t, c.cap, "fetch", types.RevisionFetchParamsData{Prefix: "data/"})
			if resp.Status != 200 {
				t.Fatalf("fetch: %d %s", resp.Status, errCode(t, resp))
			}
			_, inc := unwrapEnvelope(t, resp)
			if _, ok := inc[h.root0]; ok != c.wantRoot0 {
				t.Errorf("v0's root (bound only under data/private/) included = %v, want %v", ok, c.wantRoot0)
			}
			if _, ok := inc[h.root1]; ok != c.wantRoot0 {
				t.Errorf("v1's root (a mixed node) included = %v, want %v", ok, c.wantRoot0)
			}
			for _, v := range []hash.Hash{h.v0, h.v1} {
				if _, ok := inc[v]; !ok {
					t.Error("a version entry was omitted")
				}
			}
		})
	}
}

// TestFetchDiff_CarriesNothingBoundUnderAnUnreadablePath — with no base (the
// bootstrap) and with a base, fetch-diff carries no leaf bound under
// data/private/ to a principal whose `get` excludes it; the full-prefix
// principal's diff is unchanged.
func TestFetchDiff_CarriesNothingBoundUnderAnUnreadablePath(t *testing.T) {
	h := newPrivateHistory(t)
	// A third version changes a private binding, so the based diff has a
	// private leaf to carry.
	priv3 := storeEntity(t, h.p.remote, "data/private/secret", "test/document", map[string]string{"c": "private, edited"})
	pub3 := storeEntity(t, h.p.remote, "data/pub/a", "test/document", map[string]string{"c": "public, edited"})
	h.p.commitRemote(t)
	for _, base := range []struct {
		name string
		v    hash.Hash
		priv []hash.Hash
		pub  []hash.Hash
	}{
		{"no base", hash.Hash{}, []hash.Hash{priv3, h.priv2}, []hash.Hash{pub3, h.pub2}},
		{"base v1", h.v1, []hash.Hash{priv3}, []hash.Hash{pub3}},
	} {
		t.Run(base.name, func(t *testing.T) {
			for _, c := range []struct {
				name string
				cap  entity.Entity
				full bool
			}{{"get excludes private/", noPrivateCap(t), false}, {"get covers the prefix", fullDataCap(t), true}} {
				resp := h.remoteDo(t, c.cap, "fetch-diff", types.RevisionFetchDiffParamsData{Prefix: "data/", Base: base.v})
				if resp.Status != 200 {
					t.Fatalf("%s: fetch-diff: %d %s", c.name, resp.Status, errCode(t, resp))
				}
				_, inc := unwrapEnvelope(t, resp)
				for _, x := range base.priv {
					if _, ok := inc[x]; ok != c.full {
						t.Errorf("%s: private leaf carried = %v, want %v", c.name, ok, c.full)
					}
				}
				for _, x := range base.pub {
					if _, ok := inc[x]; !ok {
						t.Errorf("%s: a readable leaf was not carried", c.name)
					}
				}
			}
		})
	}
}

// TestPull_APrincipalWhoseGetExcludesASubtreeReceivesNothingBoundThere —
// end to end: the follower pulls from a responder whose principal's `get`
// excludes data/private/. Nothing bound there reaches the follower. The
// follower cannot tell a withheld hash from one the remote lacks (that is
// the point of answering `missing`), so its transfer ends incomplete: no
// remote-tracking reference, no merge, no local head, nothing unbound and no
// deletion marker written. The full-prefix principal's pull is unchanged.
func TestPull_APrincipalWhoseGetExcludesASubtreeReceivesNothingBoundThere(t *testing.T) {
	for _, c := range []struct {
		name string
		cap  func(*testing.T) entity.Entity
		full bool
	}{{"get excludes private/", noPrivateCap, false}, {"get covers the prefix", fullDataCap, true}} {
		t.Run(c.name, func(t *testing.T) {
			h := newPrivateHistory(t)
			h.p.remote.CallerCapability = c.cap(t)
			// The follower's own binding under data/private/, never shown
			// by the remote: it must survive.
			mine := storeEntity(t, h.p.local, "data/private/mine", "test/document", map[string]string{"c": "the follower's"})
			resp := h.p.do(t, h.p.h, h.p.local, "pull", types.RevisionPullParamsData{
				Prefix: "data/", Remote: h.p.remoteID(), RemotePrefix: h.remotePrefixAb,
			})
			for _, x := range []hash.Hash{h.priv, h.priv2} {
				if h.p.local.Store.Has(x) != c.full {
					t.Errorf("private leaf held by the follower = %v, want %v", !c.full, c.full)
				}
			}
			if got, ok := h.p.local.LocationIndex.Get("data/private/mine"); !ok || got != mine {
				t.Error("the pull unbound a path the remote never showed")
			}
			ph := testPH(h.p.local, "data/")
			if c.full {
				if resp.Status != 200 {
					t.Fatalf("full-prefix pull: %d %s", resp.Status, errCode(t, resp))
				}
				if got, ok := h.p.local.LocationIndex.Get("data/private/secret"); !ok || got != h.priv {
					t.Error("full-prefix pull did not bind the private binding")
				}
				return
			}
			if ed, _ := types.ErrorDataFromEntity(resp.Result); resp.Status != 502 || ed.Code != "incomplete_walk" || ed.MissingHash.IsZero() || ed.DeclaredBy.IsZero() {
				t.Fatalf("partial pull: %d %+v, want 502 incomplete_walk with missing_hash and declared_by (KEPT §3n.2)", resp.Status, ed)
			}
			if _, ok := h.p.local.LocationIndex.Get(remotePath(ph, h.p.remoteID())); ok {
				t.Error("a remote-tracking reference was written to a version whose trie was not received whole")
			}
			if _, ok := h.p.local.LocationIndex.Get(headPath(ph)); ok {
				t.Error("the partial pull merged")
			}
			for _, e := range h.p.local.LocationIndex.List("data/") {
				if e.Path != "/"+string(h.p.local.LocalPeerID)+"/data/private/mine" {
					t.Errorf("the partial pull bound %s", e.Path)
				}
			}
			for _, e := range h.p.local.LocationIndex.List("system/revision/" + ph + "/") {
				t.Errorf("the partial pull wrote revision state %s", e.Path)
			}
		})
	}
}

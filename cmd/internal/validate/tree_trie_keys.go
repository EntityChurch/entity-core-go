package validate

import (
	"context"
	"fmt"
	"math/rand"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"

	"github.com/fxamacker/cbor/v2"
)

// TK-1…TK-4: EXTENSION-TREE 4.19 §3.1, §3.4.2 and §3.7.1, folded at arch
// 8b05434 from PROPOSAL-A-TRIE-KEY-IS-ROUTED-BY-ITS-OWN-BYTES-AND-NO-PEER-
// NORMALIZES-IT (§4 rows; its §6 is the fold record, which accepted TK-2's
// "f48" bucket mate, go R-T3; arch ROUTING-2026-12-08-k §1, -09-h C3): a trie
// key is routed, stored, ordered in its bucket and filtered by prefix by its
// UTF-8 bytes exactly as bound. No peer normalizes it. The peer's root is its
// snapshot over a fresh prefix (EXTENSION-TREE §3.3); the expected root is
// the trie over the same bindings with the keys' bytes as written, built at
// the snapshot root's own format. A peer that applied NFC routes the
// decomposed key "e" + U+0301 by the bytes of U+00E9 and answers another root.
//
// The rows are named snapshot_* so --profile core treats them as the §9
// carve-out they are (they need tree:snapshot).
const (
	rowTK1 = "snapshot_tk1_a_decomposed_key_is_routed_by_its_own_bytes"
	rowTK2 = "snapshot_tk2_composed_and_decomposed_keys_are_two_bindings_ordered_by_their_bytes"
	rowTK3 = "snapshot_tk3_control_an_ascii_key"
	rowTK4 = "snapshot_tk4_a_subset_by_a_prefix_holding_the_decomposed_key"
)

const (
	tkDecl1 = "EXTENSION-TREE 4.19 §3.1 and §3.4.2 (folded from PROPOSAL-A-TRIE-KEY-IS-ROUTED-BY-ITS-OWN-BYTES-AND-NO-PEER-NORMALIZES-IT K1, row TK-1): one binding at the key \"e\" U+0301 (bytes 65 CC 81) under a fresh prefix; the snapshot's root is the trie routed by SHA-256 of those bytes, not of U+00E9's (C3 A9)"
	tkDecl2 = "EXTENSION-TREE 4.19 §3.1 bucket-sort invariant, bytewise over the key as bound (folded from PROPOSAL-A-TRIE-KEY-IS-ROUTED-BY-ITS-OWN-BYTES-AND-NO-PEER-NORMALIZES-IT K1 and §5 item 1, row TK-2 with the \"f48\" bucket mate accepted at the fold, go R-T3): bindings at U+00E9 and at \"e\" U+0301, to different entities, are two bindings; each get returns its own entity; the root is the trie over both keys' bytes. A third binding at \"f48\" routes to the decomposed key's level-0 bucket (slot 23; U+00E9 is in slot 9), so that bucket's order is judged: by the bound bytes it is \"e\" U+0301 (65 CC 81) then \"f48\" (66 ..); an order by NFC would put \"f48\" first"
	tkDecl3 = "EXTENSION-TREE 4.19 §3.1 (folded from PROPOSAL-A-TRIE-KEY-IS-ROUTED-BY-ITS-OWN-BYTES-AND-NO-PEER-NORMALIZES-IT, row TK-3, control): one binding at the ASCII key \"e\"; the snapshot's root is the trie over it, unchanged by the fold"
	tkDecl4 = "EXTENSION-TREE 4.19 §3.7.1 precondition (folded from PROPOSAL-A-TRIE-KEY-IS-ROUTED-BY-ITS-OWN-BYTES-AND-NO-PEER-NORMALIZES-IT K1, row TK-4): bindings at \"e\" U+0301 \"/x\" and U+00E9 \"/x\" to different entities; the snapshot over the prefix \"e\" U+0301 \"/\" commits to the first alone, filtered by the prefix's bytes"
)

// tkEntity authors one bound value at the floor.
func tkEntity(label string) (entity.Entity, error) {
	raw, err := ecf.Encode(map[string]string{"tk": label})
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntityFormat(hash.AlgorithmSHA256, "system/validate/trie-key", cbor.RawMessage(raw))
}

// tkExpectedRoot is the trie over bindings, keys as given, at alg.
func tkExpectedRoot(bindings []tree.Binding, alg byte) (hash.Hash, error) {
	return tree.BuildTrieFormat(store.NewMemoryContentStore(), bindings, alg)
}

const (
	tkDecomposed = "e\u0301" // 65 CC 81
	tkComposed   = "\u00e9"  // C3 A9
	// tkBucketMate routes to tkDecomposed's level-0 slot (23; SHA-256's first
	// byte >> 3), and orders after it by bytes but before it by NFC.
	tkBucketMate = "f48"
)

func runTreeTrieKeys(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catTreeOps)
	r.Declare(rowTK1, tkDecl1)
	r.Declare(rowTK2, tkDecl2)
	r.Declare(rowTK3, tkDecl3)
	r.Declare(rowTK4, tkDecl4)

	base := fmt.Sprintf("system/validate/trie-keys/%d/", rand.Int63())
	var cleanup []string
	defer func() {
		uri := fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
		for _, p := range cleanup {
			if params, resource, err := createRemoveRequest(p); err == nil && params.Type != "" {
				_, _, _ = client.SendExecute(ctx, uri, "put", params, resource)
			}
		}
	}()

	// bindAll binds each key under prefix to its entity and returns the
	// bindings, keys relative to prefix.
	bindAll := func(prefix string, keys []string, ents []entity.Entity) ([]tree.Binding, error) {
		var bs []tree.Binding
		for i, k := range keys {
			if _, err := client.TreePut(ctx, prefix+k, ents[i]); err != nil {
				return nil, fmt.Errorf("put %q: %w", prefix+k, err)
			}
			cleanup = append(cleanup, prefix+k)
			bs = append(bs, tree.Binding{Path: k, Hash: ents[i].ContentHash})
		}
		return bs, nil
	}
	// judge compares the peer's snapshot root over prefix with the trie over
	// want (keys relative to prefix).
	judge := func(prefix string, want []tree.Binding) (hash.Hash, string) {
		snap, _, err := client.TreeSnapshot(ctx, prefix)
		if err != nil {
			return hash.Hash{}, "snapshot: " + err.Error()
		}
		exp, err := tkExpectedRoot(want, snap.Root.Algorithm)
		if err != nil {
			return hash.Hash{}, "build the expected trie: " + err.Error()
		}
		if snap.Root != exp {
			return snap.Root, fmt.Sprintf("the snapshot's root is %s, the trie routed by the keys' bytes as bound is %s", snap.Root, exp)
		}
		return snap.Root, ""
	}
	ents := make([]entity.Entity, 3)
	for i := range ents {
		e, err := tkEntity(fmt.Sprintf("value %d", i))
		if err != nil {
			return []CheckResult{fail(catTreeOps, rowTK1, "", "build entities: "+err.Error())}
		}
		ents[i] = e
	}

	r.Run(rowTK3, func() CheckOutcome {
		p := base + "tk3/"
		bs, err := bindAll(p, []string{"e"}, ents[:1])
		if err != nil {
			return FailCheck(err.Error())
		}
		root, msg := judge(p, bs)
		if msg != "" {
			return FailCheck(msg)
		}
		return PassCheck("one ASCII binding: the root is the trie over its bytes (" + root.String() + ")")
	})

	r.Run(rowTK1, func() CheckOutcome {
		if out, ok := r.Require(rowTK3); !ok {
			return out
		}
		p := base + "tk1/"
		bs, err := bindAll(p, []string{tkDecomposed}, ents[:1])
		if err != nil {
			return FailCheck(err.Error())
		}
		root, msg := judge(p, bs)
		if msg != "" {
			if nfc, nerr := tkExpectedRoot([]tree.Binding{{Path: tkComposed, Hash: ents[0].ContentHash}}, root.Algorithm); nerr == nil && nfc == root {
				return FailCheck(msg + " — it is the trie routed by U+00E9: the key was normalized (NFC)")
			}
			return FailCheck(msg)
		}
		return PassCheck("the decomposed key routes by its own bytes 65 CC 81 (" + root.String() + ")")
	})

	r.Run(rowTK2, func() CheckOutcome {
		if out, ok := r.Require(rowTK3); !ok {
			return out
		}
		p := base + "tk2/"
		bs, err := bindAll(p, []string{tkComposed, tkDecomposed, tkBucketMate}, ents)
		if err != nil {
			return FailCheck(err.Error())
		}
		for i, k := range []string{tkComposed, tkDecomposed} {
			got, _, err := client.TreeGet(ctx, p+k)
			if err != nil {
				return FailCheck(fmt.Sprintf("get %q: %v", k, err))
			}
			if got.ContentHash != ents[i].ContentHash {
				return FailCheck(fmt.Sprintf("get at the %s key returns %s, the entity bound there is %s: the two keys are one binding", [2]string{"composed", "decomposed"}[i], got.ContentHash, ents[i].ContentHash))
			}
		}
		root, msg := judge(p, bs)
		if msg != "" {
			return FailCheck(msg)
		}
		return PassCheck("two bindings, each get its own entity, and the root is the trie over the keys' bytes, the decomposed key's bucket ordered 65 CC 81 before \"f48\" (" + root.String() + ")")
	})

	r.Run(rowTK4, func() CheckOutcome {
		if out, ok := r.Require(rowTK3); !ok {
			return out
		}
		p := base + "tk4/"
		if _, err := bindAll(p, []string{tkDecomposed + "/x", tkComposed + "/x"}, ents[:2]); err != nil {
			return FailCheck(err.Error())
		}
		root, msg := judge(p+tkDecomposed+"/", []tree.Binding{{Path: "x", Hash: ents[0].ContentHash}})
		if msg != "" {
			return FailCheck(msg + " (the subset by the prefix \"e\" U+0301 \"/\" is the one binding under those bytes)")
		}
		return PassCheck("the snapshot over the decomposed prefix commits to the one binding under its bytes (" + root.String() + ")")
	})

	return r.Results()
}

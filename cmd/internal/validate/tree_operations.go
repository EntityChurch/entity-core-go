package validate

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"strings"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

const catTreeOps = "tree_operations"

// runTreeOperations validates the tree extension operations (snapshot, diff, merge, extract)
// against a remote peer. It exercises a full round-trip: snapshot, put, snapshot, diff,
// extract, merge dry-run, and cleanup.
func runTreeOperations(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catTreeOps)

	// --- Declare all checks ---

	// Step 1: Snapshot before mutation
	r.Declare("snapshot_before", "EXTENSION-TREE S3")
	r.Declare("snapshot_type", "EXTENSION-TREE S3")
	r.Declare("snapshot_prefix", "EXTENSION-TREE S3")

	// Step 2: Put a test entity
	r.Declare("put_entity", "EXTENSION-TREE S2")

	// Step 3: Get the entity back
	r.Declare("get_entity", "EXTENSION-TREE S2")

	// Step 3b: Listing→Get round-trip
	r.Declare("listing_get_roundtrip_list", "EXTENSION-TREE S1")
	r.Declare("listing_get_roundtrip_fetch", "EXTENSION-TREE S1")

	// Step 3c: Path format validation
	r.Declare("path_listing_keys_relative", "V7 §1.4")
	r.Declare("path_root_listing", "V7 §1.4")
	r.Declare("path_peer_id_valid", "V7 §1.4")
	r.Declare("path_put_relative", "V7 §1.4")
	r.Declare("path_classify_by_leading_slash", "V7 §1.4 (arch ROUTING-2026-11-09-a §2.7, backlog X-13): a path is absolute iff it begins with \"/\" — a caller holding /{local}/* puts at {X}/data/…, X a peer id, and the binding lands at /{local}/{X}/data/…; /{X}/data/… stays unbound")
	r.Declare("path_classify_by_leading_slash_denied", "V7 §1.4 (core 0.8.3.32, proposal POST-0.8.3.31-B §3, second arm; cut E E-4): the same put at {X}/data/… by a caller whose grant covers /{X}/data/* and not /{local}/* is 403 capability_denied — the grant a guessing reader would think covers it does not; neither /{local}/{X}/data/… nor /{X}/data/… is bound")
	r.Declare("path_listing_no_leak", "V7 §1.4")
	r.Declare("path_reject_dot_relative", "V7 §1.4 R1")
	r.Declare("path_reject_dotdot_relative", "V7 §1.4 R1")
	r.Declare("path_reject_empty_segment", "V7 §1.4 R1")

	// Step 4: Snapshot after mutation
	r.Declare("snapshot_after", "EXTENSION-TREE S3")
	r.Declare("snapshot_binding_match", "EXTENSION-TREE S3")
	r.Declare("snapshot_determinism", "EXTENSION-TREE S3")

	// Step 5: Diff
	r.Declare("diff_execute", "EXTENSION-TREE S4")
	r.Declare("diff_base_hash", "EXTENSION-TREE S4")
	r.Declare("diff_target_hash", "EXTENSION-TREE S4")
	r.Declare("diff_added_entry", "EXTENSION-TREE S4")
	r.Declare("diff_keys_bare", "EXTENSION-TREE S4")
	r.Declare("diff_key_roundtrip", "EXTENSION-TREE S4")
	r.Declare("diff_no_removed", "EXTENSION-TREE S4")
	r.Declare("diff_no_changed", "EXTENSION-TREE S4")
	// Step 5b: the walk contract (EXTENSION-TREE §3.8, §12.1 vectors
	// TREE-WALK-CONTROL-1 / WITHHELD-1 / PARENT-1). The assertion is the
	// error, never a count.
	r.Declare("diff_walk_control", "EXTENSION-TREE §3.8 R1 (TREE-WALK-CONTROL-1)")
	r.Declare("diff_walk_withheld_incomplete", "EXTENSION-TREE §3.8 R1/R3 (TREE-WALK-WITHHELD-1, TREE-WALK-PARENT-1)")

	// Step 6: Extract
	// The params-path rows are EXTENSION-TREE 4.18 §12.1's
	// TREE-PARAMS-PATH-TOTAL-1, which was the core suite's
	// CORE-PARAMS-PATH-TOTAL-1 until core -E E5 folded at 0.8.4.11 (it sends
	// extract, which a core peer answers 501). They run where
	// EXTENSION-TREE is hosted and skip under --profile core with the other
	// EXTENSION-TREE §9 ops.
	r.Declare("extract_malformed_path_total", "EXTENSION-TREE S6 / ENTITY-CORE-PROTOCOL §1.4, §5.4 (EXTENSION-TREE 4.18 §12.1 TREE-PARAMS-PATH-TOTAL-1; the core suite's CORE-PARAMS-PATH-TOTAL-1 until core -E E5 folded at ENTITY-CORE-PROTOCOL 0.8.4.11)")
	r.Declare("merge_malformed_target_prefix_total", "EXTENSION-TREE S5 / ENTITY-CORE-PROTOCOL §1.4, §5.4 (EXTENSION-TREE 4.18 §12.1 TREE-PARAMS-PATH-TOTAL-1; the core suite's CORE-PARAMS-PATH-TOTAL-1 until core -E E5 folded at ENTITY-CORE-PROTOCOL 0.8.4.11)")
	r.Declare("extract_execute", "EXTENSION-TREE S6")
	r.Declare("extract_result_type", "EXTENSION-TREE S6")
	r.Declare("extract_envelope_decode", "EXTENSION-TREE S6")
	r.Declare("extract_root_type", "EXTENSION-TREE S6")
	r.Declare("extract_included_entity", "EXTENSION-TREE S6")

	// Step 7: Merge dry-run
	r.Declare("merge_dry_run", "EXTENSION-TREE S5")
	r.Declare("merge_strategy", "EXTENSION-TREE S5")
	r.Declare("merge_dry_run_no_apply", "EXTENSION-TREE §5.4 (dry_run idempotent triple)")
	r.Declare("merge_processed_count", "EXTENSION-TREE S5")

	// Step 8: Extract→merge roundtrip
	r.Declare("roundtrip_trie_nodes_included", "TREE §6.2")
	r.Declare("roundtrip_merge_execute", "TREE §5.2")
	r.Declare("roundtrip_verify_entity", "TREE §5.2")

	// Step 8b: byte fidelity of an ingested entity across merge. Entity data is
	// opaque bytes (PROTOCOL §1.8: hash is over {type, data}, data verbatim), so a
	// peer that rebuilds an entity's data from a DECODED value loses any byte a
	// canonical encoder would not author — the ingested binding then resolves to
	// nothing (a re-encoded copy under a different hash) while merge reports 200.
	// core-rust hit exactly this and asked why the round-trip check above missed
	// it: that check is blind on three axes (canonical fixture · same-peer copy ·
	// harness re-encode). This one closes all three.
	r.Declare("merge_noncanonical_ecf_refused", "ENTITY-CBOR-ENCODING §1.11/§9.2, V7 §4.11 (0.8.2.27; 0.8.3.23)")
	r.Declare("merge_p6_undefined_refused", "ENTITY-CORE-PROTOCOL §4.7/§4.11, ECF §3.5/§9.2 (0.8.3.24 P-6)")
	r.Declare("merge_p6_invalid_utf8_refused", "ENTITY-CORE-PROTOCOL §4.7/§4.11, ECF §9.2 (0.8.3.24 P-6)")
	r.Declare("merge_p6_unassigned_simple_refused", "ENTITY-CORE-PROTOCOL §4.7/§4.11, ECF §9.2 (0.8.3.24 P-6)")
	r.Declare("merge_canonical_byte_fidelity", "TREE §5.2, V7 §1.8")

	// Step 9: CAS semantics
	r.Declare("cas_match", "V7 §3.9")
	r.Declare("cas_mismatch", "V7 §3.9")
	r.Declare("cas_preserves_binding", "V7 §3.9")
	r.Declare("cas_absent_binding", "V7 §3.9")
	r.Declare("cas_create_zero_hash_absent", "V7 §3.9 v7.50 (CAS-create)")
	r.Declare("cas_create_zero_hash_exists", "V7 §3.9 v7.50 (CAS-create)")

	// Step 10: Incremental trie-root tracking
	r.Declare("tracking_config_create", "EXTENSION-TREE §3.4.1a")
	r.Declare("tracked_root_present", "EXTENSION-TREE §3.4.1")
	r.Declare("tracked_root_updates", "EXTENSION-TREE §3.4")
	r.Declare("tracked_snapshot_matches", "EXTENSION-TREE §3.4")
	r.Declare("tracked_root_cleared", "EXTENSION-TREE §3.4.1a")
	// REVISION 3.17 DRAFT 3 H-5 (run by addTrackedRootKeyRows, revision_kept_version.go).
	r.Declare("tree_root_key_absolute", "PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX §3a.4 (TREE-ROOT-KEY-ABSOLUTE); TREE §3.4.1 — a tracked root is stored by its ABSOLUTE prefix: a peer-relative P at system/tree/root/{self}/P, and {X}/d/ and /{X}/d/ at two roots")
	r.Declare("tree_prefix_slash_tracking_config", "PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX §3a.4 (TREE-PREFIX-SLASH); TREE §3.4.1a — a tracking config whose prefix does not end with \"/\" answers 400 invalid_params and binds nothing; the same prefix with \"/\" is accepted")

	// V7 v7.72 §9.5a CORE-TREE-* vector set — the six core-profile MUST
	// vectors. All run under both --profile core and --profile full
	// (alongside the existing EXTENSION-TREE §9 vectors). Three of the
	// six layer onto existing implementations (PUT-1 / PUT-CAS-1 /
	// PUT-CAS-2 mirror the existing put/cas_create/cas_match pins); the
	// three new behaviors (DELETE-1 deletion-marker semantics, LISTING-1
	// cap-coverage filter, PATH-FLEX-1 expanded rejection set) get
	// dedicated runners below.
	r.Declare("core_tree_put_1", "V7 v7.72 §9.5a (CORE-TREE-PUT-1)")
	r.Declare("core_tree_put_cas_1", "V7 v7.72 §9.5a (CORE-TREE-PUT-CAS-1)")
	r.Declare("core_tree_put_cas_2", "V7 v7.72 §9.5a (CORE-TREE-PUT-CAS-2)")
	r.Declare("core_tree_delete_1", "ENTITY-CORE-CONFORMANCE-SUITE CORE-TREE-DELETE-1 as ENTITY-CORE-PROTOCOL 0.8.4.11 §6.10 re-targets it (core -E E3, folded), ENTITY-CORE-PROTOCOL §6.3 — tree:put with entity absent at a bound path → 200; a subsequent get → 404; a listing omits the path and keeps its sibling; the same put at an unbound path → 404 not_found. (The arm \"emit fires deleted\" is observable only through a subscription, an extension's handler, and is not driven here)")
	r.Declare("core_tree_deletion_marker_is_ordinary_binding", "ENTITY-CORE-PROTOCOL 0.8.4.11 §6.10, §9.5 (core -E E3, folded), ENTITY-NATIVE-TYPE-SYSTEM §4.9 — the live tree is type-blind: a system/deletion-marker put at a path is an ordinary binding, so put → 200, get returns the marker, and a listing shows the path")
	r.Declare("core_tree_listing_1", "V7 v7.72 §9.5a (CORE-TREE-LISTING-1) — §6.3 cap-coverage listing filter (MUST)")
	r.Declare("core_tree_path_flex_1", "V7 v7.72 §9.5a (CORE-TREE-PATH-FLEX-1) — §1.4 path validation flex set")

	// Cleanup
	r.Declare("cleanup", "harness teardown (not a spec vector) — removes the category's test entities under system/validate/tree-ops/ so a re-run starts clean; WARNs rather than FAILs, since leftover state is a hygiene problem, not a conformance one")

	// --- Step 1: Snapshot before mutation ---

	r.Run("snapshot_before", func() CheckOutcome {
		snapBefore, snapBeforeEntity, err := client.TreeSnapshot(ctx, "system/validate/tree-ops/")
		if err != nil {
			return FailCheck("failed to take initial snapshot: " + err.Error())
		}
		r.Store("snap_before", snapBefore)
		r.Store("snap_before_entity", snapBeforeEntity)
		// The diff below compares this snapshot after it stops being current,
		// so it carries this snapshot's trie (A-67 DRAFT 3 Amendment 1
		// §13.1: a non-current snapshot named by hash alone is not admitted).
		// The validator holds no trie nodes of its own; an extract of the same
		// prefix, taken now, is the trie it carries. Best-effort: a peer that
		// does not extract leaves the diff to admit by whatever it holds.
		r.Store("snap_before_nodes", treeNodesOfExtract(ctx, client, "system/validate/tree-ops/", snapBefore.Root))
		if snapBefore.Root.IsZero() {
			return PassCheck("initial snapshot of system/validate/ has empty trie root (no bindings)")
		}
		return PassCheck(fmt.Sprintf("initial snapshot of system/validate/ has trie root: %s", snapBefore.Root))
	})

	r.Run("snapshot_type", func() CheckOutcome {
		if out, ok := r.Require("snapshot_before"); !ok {
			return out
		}
		snapBeforeEntity := r.Load("snap_before_entity").(entity.Entity)
		if snapBeforeEntity.Type == types.TypeTreeSnapshot {
			return PassCheck("snapshot result type is system/tree/snapshot")
		}
		return FailCheck(fmt.Sprintf("snapshot result type is %q (expected %q)", snapBeforeEntity.Type, types.TypeTreeSnapshot))
	})

	r.Run("snapshot_prefix", func() CheckOutcome {
		if out, ok := r.Require("snapshot_before"); !ok {
			return out
		}
		snapBefore := r.Load("snap_before").(types.SnapshotData)
		// Per TREE v3.5 I3: snapshots no longer carry prefix — just root hash.
		if !snapBefore.Root.IsZero() {
			return PassCheck("snapshot has root hash (prefix removed per I3)")
		}
		return FailCheck("snapshot root hash is zero")
	})

	// --- Step 2: Put a test entity ---

	r.Run("put_entity", func() CheckOutcome {
		testData, _ := ecf.Encode(map[string]interface{}{
			"label": "tree-ops-validation-test",
			"seq":   1,
		})
		testEntity, err := entity.NewEntity("system/validate/test-data", cbor.RawMessage(testData))
		if err != nil {
			return FailCheck("failed to create test entity: " + err.Error())
		}
		r.Store("test_entity", testEntity)

		_, err = client.TreePut(ctx, "system/validate/tree-ops/test-1", testEntity)
		if err != nil {
			return FailCheck("failed to put test entity: " + err.Error())
		}
		return PassCheck("put test entity at system/validate/tree-ops/test-1")
	})

	// --- Step 3: Get the entity back ---

	r.Run("get_entity", func() CheckOutcome {
		if out, ok := r.Require("put_entity"); !ok {
			return out
		}
		testEntity := r.Load("test_entity").(entity.Entity)
		gotEntity, _, err := client.TreeGet(ctx, "system/validate/tree-ops/test-1")
		if err != nil {
			return FailCheck("failed to get test entity back: " + err.Error())
		}
		if gotEntity.ContentHash == testEntity.ContentHash {
			return PassCheck("get returned entity with matching content hash")
		}
		return FailCheck(fmt.Sprintf("get returned hash %s (expected %s)", gotEntity.ContentHash, testEntity.ContentHash))
	})

	// --- Step 3b: Listing→Get round-trip ---

	r.Run("listing_get_roundtrip_list", func() CheckOutcome {
		if out, ok := r.Require("put_entity"); !ok {
			return out
		}
		prefix := "system/validate/tree-ops/"
		entries, _, err := client.TreeListing(ctx, prefix)
		if err != nil {
			return FailCheck("failed to list " + prefix + ": " + err.Error())
		}
		if len(entries) == 0 {
			return FailCheck("listing at " + prefix + " returned 0 entries (expected at least 1)")
		}
		r.Store("listing_entries", entries)
		r.Store("listing_prefix", prefix)
		return PassCheck(fmt.Sprintf("listing at %s returned %d entries", prefix, len(entries)))
	})

	r.Run("listing_get_roundtrip_fetch", func() CheckOutcome {
		if out, ok := r.Require("listing_get_roundtrip_list"); !ok {
			return out
		}
		entries := r.Load("listing_entries").(map[string]interface{})
		prefix := r.Load("listing_prefix").(string)

		// Every entry is the bare system/tree/listing-entry map (type system
		// §2.8 "MUST NOT wrap"; §3.9 entries is a map_of that named type): a
		// has_children bool, an optional hash, and never an entity's
		// {type, data, content_hash} around them. Before arch -08-r §1 no
		// oracle check read entry shape, and a wrapped entry was skipped here
		// as "directory-only".
		for key, val := range entries {
			m, ok := val.(map[interface{}]interface{})
			if !ok {
				return FailCheck(fmt.Sprintf("listing entry %q is %T, not a system/tree/listing-entry map", key, val))
			}
			for _, w := range []string{"type", "data", "content_hash"} {
				if _, wrapped := m[w]; wrapped {
					return FailCheck(fmt.Sprintf("listing entry %q carries %q: an entry is the bare system/tree/listing-entry map, never wrapped as an entity (type system §2.8 MUST NOT wrap)", key, w))
				}
			}
			if _, ok := m["has_children"].(bool); !ok {
				return FailCheck(fmt.Sprintf("listing entry %q has no has_children bool (got %T): system/tree/listing-entry requires it", key, m["has_children"]))
			}
			if h, present := m["hash"]; present && h != nil && extractListingHash(val).IsZero() {
				return FailCheck(fmt.Sprintf("listing entry %q: hash is present and does not decode as a system/hash", key))
			}
		}

		// For each entity entry (has a non-nil hash), verify TreeGet succeeds.
		fetched := 0
		for key, val := range entries {
			entryHash := extractListingHash(val)
			if entryHash.IsZero() {
				continue // directory-only entry, skip
			}

			path := prefix + key
			gotEntity, _, err := client.TreeGet(ctx, path)
			if err != nil {
				return FailCheck(fmt.Sprintf("listed entry %q exists in listing but TreeGet failed: %v", path, err))
			}

			if gotEntity.ContentHash == entryHash {
				fetched++
			} else {
				return FailCheck(fmt.Sprintf("listing hash mismatch for %q: listing=%s get=%s", path, entryHash, gotEntity.ContentHash))
			}
		}

		if fetched == 0 {
			return FailCheck(fmt.Sprintf("listing at %s carried no entry with a hash, though put_entity bound test-1 there: nothing was verified", prefix))
		}
		return PassCheck(fmt.Sprintf("%d entries, each a bare system/tree/listing-entry; all %d listed entities individually fetchable with matching hashes", len(entries), fetched))
	})

	// --- Step 3c: Path format validation ---

	r.Run("path_listing_keys_relative", func() CheckOutcome {
		if out, ok := r.Require("put_entity"); !ok {
			return out
		}
		entries, _, err := client.TreeListing(ctx, "system/validate/tree-ops/")
		if err != nil {
			return FailCheck("failed to list for path validation: " + err.Error())
		}

		allRelative := true
		for key := range entries {
			if strings.HasPrefix(key, "/") {
				allRelative = false
				return FailCheck(fmt.Sprintf("listing key %q has leading / (should be prefix-relative)", key))
			}
		}
		if allRelative && len(entries) > 0 {
			return PassCheck(fmt.Sprintf("all %d listing keys are prefix-relative (no leading /)", len(entries)))
		}
		return PassCheck("listing returned 0 entries (skip — test entity may already be cleaned up)")
	})

	r.Run("path_root_listing", func() CheckOutcome {
		rootEntries, _, err := client.TreeListing(ctx, "")
		if err != nil {
			return FailCheck("failed to list root: " + err.Error())
		}
		if len(rootEntries) > 0 {
			return PassCheck(fmt.Sprintf("root listing returned %d entries", len(rootEntries)))
		}
		return PassCheck("root listing returned 0 entries")
	})

	r.Run("path_peer_id_valid", func() CheckOutcome {
		peerID := string(client.RemotePeerID())
		if err := store.ValidateAbsolutePath("/" + peerID + "/x"); err != nil {
			return FailCheck(fmt.Sprintf("peer ID %q fails path validation: %v", peerID, err))
		}
		return PassCheck(fmt.Sprintf("peer ID is valid Base58 (%d chars)", len(peerID)))
	})

	// Arch ROUTING-2026-11-09-a §2.7 (X-13; cut D D-5): classification is
	// syntactic. A path without a leading "/" is qualified to /{local}/…,
	// and nothing decodes its first segment to decide — a first segment that
	// is a peer id included. The caller holds tree put over /{local}/* and
	// nothing else, so a peer that checks the qualified path and stores at
	// the guessed one (/{X}/…, the reader's view of X's namespace) shows as
	// a binding at /{X}/data/….
	r.Run("path_classify_by_leading_slash", func() CheckOutcome {
		local := client.RemotePeerID().String()
		xkp, err := crypto.Generate()
		if err != nil {
			return FailCheck(err.Error())
		}
		x := xkp.PeerID().String()
		rel := fmt.Sprintf("%s/data/validate-path-classify/%d/a", x, rand.Int63())
		qualified, guessed := "/"+local+"/"+rel, "/"+rel
		testData, _ := ecf.Encode(map[string]string{"label": "path-classify"})
		ent, _ := entity.NewEntity("system/validate/path-test", cbor.RawMessage(testData))
		capEnt, capSig, err := client.CreateDispatchCapabilityWithGrants([]types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"put"}},
			Resources:  types.CapabilityScope{Include: []string{"/" + local + "/*"}},
		}})
		if err != nil {
			return FailCheck("mint the /{local}/* capability: " + err.Error())
		}
		params, resource, err := tree.CreatePutRequest(rel, &ent)
		if err != nil {
			return FailCheck("build the put: " + err.Error())
		}
		env, _, err := client.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/tree", local), "put", params, resource, capEnt, capSig, nil)
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		st, code, _, _ := extractStatusAndCode(env)
		defer func() {
			_, _ = client.TreeRemove(ctx, qualified)
			_, _ = client.TreeRemove(ctx, guessed)
		}()
		guessedAbsent, gerr := mintFrameAbsent(ctx, client, guessed)
		if gerr != nil {
			return FailCheck("read " + guessed + ": " + gerr.Error())
		}
		if !guessedAbsent {
			return FailCheck(fmt.Sprintf("a put at %s under a capability over /%s/* bound %s — the first segment was read as a peer id; a path is absolute only if it begins with \"/\" (V7 §1.4; arch X-13)", rel, local, guessed))
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("a put at %s under a capability over /%s/* answered %d %q, want 200 bound at %s", rel, local, st, code, qualified))
		}
		got, _, err := client.TreeGet(ctx, qualified)
		if err != nil || got.ContentHash != ent.ContentHash {
			return FailCheck(fmt.Sprintf("the put at %s answered 200 and %s does not bind it (%v)", rel, qualified, err))
		}
		return PassCheck(fmt.Sprintf("{X}/data/… under /{local}/* → 200, bound at /{local}/{X}/data/…; /{X}/data/… unbound (X = %s…)", x[:8]))
	})

	// POST-0.8.3.31-B §3's second arm, the first arm's control from the other
	// side: the grant covers /{X}/data/* — where a reader that decodes the
	// first segment would store the write — and not /{local}/*, where the
	// rule puts it. The write is checked at /{local}/{X}/data/… and refused.
	// A peer that checks at the guessed address answers 200, and binds there.
	r.Run("path_classify_by_leading_slash_denied", func() CheckOutcome {
		local := client.RemotePeerID().String()
		xkp, err := crypto.Generate()
		if err != nil {
			return FailCheck(err.Error())
		}
		x := xkp.PeerID().String()
		rel := fmt.Sprintf("%s/data/validate-path-classify-denied/%d/a", x, rand.Int63())
		qualified, guessed := "/"+local+"/"+rel, "/"+rel
		testData, _ := ecf.Encode(map[string]string{"label": "path-classify-denied"})
		ent, _ := entity.NewEntity("system/validate/path-test", cbor.RawMessage(testData))
		capEnt, capSig, err := client.CreateDispatchCapabilityWithGrants([]types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Operations: types.CapabilityScope{Include: []string{"put"}},
			Resources:  types.CapabilityScope{Include: []string{"/" + x + "/data/*"}},
		}})
		if err != nil {
			return FailCheck("mint the /{X}/data/* capability: " + err.Error())
		}
		params, resource, err := tree.CreatePutRequest(rel, &ent)
		if err != nil {
			return FailCheck("build the put: " + err.Error())
		}
		env, _, err := client.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/tree", local), "put", params, resource, capEnt, capSig, nil)
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		st, code, _, _ := extractStatusAndCode(env)
		defer func() {
			_, _ = client.TreeRemove(ctx, qualified)
			_, _ = client.TreeRemove(ctx, guessed)
		}()
		for _, p := range []string{qualified, guessed} {
			absent, aerr := mintFrameAbsent(ctx, client, p)
			if aerr != nil {
				return FailCheck("read " + p + ": " + aerr.Error())
			}
			if !absent {
				return FailCheck(fmt.Sprintf("a put at %s under a capability over /%s/data/* only bound %s (answered %d %q); the path is /%s/%s, which the grant does not cover (V7 §1.4; POST-0.8.3.31-B §3)", rel, x[:8]+"…", p, st, code, local[:8]+"…", rel))
			}
		}
		if st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("a put at %s under a capability over /{X}/data/* only answered %d %q, want 403 capability_denied (POST-0.8.3.31-B §3)", rel, st, code))
		}
		return PassCheck(fmt.Sprintf("{X}/data/… under /{X}/data/* only → 403 capability_denied; neither /{local}/{X}/data/… nor /{X}/data/… bound (X = %s…)", x[:8]))
	})

	r.Run("path_put_relative", func() CheckOutcome {
		testData, _ := ecf.Encode(map[string]string{"label": "path-validation"})
		testEntity, _ := entity.NewEntity("system/validate/path-test", cbor.RawMessage(testData))

		_, err := client.TreePut(ctx, "system/validate/path-check/item", testEntity)
		if err != nil {
			return FailCheck("failed to put test entity for path validation: " + err.Error())
		}
		return PassCheck("put test entity for path validation")
	})

	r.Run("path_listing_no_leak", func() CheckOutcome {
		if out, ok := r.Require("path_put_relative"); !ok {
			return out
		}
		peerID := string(client.RemotePeerID())

		pathEntries, _, err := client.TreeListing(ctx, "system/validate/path-check/")
		if err != nil {
			return FailCheck("failed to list path-check prefix: " + err.Error())
		}

		// Cleanup regardless of result.
		defer func() {
			cleanParams, cleanResource, _ := createRemoveRequest("system/validate/path-check/item")
			if cleanParams.Type != "" {
				uri := fmt.Sprintf("entity://%s/system/tree", peerID)
				client.SendExecute(ctx, uri, "put", cleanParams, cleanResource)
			}
		}()

		if _, ok := pathEntries["item"]; ok {
			return PassCheck("listing key is bare \"item\" — no namespace leak")
		}
		// Check if any key contains the peer ID (namespace leak).
		for key := range pathEntries {
			if strings.Contains(key, peerID) {
				return FailCheck(fmt.Sprintf("listing key %q contains peer ID — namespace leaked into listing", key))
			}
		}
		return FailCheck(fmt.Sprintf("expected listing key \"item\", got keys: %v", mapKeysStr(pathEntries)))
	})

	// Path rejection checks
	r.Run("path_reject_dot_relative", func() CheckOutcome {
		return runSinglePathRejection(ctx, client, "./system/validate/bad", "V7 §1.4 R1",
			"./ prefix is reserved for future directory-relative paths")
	})

	r.Run("path_reject_dotdot_relative", func() CheckOutcome {
		return runSinglePathRejection(ctx, client, "../system/validate/bad", "V7 §1.4 R1",
			"../ prefix is reserved for future directory-relative paths")
	})

	r.Run("path_reject_empty_segment", func() CheckOutcome {
		return runSinglePathRejection(ctx, client, "system//validate//bad", "V7 §1.4 R1",
			"empty segments (consecutive //) are not valid in paths")
	})

	// --- Step 4: Snapshot after mutation ---

	r.Run("snapshot_after", func() CheckOutcome {
		if out, ok := r.Require("put_entity"); !ok {
			return out
		}
		if out, ok := r.Require("snapshot_before"); !ok {
			return out
		}
		snapBefore := r.Load("snap_before").(types.SnapshotData)
		snapAfter, snapAfterEntity, err := client.TreeSnapshot(ctx, "system/validate/tree-ops/")
		if err != nil {
			return FailCheck("failed to take post-put snapshot: " + err.Error())
		}
		r.Store("snap_after", snapAfter)
		r.Store("snap_after_entity", snapAfterEntity)

		if snapAfter.Root != snapBefore.Root {
			return PassCheck(fmt.Sprintf("post-put snapshot root changed: %s -> %s", snapBefore.Root, snapAfter.Root))
		}
		return FailCheck("post-put snapshot root unchanged (expected trie root to change after put)")
	})

	r.Run("snapshot_binding_match", func() CheckOutcome {
		if out, ok := r.Require("snapshot_after"); !ok {
			return out
		}
		testEntity := r.Load("test_entity").(entity.Entity)
		verifyEnt, _, verifyErr := client.TreeGet(ctx, "system/validate/tree-ops/test-1")
		if verifyErr != nil {
			return FailCheck("could not fetch system/validate/tree-ops/test-1 after put: " + verifyErr.Error())
		}
		if verifyEnt.ContentHash == testEntity.ContentHash {
			return PassCheck("entity at system/validate/tree-ops/test-1 matches put entity hash")
		}
		return FailCheck(fmt.Sprintf("entity hash %s != put entity hash %s", verifyEnt.ContentHash, testEntity.ContentHash))
	})

	r.Run("snapshot_determinism", func() CheckOutcome {
		if out, ok := r.Require("snapshot_after"); !ok {
			return out
		}
		snapAfterEntity := r.Load("snap_after_entity").(entity.Entity)
		_, snapAfterEntity2, err := client.TreeSnapshot(ctx, "system/validate/tree-ops/")
		if err != nil {
			return FailCheck("failed to take second snapshot: " + err.Error())
		}
		if snapAfterEntity2.ContentHash == snapAfterEntity.ContentHash {
			return PassCheck("consecutive snapshots produce identical content hashes")
		}
		return FailCheck(fmt.Sprintf("snapshot hashes differ: %s vs %s", snapAfterEntity.ContentHash, snapAfterEntity2.ContentHash))
	})

	// --- Step 5: Diff the two snapshots ---

	r.Run("diff_execute", func() CheckOutcome {
		if out, ok := r.Require("snapshot_after"); !ok {
			return out
		}
		snapBeforeEntity := r.Load("snap_before_entity").(entity.Entity)
		snapAfterEntity := r.Load("snap_after_entity").(entity.Entity)

		// snap_after is the prefix's current snapshot (admitted through the
		// anchor); snap_before is not, and rides with its trie.
		nodes, _ := r.Load("snap_before_nodes").(map[hash.Hash]entity.Entity)
		diffData, err := client.TreeDiffAt(ctx, snapBeforeEntity, snapAfterEntity, "system/validate/tree-ops/", nodes)
		if err != nil {
			return FailCheck("failed to execute diff: " + err.Error())
		}
		r.Store("diff_data", diffData)
		return PassCheck("diff executed successfully")
	})

	r.Run("diff_base_hash", func() CheckOutcome {
		if out, ok := r.Require("diff_execute"); !ok {
			return out
		}
		diffData := r.Load("diff_data").(types.DiffData)
		snapBeforeEntity := r.Load("snap_before_entity").(entity.Entity)
		if diffData.Base == snapBeforeEntity.ContentHash {
			return PassCheck("diff base hash matches snap-before")
		}
		return FailCheck(fmt.Sprintf("diff base hash %s != snap-before %s", diffData.Base, snapBeforeEntity.ContentHash))
	})

	r.Run("diff_target_hash", func() CheckOutcome {
		if out, ok := r.Require("diff_execute"); !ok {
			return out
		}
		diffData := r.Load("diff_data").(types.DiffData)
		snapAfterEntity := r.Load("snap_after_entity").(entity.Entity)
		if diffData.Target == snapAfterEntity.ContentHash {
			return PassCheck("diff target hash matches snap-after")
		}
		return FailCheck(fmt.Sprintf("diff target hash %s != snap-after %s", diffData.Target, snapAfterEntity.ContentHash))
	})

	r.Run("diff_added_entry", func() CheckOutcome {
		if out, ok := r.Require("diff_execute"); !ok {
			return out
		}
		diffData := r.Load("diff_data").(types.DiffData)
		testEntity := r.Load("test_entity").(entity.Entity)
		testHash := testEntity.ContentHash

		if addedHash, ok := diffData.Added["test-1"]; ok {
			if addedHash == testHash {
				return PassCheck("diff shows test-1 as added with correct hash")
			}
			return FailCheck(fmt.Sprintf("diff added hash %s != test entity hash %s", addedHash, testHash))
		}
		return FailCheck(fmt.Sprintf("diff added map does not contain test-1 (added: %v)", mapKeys(diffData.Added)))
	})

	r.Run("diff_keys_bare", func() CheckOutcome {
		if out, ok := r.Require("diff_execute"); !ok {
			return out
		}
		diffData := r.Load("diff_data").(types.DiffData)

		for key := range diffData.Added {
			if store.IsAbsolute(key) {
				return FailCheck(fmt.Sprintf("diff added key %q is namespace-qualified (should be bare path)", key))
			}
		}
		return PassCheck("diff binding keys are bare paths (not namespace-qualified)")
	})

	r.Run("diff_key_roundtrip", func() CheckOutcome {
		if out, ok := r.Require("diff_execute"); !ok {
			return out
		}
		diffData := r.Load("diff_data").(types.DiffData)
		testEntity := r.Load("test_entity").(entity.Entity)
		testHash := testEntity.ContentHash

		if _, ok := diffData.Added["test-1"]; !ok {
			return SkipCheck("test-1 not in diff added map")
		}
		getPath := "system/validate/tree-ops/test-1"
		gotEnt, _, err := client.TreeGet(ctx, getPath)
		if err != nil {
			return FailCheck(fmt.Sprintf("TreeGet with diff key path %q failed: %v", getPath, err))
		}
		if gotEnt.ContentHash == testHash {
			return PassCheck("diff added key resolves to correct entity via TreeGet")
		}
		return FailCheck(fmt.Sprintf("diff key entity hash mismatch: got %s, expected %s", gotEnt.ContentHash, testHash))
	})

	r.Run("diff_no_removed", func() CheckOutcome {
		if out, ok := r.Require("diff_execute"); !ok {
			return out
		}
		diffData := r.Load("diff_data").(types.DiffData)
		if len(diffData.Removed) == 0 {
			return PassCheck("diff correctly shows no removed entries")
		}
		return FailCheck(fmt.Sprintf("diff shows %d removed entries (expected 0)", len(diffData.Removed)))
	})

	r.Run("diff_no_changed", func() CheckOutcome {
		if out, ok := r.Require("diff_execute"); !ok {
			return out
		}
		diffData := r.Load("diff_data").(types.DiffData)
		if len(diffData.Changed) == 0 {
			return PassCheck("diff correctly shows no changed entries")
		}
		return FailCheck(fmt.Sprintf("diff shows %d changed entries (expected 0)", len(diffData.Changed)))
	})

	// --- Step 5b: the walk contract (EXTENSION-TREE §3.8) ---
	//
	// A diff from the empty trie to a client-built trie of walkN bindings,
	// both snapshots supplied. CONTROL: every node carried → 200 with walkN
	// added. WITHHELD: one interior node the root links to is not carried
	// (and the peer has never held it) → 502 incomplete_walk naming that node
	// as missing_hash and the root as declared_by. A peer that skips the
	// unresolvable node answers a shorter 200 that verifies — the defect R1
	// exists to close. Before §3.8 this suite had no row that withheld a node.
	walkDiff := func(carryAll bool) (status uint, code string, diff types.DiffData, ed types.ErrorData, missing, root hash.Hash, err error) {
		const walkN = 120
		scratch := store.NewMemoryContentStore()
		nonce := rand.Int63()
		var bs []tree.Binding
		for i := 0; i < walkN; i++ {
			e, eerr := entity.NewEntity("system/validate/walk", cbor.RawMessage(mustEncode(fmt.Sprintf("walk %d %d", nonce, i))))
			if eerr != nil {
				err = fmt.Errorf("%w: build leaf: %v", errOracleFixture, eerr)
				return
			}
			bs = append(bs, tree.Binding{Path: fmt.Sprintf("k%03d", i), Hash: e.ContentHash})
		}
		root, err = tree.BuildTrie(scratch, bs)
		if err != nil {
			err = fmt.Errorf("%w: build trie: %v", errOracleFixture, err)
			return
		}
		nodes := make(map[hash.Hash]entity.Entity)
		if cerr := tree.CollectTrieNodes(scratch, root, nodes); cerr != nil {
			err = fmt.Errorf("%w: collect nodes: %v", errOracleFixture, cerr)
			return
		}
		rootNode, _ := tree.LoadTrieNode(scratch, root)
		for _, e := range rootNode.Data {
			if e.IsLink() {
				missing = *e.Link
				break
			}
		}
		if missing.IsZero() {
			err = fmt.Errorf("%w: the root of %d bindings links to no interior node", errOracleFixture, walkN)
			return
		}
		if !carryAll {
			delete(nodes, missing)
		}
		emptySnap, carried, cerr := emptyTrieCarriage()
		if cerr != nil {
			err = fmt.Errorf("%w: empty baseline: %v", errOracleFixture, cerr)
			return
		}
		target, terr := types.SnapshotData{Root: root}.ToEntity()
		if terr != nil {
			err = fmt.Errorf("%w: target snapshot: %v", errOracleFixture, terr)
			return
		}
		for h, e := range nodes {
			carried[h] = e
		}
		carried[target.ContentHash] = target
		params, _ := types.DiffRequestData{Base: emptySnap.ContentHash, Target: target.ContentHash}.ToEntity()
		uri := fmt.Sprintf("entity://%s/system/tree", client.remotePeerID)
		env, _, serr := client.SendExecuteWithIncluded(ctx, uri, "diff", params, nil, carried)
		if serr != nil {
			err = serr
			return
		}
		resp, derr := types.ExecuteResponseDataFromEntity(env.Root)
		if derr != nil {
			err = derr
			return
		}
		status = resp.Status
		var result entity.Entity
		if derr := ecf.Decode(resp.Result, &result); derr != nil {
			err = derr
			return
		}
		if status == 200 {
			diff, err = types.DiffDataFromEntity(result)
			return
		}
		ed, _ = types.ErrorDataFromEntity(result)
		code = ed.Code
		return
	}

	r.Run("diff_walk_control", func() CheckOutcome {
		status, code, diff, _, _, _, err := walkDiff(true)
		if err != nil {
			return fixtureOutcome("walk-contract control", err)
		}
		if status != 200 || len(diff.Added) != 120 {
			return FailCheck(fmt.Sprintf("fully supplied trie of 120 bindings: status %d %s, %d added; want 200 with 120 added (without this control a walk that always fails scores green on the withheld row)", status, code, len(diff.Added)))
		}
		return PassCheck("fully supplied trie diffs to 120 added, no error")
	})

	r.Run("diff_walk_withheld_incomplete", func() CheckOutcome {
		if out, ok := r.Require("diff_walk_control"); !ok {
			return out
		}
		status, code, diff, ed, missing, root, err := walkDiff(false)
		if err != nil {
			return fixtureOutcome("walk-contract withheld", err)
		}
		if status == 200 {
			return FailCheck(fmt.Sprintf("an interior node withheld: 200 with %d of 120 added — the walk skipped the node it could not resolve and answered shorter (EXTENSION-TREE §3.8 R1: 502 incomplete_walk)", len(diff.Added)))
		}
		if status != 502 || code != "incomplete_walk" {
			return FailCheck(fmt.Sprintf("an interior node withheld: %d %s; want 502 incomplete_walk (EXTENSION-TREE §3.8 R1, Appendix A)", status, code))
		}
		if ed.MissingHash != missing || ed.DeclaredBy != root {
			return FailCheck(fmt.Sprintf("incomplete_walk carries missing_hash %s declared_by %s; want %s declared by the root %s (§3.8 R3: the cut point)", ed.MissingHash, ed.DeclaredBy, missing, root))
		}
		return PassCheck("withheld interior node: 502 incomplete_walk naming the node and the root that declared it")
	})

	// --- Step 6: Extract subtree ---

	r.Run("extract_execute", func() CheckOutcome {
		if out, ok := r.Require("put_entity"); !ok {
			return out
		}
		resultEntity, err := client.TreeExtract(ctx, "system/validate/tree-ops/")
		if err != nil {
			return FailCheck("failed to execute extract: " + err.Error())
		}
		r.Store("extract_result_entity", resultEntity)
		return PassCheck("extract executed successfully")
	})

	r.Run("extract_result_type", func() CheckOutcome {
		if out, ok := r.Require("extract_execute"); !ok {
			return out
		}
		resultEntity := r.Load("extract_result_entity").(entity.Entity)
		if resultEntity.Type == "system/envelope" {
			return PassCheck("extract result type is system/envelope")
		} else if resultEntity.Type == "system/protocol/envelope" {
			return PassCheck("extract result type is system/protocol/envelope (legacy, should be system/envelope)")
		}
		return FailCheck(fmt.Sprintf("extract result type is %q (expected system/envelope)", resultEntity.Type))
	})

	r.Run("extract_envelope_decode", func() CheckOutcome {
		if out, ok := r.Require("extract_result_type"); !ok {
			return out
		}
		resultEntity := r.Load("extract_result_entity").(entity.Entity)
		var extractedEnv entity.Envelope
		if err := ecf.Decode(resultEntity.Data, &extractedEnv); err != nil {
			return FailCheck("failed to decode extracted envelope: " + err.Error())
		}
		r.Store("extracted_envelope", extractedEnv)
		return PassCheck("extracted envelope decoded successfully")
	})

	r.Run("extract_root_type", func() CheckOutcome {
		if out, ok := r.Require("extract_envelope_decode"); !ok {
			return out
		}
		extractedEnv := r.Load("extracted_envelope").(entity.Envelope)
		if extractedEnv.Root.Type == types.TypeTreeSnapshot {
			return PassCheck("extracted envelope root is system/tree/snapshot")
		}
		return FailCheck(fmt.Sprintf("extracted envelope root type is %q (expected %q)", extractedEnv.Root.Type, types.TypeTreeSnapshot))
	})

	r.Run("extract_included_entity", func() CheckOutcome {
		if out, ok := r.Require("extract_envelope_decode"); !ok {
			return out
		}
		extractedEnv := r.Load("extracted_envelope").(entity.Envelope)
		testEntity := r.Load("test_entity").(entity.Entity)
		testHash := testEntity.ContentHash
		if _, ok := extractedEnv.Included[testHash]; ok {
			return PassCheck("extracted envelope includes the test entity")
		}
		return FailCheck(fmt.Sprintf("extracted envelope does not include test entity %s (has %d included)", testHash, len(extractedEnv.Included)))
	})

	// --- Step 7: Merge dry-run ---

	r.Run("merge_dry_run", func() CheckOutcome {
		if out, ok := r.Require("snapshot_after"); !ok {
			return out
		}
		snapAfterEntity := r.Load("snap_after_entity").(entity.Entity)
		// Snapshot was taken at prefix "system/validate/tree-ops/" (I3: no
		// prefix carried in snapshot); pass target_prefix so merge applies
		// bindings back to the originating subtree.
		mergeResult, err := client.TreeMerge(ctx, snapAfterEntity, "no-overwrite", true, "", "system/validate/tree-ops/")
		if err != nil {
			return FailCheck("failed to execute merge dry-run: " + err.Error())
		}
		r.Store("merge_result", mergeResult)
		return PassCheck("merge dry-run executed successfully")
	})

	r.Run("merge_strategy", func() CheckOutcome {
		if out, ok := r.Require("merge_dry_run"); !ok {
			return out
		}
		mergeResult := r.Load("merge_result").(types.MergeResultData)
		if mergeResult.Strategy == "no-overwrite" {
			return PassCheck("merge result strategy is no-overwrite")
		}
		return FailCheck(fmt.Sprintf("merge result strategy is %q (expected no-overwrite)", mergeResult.Strategy))
	})

	r.Run("merge_dry_run_no_apply", func() CheckOutcome {
		// EXTENSION-TREE §5.4: dry_run yields the same (applied, skipped, conflicts)
		// triple as a non-dry_run invocation against the same input. dry_run only
		// suppresses the actual binding writes — counters are computed identically.
		if out, ok := r.Require("merge_dry_run"); !ok {
			return out
		}
		dryResult := r.Load("merge_result").(types.MergeResultData)
		snapAfterEntity := r.Load("snap_after_entity").(entity.Entity)
		realResult, err := client.TreeMerge(ctx, snapAfterEntity, "no-overwrite", false, "", "system/validate/tree-ops/")
		if err != nil {
			return FailCheck("non-dry-run merge for §5.4 idempotency check: " + err.Error())
		}
		if dryResult.Applied != realResult.Applied || dryResult.Skipped != realResult.Skipped || len(dryResult.Conflicts) != len(realResult.Conflicts) {
			return FailCheck(fmt.Sprintf("dry-run/non-dry-run triple diverges: dry=(%d,%d,%d) real=(%d,%d,%d)",
				dryResult.Applied, dryResult.Skipped, len(dryResult.Conflicts),
				realResult.Applied, realResult.Skipped, len(realResult.Conflicts)))
		}
		return PassCheck(fmt.Sprintf("dry_run preview matches real merge per §5.4 (applied=%d, skipped=%d, conflicts=%d)",
			dryResult.Applied, dryResult.Skipped, len(dryResult.Conflicts)))
	})

	r.Run("merge_processed_count", func() CheckOutcome {
		if out, ok := r.Require("merge_dry_run"); !ok {
			return out
		}
		mergeResult := r.Load("merge_result").(types.MergeResultData)
		totalProcessed := mergeResult.Applied + mergeResult.Skipped
		if totalProcessed > 0 {
			return PassCheck(fmt.Sprintf("merge processed %d entries (%d applied, %d skipped, %d conflicts)",
				totalProcessed, mergeResult.Applied, mergeResult.Skipped, len(mergeResult.Conflicts)))
		}
		return WarnCheck("merge processed 0 entries")
	})

	// --- Step 8: Extract→merge roundtrip ---

	r.Run("roundtrip_trie_nodes_included", func() CheckOutcome {
		if out, ok := r.Require("put_entity"); !ok {
			return out
		}
		srcPrefix := "system/validate/tree-ops/"

		// Extract from source prefix.
		resultEntity, err := client.TreeExtract(ctx, srcPrefix)
		if err != nil {
			return FailCheck("extract failed: " + err.Error())
		}

		var env entity.Envelope
		if err := ecf.Decode(resultEntity.Data, &env); err != nil {
			return FailCheck("could not decode extract envelope: " + err.Error())
		}
		r.Store("roundtrip_result_entity", resultEntity)
		r.Store("roundtrip_envelope", env)
		r.Store("roundtrip_src_prefix", srcPrefix)

		// Walk the snapshot root to find trie node entities in included.
		trieNodeCount := 0
		for _, ent := range env.Included {
			if ent.Type == types.TypeTreeSnapshotNode {
				trieNodeCount++
			}
		}
		if trieNodeCount > 0 {
			return PassCheck(fmt.Sprintf("extract envelope includes %d trie node entities", trieNodeCount))
		}
		return FailCheck("extract envelope missing trie node entities (§6.2: MUST include all reachable nodes)")
	})

	r.Run("roundtrip_merge_execute", func() CheckOutcome {
		if out, ok := r.Require("roundtrip_trie_nodes_included"); !ok {
			return out
		}
		srcPrefix := r.Load("roundtrip_src_prefix").(string)
		resultEntity := r.Load("roundtrip_result_entity").(entity.Entity)
		env := r.Load("roundtrip_envelope").(entity.Envelope)
		dstPrefix := "system/validate/tree-ops-mirror/"

		mergeReq := types.MergeRequestData{
			SourcePrefix: srcPrefix,
			TargetPrefix: dstPrefix,
			Strategy:     "source-wins",
		}
		mergeParams, err := mergeReq.ToEntity()
		if err != nil {
			return FailCheck("failed to create merge params: " + err.Error())
		}

		// Inject the extract result as source_envelope in the merge params.
		var paramsMap map[string]interface{}
		if err := cbor.Unmarshal(mergeParams.Data, &paramsMap); err != nil {
			return FailCheck("failed to decode merge params: " + err.Error())
		}
		var envDecoded interface{}
		cbor.Unmarshal(resultEntity.Data, &envDecoded)
		paramsMap["source_envelope"] = map[string]interface{}{
			"type": resultEntity.Type,
			"data": envDecoded,
		}
		injectedRaw, _ := ecf.Encode(paramsMap)
		mergeParams.Data = cbor.RawMessage(injectedRaw)
		mergeParams.ContentHash = hash.Hash{} // Recompute.
		mergeParams, _ = entity.NewEntity(mergeParams.Type, mergeParams.Data)

		// Include the envelope's entities in the request so the peer has them.
		extras := make(map[hash.Hash]entity.Entity)
		for h, ent := range env.Included {
			extras[h] = ent
		}
		extras[env.Root.ContentHash] = env.Root

		resource := &types.ResourceTarget{Targets: []string{dstPrefix}}
		uri := fmt.Sprintf("entity://%s/system/tree", client.remotePeerID)
		mergeEnv, _, err := client.SendExecuteWithIncluded(ctx, uri, "merge", mergeParams, resource, extras)
		if err != nil {
			return FailCheck("merge with source_envelope failed: " + err.Error())
		}

		respData, err := types.ExecuteResponseDataFromEntity(mergeEnv.Root)
		if err != nil || respData.Status != 200 {
			status := uint(0)
			if err == nil {
				status = respData.Status
			}
			return FailCheck(fmt.Sprintf("merge returned status %d (expected 200), err=%v", status, err))
		}

		r.Store("roundtrip_dst_prefix", dstPrefix)
		return PassCheck("merge with source_envelope succeeded")
	})

	r.Run("roundtrip_verify_entity", func() CheckOutcome {
		if out, ok := r.Require("roundtrip_merge_execute"); !ok {
			return out
		}
		dstPrefix := r.Load("roundtrip_dst_prefix").(string)
		testEntity := r.Load("test_entity").(entity.Entity)
		testHash := testEntity.ContentHash

		gotEntity, _, err := client.TreeGet(ctx, dstPrefix+"test-1")
		if err != nil {
			return FailCheck(fmt.Sprintf("entity not found at %stest-1 after merge: %v", dstPrefix, err))
		}

		// Cleanup: remove all mirrored entities.
		uri := fmt.Sprintf("entity://%s/system/tree", client.remotePeerID)
		mirrorEntries, _, listErr := client.TreeListing(ctx, dstPrefix)
		if listErr == nil {
			for key := range mirrorEntries {
				removeParams, removeResource, _ := createRemoveRequest(dstPrefix + key)
				if removeParams.Type != "" {
					client.SendExecute(ctx, uri, "put", removeParams, removeResource)
				}
			}
		}

		if gotEntity.ContentHash == testHash {
			return PassCheck(fmt.Sprintf("entity at %stest-1 matches source hash after merge", dstPrefix))
		}
		return FailCheck(fmt.Sprintf("entity hash mismatch: got %s, expected %s", gotEntity.ContentHash, testHash))
	})

	// --- Step 8b: non-canonical ECF refused at merge ingest; canonical byte fidelity survives ---
	//
	// 0.8.2.27 (scope widened to the whole frame at 0.8.3.23): a received frame
	// carrying ANY non-canonical encoding — here a non-minimal integer in a merged
	// leaf entity's data — MUST be refused 400 non_canonical_ecf at the receive
	// boundary. This INVERTS the former merge_noncanonical_byte_fidelity, which
	// asserted the non-canonical leaf survived 200: the spec has refused that input
	// since 0.8.2.27, and the fidelity teeth move to a CANONICAL fixture below.

	// mergeOneFidelityEntity stages a single fresh entity (type
	// system/validate/fidelity, with `data`) into a client-side source envelope and
	// merges it into dstPrefix under key "e-1", splicing the RAW envelope bytes so a
	// non-canonical leaf is never canonicalized by the harness before the peer sees
	// it (the entity data is a cbor.RawMessage, embedded verbatim through every
	// ecf.Encode on the way to the wire). Returns the merge response status/code and
	// the staged entity.
	mergeOneFidelityEntity := func(dstPrefix string, data cbor.RawMessage) (uint, string, entity.Entity, error) {
		uri := fmt.Sprintf("entity://%s/system/tree", client.remotePeerID)
		ent, err := entity.NewEntity("system/validate/fidelity", data)
		if err != nil {
			return 0, "", entity.Entity{}, fmt.Errorf("build entity: %w", err)
		}
		cs := store.NewMemoryContentStore()
		if _, err := cs.Put(ent); err != nil {
			return 0, "", entity.Entity{}, fmt.Errorf("stage entity: %w", err)
		}
		root, err := tree.BuildTrie(cs, []tree.Binding{{Path: "e-1", Hash: ent.ContentHash}})
		if err != nil {
			return 0, "", entity.Entity{}, fmt.Errorf("build trie: %w", err)
		}
		snapEnt, err := types.SnapshotData{Root: root}.ToEntity()
		if err != nil {
			return 0, "", entity.Entity{}, fmt.Errorf("build snapshot: %w", err)
		}
		included := make(map[hash.Hash]entity.Entity)
		tree.CollectTrieEntitiesExcept(cs, root, nil, included)
		envEnt, err := entity.Envelope{Root: snapEnt, Included: included}.ToEntity()
		if err != nil {
			return 0, "", entity.Entity{}, fmt.Errorf("build source envelope: %w", err)
		}
		envRaw, err := ecf.Encode(envEnt)
		if err != nil {
			return 0, "", entity.Entity{}, fmt.Errorf("encode source envelope: %w", err)
		}
		mergeParams, err := types.MergeRequestData{
			SourceEnvelope: cbor.RawMessage(envRaw),
			SourcePrefix:   "system/validate/fidelity-src/",
			TargetPrefix:   dstPrefix,
			Strategy:       "source-wins",
		}.ToEntity()
		if err != nil {
			return 0, "", entity.Entity{}, fmt.Errorf("build merge params: %w", err)
		}
		extras := make(map[hash.Hash]entity.Entity, len(included)+1)
		for h, e := range included {
			extras[h] = e
		}
		extras[snapEnt.ContentHash] = snapEnt
		resource := &types.ResourceTarget{Targets: []string{dstPrefix}}
		mergeEnv, _, err := client.SendExecuteWithIncluded(ctx, uri, "merge", mergeParams, resource, extras)
		if err != nil {
			return 0, "", entity.Entity{}, fmt.Errorf("merge send: %w", err)
		}
		status, code, _, err := extractStatusAndCode(mergeEnv)
		return status, code, ent, err
	}

	r.Run("merge_noncanonical_ecf_refused", func() CheckOutcome {
		// Leaf data {"v": 1} with 1 written non-minimally as 0x18 0x01 — valid CBOR
		// no canonical encoder authors. The receive boundary MUST refuse the frame.
		status, code, _, err := mergeOneFidelityEntity("system/validate/fidelity-nc/", cbor.RawMessage([]byte{0xA1, 0x61, 0x76, 0x18, 0x01}))
		if err != nil {
			return FailCheck("merge send failed: " + err.Error())
		}
		if status != 400 || code != "non_canonical_ecf" {
			return FailCheck(fmt.Sprintf("non-canonical merge leaf: got %d/%q, want 400/non_canonical_ecf (ENTITY-CBOR-ENCODING §1.11/§9.2 — a non-minimal integer is non-canonical ECF, refused at the receive boundary since 0.8.2.27; scope is the whole frame at 0.8.3.23)", status, code))
		}
		return PassCheck("non-canonical ECF leaf in a merge source_envelope refused 400 non_canonical_ecf")
	})

	// 0.8.3.24 P-6 (check-set requirement C-3): the invalid_request /
	// non_canonical_ecf line is RFC 8949 well-formedness. These three leaves are
	// well-formed CBOR that is not ECF, so each is 400 non_canonical_ecf. The
	// not-well-formed side (a two-byte simple value below 32) is a unit row in
	// core/ecf, not a wire row: a malformed frame need not be correlatable.
	for _, p6 := range []struct {
		name, desc string
		leaf       []byte
	}{
		{"merge_p6_undefined_refused", "undefined (f7) — not an ECF value", []byte{0xA1, 0x61, 0x76, 0xF7}},
		{"merge_p6_invalid_utf8_refused", "invalid UTF-8 in a text string", []byte{0xA1, 0x61, 0x76, 0x62, 0xC3, 0x28}},
		{"merge_p6_unassigned_simple_refused", "an unassigned simple value (e0)", []byte{0xA1, 0x61, 0x76, 0xE0}},
	} {
		p6 := p6
		r.Run(p6.name, func() CheckOutcome {
			status, code, _, err := mergeOneFidelityEntity("system/validate/fidelity-p6/", cbor.RawMessage(p6.leaf))
			if err != nil {
				return FailCheck("merge send failed: " + err.Error())
			}
			if status != 400 || code != "non_canonical_ecf" {
				return FailCheck(fmt.Sprintf("merge leaf with %s: got %d/%q, want 400/non_canonical_ecf (0.8.3.24 P-6; ECF 1.11 §3.5/§9.2 — well-formed CBOR that is not ECF)", p6.desc, status, code))
			}
			return PassCheck("merge leaf with " + p6.desc + " refused 400 non_canonical_ecf")
		})
	}

	r.Run("merge_canonical_byte_fidelity", func() CheckOutcome {
		// Carry-the-teeth, now on a CANONICAL fixture: the data is canonical ECF
		// (ecf.Encode, sorted keys) but byte-fidelity-sensitive — a large integer
		// (2^53+1) a float-coercing decoder rounds, plus an unknown field a typed
		// decoder drops. A byte-faithful peer (RawMessage) round-trips it EXACTLY
		// through extract->merge; a peer that rebuilds entity data from a decoded
		// value changes the bytes and the content hash.
		dstPrefix := "system/validate/fidelity-canon/"
		fidData, err := ecf.Encode(map[string]interface{}{
			"big":         uint64(9007199254740993), // 2^53 + 1 — lost by a float-coercing decoder
			"known":       "v",
			"unknown_xyz": uint64(42), // dropped by a typed-struct decoder
		})
		if err != nil {
			return FailCheck("encode canonical fidelity entity: " + err.Error())
		}
		status, code, ent, err := mergeOneFidelityEntity(dstPrefix, cbor.RawMessage(fidData))
		if err != nil {
			return FailCheck("merge send failed: " + err.Error())
		}
		if status != 200 {
			return FailCheck(fmt.Sprintf("canonical fidelity merge: got %d/%q, want 200 (a canonical entity must be accepted)", status, code))
		}
		defer func() {
			uri := fmt.Sprintf("entity://%s/system/tree", client.remotePeerID)
			rp, _, _ := createRemoveRequest(dstPrefix + "e-1")
			if rp.Type != "" {
				client.SendExecute(ctx, uri, "put", rp, nil)
			}
		}()
		got, _, err := client.TreeGet(ctx, dstPrefix+"e-1")
		if err != nil {
			return FailCheck(fmt.Sprintf("canonical entity did not resolve after merge (%v): a re-encode stored it under a different hash — byte fidelity lost", err))
		}
		if got.ContentHash != ent.ContentHash {
			return FailCheck(fmt.Sprintf("canonical entity hash changed across merge: got %s, want %s — the peer rebuilt entity data from a decoded value (byte fidelity lost)", got.ContentHash, ent.ContentHash))
		}
		if !bytes.Equal(got.Data, []byte(fidData)) {
			return FailCheck(fmt.Sprintf("canonical entity bytes changed across merge: got %x, want %x (byte fidelity lost)", got.Data, fidData))
		}
		return PassCheck("canonical byte-fidelity-sensitive entity survived extract->merge byte-identical")
	})

	// --- Step 9: CAS semantics ---

	r.Run("cas_match", func() CheckOutcome {
		path := "system/validate/cas/item"

		// Seed a binding.
		seedData, _ := ecf.Encode(map[string]string{"v": "1"})
		seed, _ := entity.NewEntity("system/validate/cas", cbor.RawMessage(seedData))
		if _, err := client.TreePut(ctx, path, seed); err != nil {
			return FailCheck("failed to seed CAS test binding: " + err.Error())
		}
		r.Store("cas_path", path)
		r.Store("cas_seed", seed)

		// Matching hash → 200.
		updateData, _ := ecf.Encode(map[string]string{"v": "2"})
		update, _ := entity.NewEntity("system/validate/cas", cbor.RawMessage(updateData))
		r.Store("cas_update", update)

		if status, err := client.TreePutCAS(ctx, path, update, seed.ContentHash); err != nil {
			return FailCheck("CAS put (match) failed: " + err.Error())
		} else if status != 200 {
			return FailCheck(fmt.Sprintf("CAS put (matching expected_hash) returned %d (expected 200)", status))
		}
		return PassCheck("put with matching expected_hash succeeded (200)")
	})

	r.Run("cas_mismatch", func() CheckOutcome {
		if out, ok := r.Require("cas_match"); !ok {
			return out
		}
		path := r.Load("cas_path").(string)
		seed := r.Load("cas_seed").(entity.Entity)

		staleUpdateData, _ := ecf.Encode(map[string]string{"v": "3"})
		staleUpdate, _ := entity.NewEntity("system/validate/cas", cbor.RawMessage(staleUpdateData))
		if status, err := client.TreePutCAS(ctx, path, staleUpdate, seed.ContentHash); err != nil {
			return FailCheck("CAS put (mismatch) errored: " + err.Error())
		} else if status != 409 {
			return FailCheck(fmt.Sprintf("CAS put (stale expected_hash) returned %d (expected 409 hash_mismatch)", status))
		}
		return PassCheck("put with stale expected_hash returned 409 hash_mismatch")
	})

	r.Run("cas_preserves_binding", func() CheckOutcome {
		if out, ok := r.Require("cas_mismatch"); !ok {
			return out
		}
		path := r.Load("cas_path").(string)
		update := r.Load("cas_update").(entity.Entity)

		cur, _, err := client.TreeGet(ctx, path)
		if err == nil && cur.ContentHash == update.ContentHash {
			return PassCheck("binding unchanged after 409 CAS failure")
		}
		return FailCheck("binding changed after 409 CAS failure — CAS must be atomic")
	})

	r.Run("cas_absent_binding", func() CheckOutcome {
		if out, ok := r.Require("cas_match"); !ok {
			return out
		}
		seed := r.Load("cas_seed").(entity.Entity)
		path := r.Load("cas_path").(string)

		absent := "system/validate/cas/nothing-here"
		bogusData, _ := ecf.Encode(map[string]string{"v": "bogus"})
		bogus, _ := entity.NewEntity("system/validate/cas", cbor.RawMessage(bogusData))
		if status, err := client.TreePutCAS(ctx, absent, bogus, seed.ContentHash); err != nil {
			return FailCheck("CAS put at absent path errored: " + err.Error())
		} else if status != 409 {
			return FailCheck(fmt.Sprintf("CAS put at absent path returned %d (expected 409)", status))
		}

		// Cleanup: remove the seeded path.
		cleanParams, cleanResource, _ := createRemoveRequest(path)
		if cleanParams.Type != "" {
			uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))
			client.SendExecute(ctx, uri, "put", cleanParams, cleanResource)
		}

		return PassCheck("expected_hash at absent binding returned 409")
	})

	// v7.50 CAS-create: zero expected_hash means "succeed only if path
	// is unbound." Distinct from omitted expected_hash (unconditional)
	// and from non-zero expected_hash (succeed iff binding equals it).
	// Spec: V7 v7.50, §3.9 — the zero hash is reserved (never a valid
	// content hash), so the wire-distinguishable case is legal. The
	// convergent-mirror recipe needs this so a notification with
	// previous_hash=zero (created event) threads to expected_hash=zero
	// and bootstraps a fresh mirror path as a clean CAS-create rather
	// than an unconditional overwrite (which would re-admit stale-lap
	// amplification).
	r.Run("cas_create_zero_hash_absent", func() CheckOutcome {
		path := fmt.Sprintf("system/validate/cas-create/fresh-%d", rand.Intn(100000))
		dataBytes, _ := ecf.Encode(map[string]string{"v": "create"})
		ent, _ := entity.NewEntity("system/validate/cas-create", cbor.RawMessage(dataBytes))

		status, err := client.TreePutCAS(ctx, path, ent, hash.Hash{})
		if err != nil {
			return FailCheck("CAS-create at absent path errored: " + err.Error())
		}
		if status != 200 {
			return FailCheck(fmt.Sprintf("CAS-create (zero hash, absent path) returned %d (expected 200)", status))
		}
		got, _, err := client.TreeGet(ctx, path)
		if err != nil {
			return FailCheck("CAS-create reported success but get failed: " + err.Error())
		}
		if got.ContentHash != ent.ContentHash {
			return FailCheck("CAS-create reported success but bound a different entity")
		}
		r.Store("cas_create_path", path)
		r.Store("cas_create_ent", ent)
		return PassCheck("zero expected_hash at absent path created and bound (200)")
	})

	r.Run("cas_create_zero_hash_exists", func() CheckOutcome {
		if out, ok := r.Require("cas_create_zero_hash_absent"); !ok {
			return out
		}
		path := r.Load("cas_create_path").(string)
		updateData, _ := ecf.Encode(map[string]string{"v": "would-overwrite"})
		update, _ := entity.NewEntity("system/validate/cas-create", cbor.RawMessage(updateData))

		status, err := client.TreePutCAS(ctx, path, update, hash.Hash{})
		if err != nil {
			return FailCheck("CAS-create at existing path errored: " + err.Error())
		}
		if status != 409 {
			return FailCheck(fmt.Sprintf("CAS-create (zero hash, existing path) returned %d (expected 409)", status))
		}
		// Atomicity: binding must be unchanged.
		seedEnt := r.Load("cas_create_ent").(entity.Entity)
		got, _, err := client.TreeGet(ctx, path)
		if err != nil {
			return FailCheck("get after 409 failed: " + err.Error())
		}
		if got.ContentHash != seedEnt.ContentHash {
			return FailCheck("binding changed after 409 — CAS-create must be atomic")
		}
		return PassCheck("zero expected_hash at existing path returned 409 (binding unchanged)")
	})

	// --- Step 10: Incremental trie-root tracking ---

	r.Run("tracking_config_create", func() CheckOutcome {
		trackedPrefix := "system/validate/trie-track/"
		configName := "validate-trie-track"
		configPath := "system/tree/tracking-config/" + configName

		enabledCfg := types.TrackingConfigData{Prefix: trackedPrefix, Enabled: true}
		cfgEntity, err := enabledCfg.ToEntity()
		if err != nil {
			return FailCheck("failed to build tracking-config entity: " + err.Error())
		}
		if _, err := client.TreePut(ctx, configPath, cfgEntity); err != nil {
			return FailCheck("failed to store tracking-config: " + err.Error())
		}
		r.Store("tracked_prefix", trackedPrefix)
		r.Store("tracking_config_path", configPath)
		return PassCheck("stored tracking-config for prefix " + trackedPrefix)
	})

	r.Run("tracked_root_present", func() CheckOutcome {
		if out, ok := r.Require("tracking_config_create"); !ok {
			return out
		}
		trackedPrefix := r.Load("tracked_prefix").(string)
		// EXTENSION-TREE §3.4.1 keyed by the ABSOLUTE prefix (REVISION 3.17
		// DRAFT 3 H-5 rule 3, cut B B-4): the relative trackedPrefix resolves
		// against the target, so its root is system/tree/root/{target}/…, no
		// trailing slash. Before H-5 every seat keyed the prefix as written.
		rootPath := "system/tree/root/" + string(client.RemotePeerID()) + "/system/validate/trie-track"

		// Write one entity under the tracked prefix.
		eData, _ := ecf.Encode(map[string]string{"seq": "1"})
		e, _ := entity.NewEntity("system/validate/tracked", cbor.RawMessage(eData))
		if _, err := client.TreePut(ctx, trackedPrefix+"a.txt", e); err != nil {
			return FailCheck("failed to write tracked entity: " + err.Error())
		}

		// Tracked root must now be populated.
		rootEnt, _, err := client.TreeGet(ctx, rootPath)
		if err != nil {
			return FailCheck("tracked root not readable at " + rootPath + ": " + err.Error())
		}
		r.Store("root_path", rootPath)
		r.Store("root1_hash", rootEnt.ContentHash)
		return PassCheck("tracked root is populated at " + rootPath)
	})

	r.Run("tracked_root_updates", func() CheckOutcome {
		if out, ok := r.Require("tracked_root_present"); !ok {
			return out
		}
		trackedPrefix := r.Load("tracked_prefix").(string)
		rootPath := r.Load("root_path").(string)
		root1 := r.Load("root1_hash").(hash.Hash)

		// Write a second entity; root hash must change.
		e2Data, _ := ecf.Encode(map[string]string{"seq": "2"})
		e2, _ := entity.NewEntity("system/validate/tracked", cbor.RawMessage(e2Data))
		if _, err := client.TreePut(ctx, trackedPrefix+"b.txt", e2); err != nil {
			return FailCheck("failed to write second tracked entity: " + err.Error())
		}

		rootEnt2, _, err := client.TreeGet(ctx, rootPath)
		if err != nil {
			return FailCheck("tracked root missing after second write: " + err.Error())
		}
		r.Store("root_ent2", rootEnt2)
		if rootEnt2.ContentHash == root1 {
			return FailCheck("tracked root did not change after write under prefix")
		}
		return PassCheck("tracked root changed after write under prefix")
	})

	r.Run("tracked_snapshot_matches", func() CheckOutcome {
		if out, ok := r.Require("tracked_root_updates"); !ok {
			return out
		}
		trackedPrefix := r.Load("tracked_prefix").(string)
		rootEnt2 := r.Load("root_ent2").(entity.Entity)

		snap, _, err := client.TreeSnapshot(ctx, trackedPrefix)
		if err != nil {
			return FailCheck("snapshot over tracked prefix failed: " + err.Error())
		}

		if snap.Root == rootEnt2.ContentHash {
			return PassCheck("snapshot over tracked prefix returns tracked root hash")
		}
		return FailCheck(fmt.Sprintf("snapshot root %s != tracked root %s", snap.Root, rootEnt2.ContentHash))
	})

	r.Run("tracked_root_cleared", func() CheckOutcome {
		if out, ok := r.Require("tracking_config_create"); !ok {
			return out
		}
		trackedPrefix := r.Load("tracked_prefix").(string)
		configPath := r.Load("tracking_config_path").(string)
		rootPath := "system/tree/root/" + string(client.RemotePeerID()) + "/system/validate/trie-track"

		// Disable the config; tracked root should be cleared.
		disabledCfg := types.TrackingConfigData{Prefix: trackedPrefix, Enabled: false}
		disabledEntity, _ := disabledCfg.ToEntity()
		if _, err := client.TreePut(ctx, configPath, disabledEntity); err != nil {
			return FailCheck("failed to disable tracking-config: " + err.Error())
		}

		// Cleanup: remove the entities and the config.
		uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))
		for _, p := range []string{trackedPrefix + "a.txt", trackedPrefix + "b.txt", configPath} {
			cleanParams, cleanResource, _ := createRemoveRequest(p)
			if cleanParams.Type != "" {
				client.SendExecute(ctx, uri, "put", cleanParams, cleanResource)
			}
		}

		if _, _, err := client.TreeGet(ctx, rootPath); err == nil {
			return FailCheck("tracked root still bound after disabling config — spec: root SHOULD be removed")
		}
		return PassCheck("tracked root removed after disabling config")
	})

	// --- V7 v7.72 §9.5a CORE-TREE-* vectors ---

	r.Run("core_tree_put_1", func() CheckOutcome {
		// PUT a fresh entity → 200; subsequent GET returns it byte-identical.
		path := fmt.Sprintf("system/validate/core-tree/put-1-%d", rand.Intn(100000))
		data, _ := ecf.Encode(map[string]string{"v7.72": "CORE-TREE-PUT-1", "label": "put-roundtrip"})
		ent, err := entity.NewEntity("system/validate/core-tree", cbor.RawMessage(data))
		if err != nil {
			return FailCheck("build entity: " + err.Error())
		}
		if _, err := client.TreePut(ctx, path, ent); err != nil {
			return FailCheck("put: " + err.Error())
		}
		got, _, err := client.TreeGet(ctx, path)
		if err != nil {
			return FailCheck("get after put: " + err.Error())
		}
		// Cleanup regardless of outcome.
		defer func() {
			cleanParams, cleanResource, _ := createRemoveRequest(path)
			if cleanParams.Type != "" {
				uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))
				client.SendExecute(ctx, uri, "put", cleanParams, cleanResource)
			}
		}()
		if got.ContentHash != ent.ContentHash {
			return FailCheck(fmt.Sprintf("get returned hash %s (expected %s)", got.ContentHash, ent.ContentHash))
		}
		return PassCheck("PUT→GET round-trip byte-identical (V7 v7.72 §9.5a CORE-TREE-PUT-1)")
	})

	r.Run("core_tree_put_cas_1", func() CheckOutcome {
		// Zero-hash CAS-create per V7 §3.9 v7.50.
		// - On unbound path → 200 (CAS-create).
		// - On bound path → 409 hash_mismatch.
		freshPath := fmt.Sprintf("system/validate/core-tree/cas-create-fresh-%d", rand.Intn(100000))
		dataA, _ := ecf.Encode(map[string]string{"v": "cas-create"})
		entA, _ := entity.NewEntity("system/validate/core-tree", cbor.RawMessage(dataA))
		status, err := client.TreePutCAS(ctx, freshPath, entA, hash.Hash{})
		if err != nil {
			return FailCheck("CAS-create on unbound: " + err.Error())
		}
		if status != 200 {
			return FailCheck(fmt.Sprintf("CAS-create (zero hash, unbound) returned %d (expected 200)", status))
		}
		// Path is now bound; repeat with zero hash → 409.
		dataB, _ := ecf.Encode(map[string]string{"v": "would-overwrite"})
		entB, _ := entity.NewEntity("system/validate/core-tree", cbor.RawMessage(dataB))
		status, err = client.TreePutCAS(ctx, freshPath, entB, hash.Hash{})
		if err != nil {
			return FailCheck("CAS-create on bound: " + err.Error())
		}
		// Cleanup.
		defer func() {
			cleanParams, cleanResource, _ := createRemoveRequest(freshPath)
			if cleanParams.Type != "" {
				uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))
				client.SendExecute(ctx, uri, "put", cleanParams, cleanResource)
			}
		}()
		if status != 409 {
			return FailCheck(fmt.Sprintf("CAS-create (zero hash, bound) returned %d (expected 409 hash_mismatch)", status))
		}
		return PassCheck("zero-hash CAS-create: unbound→200, bound→409 (V7 §3.9 v7.50 / v7.72 §9.5a CORE-TREE-PUT-CAS-1)")
	})

	r.Run("core_tree_put_cas_2", func() CheckOutcome {
		// Non-zero CAS per V7 §3.9.
		// - matching expected_hash → 200.
		// - non-matching → 409 hash_mismatch.
		path := fmt.Sprintf("system/validate/core-tree/cas-update-%d", rand.Intn(100000))
		seedData, _ := ecf.Encode(map[string]string{"v": "seed"})
		seed, _ := entity.NewEntity("system/validate/core-tree", cbor.RawMessage(seedData))
		if _, err := client.TreePut(ctx, path, seed); err != nil {
			return FailCheck("seed put: " + err.Error())
		}
		defer func() {
			cleanParams, cleanResource, _ := createRemoveRequest(path)
			if cleanParams.Type != "" {
				uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))
				client.SendExecute(ctx, uri, "put", cleanParams, cleanResource)
			}
		}()
		// Matching expected_hash.
		nextData, _ := ecf.Encode(map[string]string{"v": "next"})
		next, _ := entity.NewEntity("system/validate/core-tree", cbor.RawMessage(nextData))
		status, err := client.TreePutCAS(ctx, path, next, seed.ContentHash)
		if err != nil {
			return FailCheck("CAS update (matching): " + err.Error())
		}
		if status != 200 {
			return FailCheck(fmt.Sprintf("CAS update (matching expected_hash) returned %d (expected 200)", status))
		}
		// Non-matching expected_hash (use seed.ContentHash again — now stale).
		staleData, _ := ecf.Encode(map[string]string{"v": "stale-wouldnt-fit"})
		stale, _ := entity.NewEntity("system/validate/core-tree", cbor.RawMessage(staleData))
		status, err = client.TreePutCAS(ctx, path, stale, seed.ContentHash)
		if err != nil {
			return FailCheck("CAS update (mismatching): " + err.Error())
		}
		if status != 409 {
			return FailCheck(fmt.Sprintf("CAS update (mismatching expected_hash) returned %d (expected 409 hash_mismatch)", status))
		}
		return PassCheck("non-zero CAS: matching→200, mismatching→409 (V7 §3.9 / v7.72 §9.5a CORE-TREE-PUT-CAS-2)")
	})

	r.Run("core_tree_delete_1", func() CheckOutcome {
		// CORE-TREE-DELETE-1 as -E E3 re-targets it: live deletion is put
		// with entity absent (§6.3). Until 2026-12-06 this row put a
		// system/deletion-marker and required the listing to omit it — a
		// filter keyed on one type that E3 removes (the tree layer reads no
		// entity's type); core_tree_deletion_marker_is_ordinary_binding now
		// pins the marker's side.
		base := fmt.Sprintf("system/validate/core-tree/delete-1-%d", rand.Intn(100000))
		path := base + "/target"
		siblingPath := base + "/sibling-keep"
		unboundPath := base + "/never-bound"
		uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))

		realData, _ := ecf.Encode(map[string]string{"v": "to-be-deleted"})
		real, _ := entity.NewEntity("system/validate/core-tree", cbor.RawMessage(realData))
		if _, err := client.TreePut(ctx, path, real); err != nil {
			return FailCheck("seed real entity: " + err.Error())
		}
		sibData, _ := ecf.Encode(map[string]string{"v": "keep-me"})
		sib, _ := entity.NewEntity("system/validate/core-tree", cbor.RawMessage(sibData))
		if _, err := client.TreePut(ctx, siblingPath, sib); err != nil {
			return FailCheck("seed sibling entity: " + err.Error())
		}
		defer func() {
			for _, p := range []string{path, siblingPath} {
				client.TreeRemove(ctx, p)
			}
		}()

		// put with entity absent at the bound path → 200.
		remove := func(p string) (uint, string, error) {
			params, res, err := createRemoveRequest(p)
			if err != nil {
				return 0, "", err
			}
			env, _, err := client.SendExecute(ctx, uri, "put", params, res)
			if err != nil {
				return 0, "", err
			}
			st, code, _, err := extractStatusAndCode(env)
			return st, code, err
		}
		st, code, err := remove(path)
		if err != nil {
			return FailCheck("put with entity absent at the bound path: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("put with entity absent at a bound path answered %d/%q, want 200 (§6.3)", st, code))
		}
		// A subsequent get → 404.
		getParams, getRes, err := tree.CreateGetRequest(path, "")
		if err != nil {
			return FailCheck("build get: " + err.Error())
		}
		getEnv, _, err := client.SendExecute(ctx, uri, "get", getParams, getRes)
		if err != nil {
			return FailCheck("get after the delete: " + err.Error())
		}
		if st, code, _, err := extractStatusAndCode(getEnv); err != nil || st != 404 {
			return FailCheck(fmt.Sprintf("get after the delete answered %d/%q (%v), want 404 — the binding is removed", st, code, err))
		}
		// A listing omits the path and keeps its sibling.
		entries, _, err := client.TreeListing(ctx, base+"/")
		if err != nil {
			return FailCheck("listing of the delete-1 prefix: " + err.Error())
		}
		if _, ok := entries["sibling-keep"]; !ok {
			return FailCheck(fmt.Sprintf("the listing dropped the sibling that was never deleted; entries=%v", mapKeysStr(entries)))
		}
		if _, ok := entries["target"]; ok {
			return FailCheck(fmt.Sprintf("the listing still shows the deleted path; entries=%v", mapKeysStr(entries)))
		}
		// The same put at an unbound path → 404 not_found.
		st, code, err = remove(unboundPath)
		if err != nil {
			return FailCheck("put with entity absent at an unbound path: " + err.Error())
		}
		if st != 404 || code != "not_found" {
			return FailCheck(fmt.Sprintf("put with entity absent at an unbound path answered %d/%q, want 404/\"not_found\" (CORE-TREE-DELETE-1 as -E E3 states it)", st, code))
		}
		return PassCheck("put with entity absent: at a bound path → 200, then get → 404 and the listing omits it (its sibling kept); at an unbound path → 404 not_found. The emit arm is not driven here")
	})

	r.Run("core_tree_deletion_marker_is_ordinary_binding", func() CheckOutcome {
		base := fmt.Sprintf("system/validate/core-tree/marker-%d", rand.Intn(100000))
		path := base + "/marked"
		defer client.TreeRemove(ctx, path)
		markerData, _ := ecf.Encode(map[string]interface{}{})
		marker, err := entity.NewEntity("system/deletion-marker", cbor.RawMessage(markerData))
		if err != nil {
			return FailCheck("build deletion-marker entity: " + err.Error())
		}
		if _, err := client.TreePut(ctx, path, marker); err != nil {
			return FailCheck("put a deletion-marker: " + err.Error())
		}
		got, _, err := client.TreeGet(ctx, path)
		if err != nil {
			return FailCheck("get of the marker-bound path: " + err.Error() + " — under -E E3 the marker is an ordinary binding, and get returns it")
		}
		if got.Type != "system/deletion-marker" || got.ContentHash != marker.ContentHash {
			return FailCheck(fmt.Sprintf("get of the marker-bound path returned %s %s, want the marker %s", got.Type, got.ContentHash, marker.ContentHash))
		}
		entries, _, err := client.TreeListing(ctx, base+"/")
		if err != nil {
			return FailCheck("listing of the marker's prefix: " + err.Error())
		}
		if _, ok := entries["marked"]; !ok {
			return FailCheck(fmt.Sprintf("the listing omits the marker-bound path (entries=%v) — -E E3: the tree layer reads no entity's type, so a listing shows every binding get returns", mapKeysStr(entries)))
		}
		return PassCheck("a deletion-marker put at a path: 200, get returns it, and the listing shows the path (-E E3)")
	})

	r.Run("core_tree_listing_1", func() CheckOutcome {
		// V7 §6.3 / §9.1 MUST: listing entries for paths the capability
		// does not cover MUST be omitted. Stage: bind one path under a
		// "covered" prefix and one under a sibling "hidden" prefix using
		// the connection's broad cap, then list `system/validate/core-
		// tree/listing-1-{nonce}/` and assert both entries appear (basic
		// listing semantics). A full cap-coverage filter test requires a
		// narrowed delegated cap, which the broader security category
		// exercises; here we pin the §6.3 listing return-shape MUST.
		// (Cap-filter pin lives in the security category's resource-
		// scope path; v7.72 §9.5a is concerned with the listing return
		// shape on a core peer.)
		nonce := rand.Intn(100000)
		base := fmt.Sprintf("system/validate/core-tree/listing-1-%d", nonce)
		p1 := base + "/alpha"
		p2 := base + "/beta"
		dataA, _ := ecf.Encode(map[string]string{"v": "alpha"})
		entA, _ := entity.NewEntity("system/validate/core-tree", cbor.RawMessage(dataA))
		dataB, _ := ecf.Encode(map[string]string{"v": "beta"})
		entB, _ := entity.NewEntity("system/validate/core-tree", cbor.RawMessage(dataB))
		if _, err := client.TreePut(ctx, p1, entA); err != nil {
			return FailCheck("seed alpha: " + err.Error())
		}
		if _, err := client.TreePut(ctx, p2, entB); err != nil {
			return FailCheck("seed beta: " + err.Error())
		}
		defer func() {
			uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))
			for _, p := range []string{p1, p2} {
				cleanParams, cleanResource, _ := createRemoveRequest(p)
				if cleanParams.Type != "" {
					client.SendExecute(ctx, uri, "put", cleanParams, cleanResource)
				}
			}
		}()
		entries, _, err := client.TreeListing(ctx, base+"/")
		if err != nil {
			return FailCheck("listing: " + err.Error())
		}
		_, sawA := entries["alpha"]
		_, sawB := entries["beta"]
		if !sawA || !sawB {
			return FailCheck(fmt.Sprintf("listing missing seeded entries (alpha=%v, beta=%v); got entries=%v", sawA, sawB, mapKeysStr(entries)))
		}
		// Spot-check that keys are bare (relative), per §1.4.
		for k := range entries {
			if strings.HasPrefix(k, "/") || strings.Contains(k, string(client.RemotePeerID())) {
				return FailCheck(fmt.Sprintf("listing key %q has leading / or peer-id leak", k))
			}
		}
		return PassCheck(fmt.Sprintf("listing prefix returns system/tree/listing with both seeded entries as bare keys (%d entries) (V7 §6.3 / v7.72 §9.5a CORE-TREE-LISTING-1)", len(entries)))
	})

	r.Run("core_tree_path_flex_1", func() CheckOutcome {
		// V7 §1.4 + §5.4: path validation flex bundle per v7.72 §9.5a.
		// Reject: null byte, leading slash on caller-supplied path,
		// `./` and `../` (already pinned by path_reject_dot_relative /
		// path_reject_dotdot_relative), empty segments (already pinned).
		// Accept: multi-segment + Unicode segments.
		// Compose as sub-results; overall PASS iff all sub-pins pass.
		type sub struct {
			label   string
			outcome CheckOutcome
		}
		var subs []sub

		// Reject null byte.
		nullPath := "system/validate/core-tree/path-flex/with\x00null"
		subs = append(subs, sub{"reject_null_byte", runSinglePathRejection(ctx, client, nullPath,
			"V7 §1.4", "null byte is not valid in any path segment")})

		// An absolute path whose first segment is not a peer-id. A leading
		// "/" is the normal form (§1.4) and is admitted; this one is refused
		// because "system" is not a peer-id (§5.4 validate_absolute_path).
		// Until -41-B R5 the rationale here was §9.1's stale "no leading
		// slash" row; the sub-row's name is kept so the register stays
		// comparable.
		subs = append(subs, sub{"reject_leading_slash", runSinglePathRejection(ctx, client, "/system/validate/core-tree/path-flex/bad",
			"V7 §1.4, §5.4", "an absolute path whose first segment is not a peer-id")})

		// post-0.8.3.29 D-16: C0 and DEL are refused 400 invalid_path at a
		// tree write, each beside an admitted path from just outside the
		// set — C1 (U+0085) and SPACE — that PUT→GET round-trips
		// (GUIDE-CONFORMANCE §2.4a, F165). The strict code is the ruling's:
		// runSinglePathRejection's any-4xx predates it.
		for _, pair := range []struct{ label, refused, admitted string }{
			{"d16_c0_vs_c1", "system/validate/core-tree/path-flex/a\x01b", "system/validate/core-tree/path-flex/a\u0085b"},
			{"d16_del_vs_space", "system/validate/core-tree/path-flex/a\x7fb", "system/validate/core-tree/path-flex/a b"},
		} {
			subs = append(subs, sub{pair.label + "_refused", runExactPathRejection(ctx, client, pair.refused)})
			subs = append(subs, sub{pair.label + "_admitted", runPathRoundTrip(ctx, client, pair.admitted)})
		}

		// Accept multi-segment Unicode. Use Cyrillic + Japanese segments.
		// The PUT should succeed; the GET should return byte-identical.
		unicodePath := "system/validate/core-tree/path-flex/привет/日本語/item"
		unicodeData, _ := ecf.Encode(map[string]string{"v": "unicode-path"})
		unicodeEnt, _ := entity.NewEntity("system/validate/core-tree", cbor.RawMessage(unicodeData))
		if _, err := client.TreePut(ctx, unicodePath, unicodeEnt); err != nil {
			subs = append(subs, sub{"accept_unicode_path", FailCheck("PUT under Unicode segments rejected: " + err.Error())})
		} else {
			got, _, gerr := client.TreeGet(ctx, unicodePath)
			if gerr != nil {
				subs = append(subs, sub{"accept_unicode_path", FailCheck("GET under Unicode segments failed: " + gerr.Error())})
			} else if got.ContentHash != unicodeEnt.ContentHash {
				subs = append(subs, sub{"accept_unicode_path", FailCheck("Unicode path GET returned different entity")})
			} else {
				subs = append(subs, sub{"accept_unicode_path", PassCheck("multi-segment Unicode path accepted; PUT→GET round-trips byte-identical")})
			}
			// Cleanup.
			cleanParams, cleanResource, _ := createRemoveRequest(unicodePath)
			if cleanParams.Type != "" {
				uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))
				client.SendExecute(ctx, uri, "put", cleanParams, cleanResource)
			}
		}

		// Roll up.
		var failed []string
		for _, s := range subs {
			if s.outcome.severity == Fail {
				failed = append(failed, s.label+": "+s.outcome.message)
			}
		}
		if len(failed) > 0 {
			return FailCheck(fmt.Sprintf("CORE-TREE-PATH-FLEX-1 sub-pin(s) failed: %v", failed))
		}
		return PassCheck(fmt.Sprintf("all %d sub-pins passed (V7 §1.4 + §5.4 / v7.72 §9.5a CORE-TREE-PATH-FLEX-1)", len(subs)))
	})

	// --- The params-path row (EXTENSION-TREE 4.18 §12.1
	// TREE-PARAMS-PATH-TOTAL-1; the core suite's CORE-PARAMS-PATH-TOTAL-1 until
	// core -E E5 folded at 0.8.4.11): a caller-controlled PARAMS path is a DISTINCT
	// channel from the resource target, so the dispatch resource pre-validator
	// does not cover it. A malformed extract.paths[] / merge.target_prefix that
	// reaches the location index MUST be refused (400), never crash the peer (a
	// remote DoS, d65081d) and never a 200-with-corruption. Assert against the
	// STATUS, not "MUST NOT crash" — a peer may fail soft where go's boundary is
	// total (py's caveat). ---

	r.Run("extract_malformed_path_total", func() CheckOutcome {
		uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))
		// A null byte is not valid in any path segment; extract.paths[] hands it
		// straight to the location index (a channel the resource pre-validator
		// never sees).
		params, err := types.ExtractRequestData{Paths: []string{"system/validate/tree-ops/bad\x00seg"}}.ToEntity()
		if err != nil {
			return FailCheck("build extract params: " + err.Error())
		}
		resp, _, _, err := client.SendExecuteRaw(ctx, uri, "extract", params, &types.ResourceTarget{Targets: []string{"system/validate/tree-ops/"}})
		if err != nil {
			return FailCheck("PARAMS-PATH-TOTAL FAIL: extract with a null-byte paths[] entry errored the transport (peer crash / connection reset) — a remote DoS reachable by any peer holding a normal grant (d65081d): " + err.Error())
		}
		if resp.Status == 200 {
			return FailCheck("PARAMS-PATH-TOTAL FAIL: extract with a null-byte paths[] entry returned 200 — the malformed path was acted on rather than refused")
		}
		if resp.Status == 400 {
			return PassCheck("extract with a malformed (null-byte) paths[] entry → 400 (the params-path boundary is total; no crash, no corruption)")
		}
		return WarnCheck(fmt.Sprintf("extract malformed paths[] returned status %d (want 400; not a crash/200, so no DoS, but not the mandated code)", resp.Status))
	})

	r.Run("merge_malformed_target_prefix_total", func() CheckOutcome {
		uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))
		// A REAL source snapshot so the malformed target_prefix — not a missing
		// source — is what is under test.
		_, srcSnapEntity, err := client.TreeSnapshot(ctx, "system/validate/tree-ops/")
		if err != nil {
			return FailCheck("snapshot source for merge: " + err.Error())
		}
		t := true
		mergeReq := types.MergeRequestData{
			Source:       srcSnapEntity.ContentHash,
			Strategy:     "prefer_source",
			DryRun:       &t,
			TargetPrefix: "bad\x00prefix",
		}
		params, err := mergeReq.ToEntity()
		if err != nil {
			return FailCheck("build merge params: " + err.Error())
		}
		extras := map[hash.Hash]entity.Entity{srcSnapEntity.ContentHash: srcSnapEntity}
		env, _, err := client.SendExecuteWithIncluded(ctx, uri, "merge", params, nil, extras)
		if err != nil {
			return FailCheck("PARAMS-PATH-TOTAL FAIL: merge with a null-byte target_prefix errored the transport (peer crash / connection reset) — a remote DoS (d65081d): " + err.Error())
		}
		respData, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err != nil {
			return FailCheck("decode merge response: " + err.Error())
		}
		if respData.Status == 200 {
			return FailCheck("PARAMS-PATH-TOTAL FAIL: merge with a null-byte target_prefix returned 200 — the malformed prefix was applied rather than refused")
		}
		if respData.Status == 400 {
			return PassCheck("merge with a malformed (null-byte) target_prefix → 400 (the params-path boundary is total; no crash, no corruption)")
		}
		return WarnCheck(fmt.Sprintf("merge malformed target_prefix returned status %d (want 400; not a crash/200, so no DoS, but not the mandated code)", respData.Status))
	})

	// --- Cleanup ---

	r.Run("cleanup", func() CheckOutcome {
		params, resource, err := createRemoveRequest("system/validate/tree-ops/test-1")
		if err != nil {
			return WarnCheck("failed to create remove request: " + err.Error())
		}

		uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))
		env, _, err := client.SendExecute(ctx, uri, "put", params, resource)
		if err != nil {
			return WarnCheck("failed to remove test entity: " + err.Error())
		}

		respData, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err == nil && respData.Status == 200 {
			return PassCheck("removed test entity system/validate/tree-ops/test-1")
		}
		return WarnCheck("failed to remove test entity (non-critical)")
	})

	// REVISION 3.17 DRAFT 3 H-5: TREE-ROOT-KEY-ABSOLUTE and the tracking-config
	// half of TREE-PREFIX-SLASH (revision_kept_version.go).
	addTrackedRootKeyRows(ctx, client, r)

	results := r.Results()

	// The EXTENSION-TREE Appendix A (v4.4) put error-code rows. `put` is a CORE
	// §6.3 op, so these stay scored under --profile core (their names do not
	// match the §9-op skip prefixes below). Added to close the coverage gap
	// core-rust flagged: tree_operations was green about the put error rows it
	// never drove. See tree_put_error_codes.go.
	results = append(results, runTreePutErrorCodes(ctx, client)...)

	// Core -41-A Z-a to Z-d: the zero hash has one spelling and a present
	// expected_hash is always a condition (tree_put_zero_hash.go). Draft rows.
	results = append(results, runTreePutZeroHash(ctx, client)...)
	results = append(results, runTreePutResult(ctx, client)...)
	results = append(results, runTreeGetZ6(ctx, client)...)

	// TK-1..TK-4: a trie key is routed, ordered and filtered by its bytes
	// as bound (tree_trie_keys.go). snapshot_*: skipped under --profile core.
	results = append(results, runTreeTrieKeys(ctx, client)...)

	// K-27a-2: P-6, non-canonical ECF at a write, PATH-TOTAL and
	// CORE-RESOURCE-EFFECTIVE-1 through core put/get, so the core profile
	// gates them (tree_core_rules.go).
	results = append(results, runTreeCoreRules(ctx, client)...)

	// V7 v7.72 §9.0 / §9.5a / §3720 carve-out: EXTENSION-TREE §9 ops
	// (snapshot, diff, extract, merge, roundtrip, tracked/tracking) are
	// out-of-scope under --profile core. A true core peer correctly
	// returns 501 there. Convert to profile-keyed SKIPs so the FAIL gate
	// at result.go:170 ignores them. Op-name prefix filter — NOT spec-ref
	// prefix — because put_entity / get_entity / listing_* are labeled
	// EXTENSION-TREE S1/S2 but are core operations and must remain scored.
	// Surfaced by keystone C# core peer (F22).
	if client.Profile() == ProfileCore {
		for i := range results {
			n := results[i].Name
			if strings.HasPrefix(n, "snapshot_") ||
				strings.HasPrefix(n, "diff_") ||
				strings.HasPrefix(n, "extract_") ||
				strings.HasPrefix(n, "merge_") ||
				strings.HasPrefix(n, "roundtrip_") ||
				strings.HasPrefix(n, "tracked_") ||
				strings.HasPrefix(n, "tracking_") {
				results[i].Severity = Skip
				results[i].Message = "V7 v7.72 §9.0 carve-out: EXTENSION-TREE §9 op skipped under --profile core (V7 §9.5a / §3720) — " + results[i].Message
			}
		}
	}

	return results
}

// runSinglePathRejection tests that a peer rejects a single malformed path.
func runSinglePathRejection(ctx context.Context, client *PeerClient, path, spec, why string) CheckOutcome {
	peerID := string(client.RemotePeerID())
	uri := fmt.Sprintf("entity://%s/system/tree", peerID)

	testData, _ := ecf.Encode(map[string]string{"label": "reject-test"})
	testEntity, _ := entity.NewEntity("system/validate/reject-test", cbor.RawMessage(testData))

	putReq := types.PutRequestData{}
	raw, _ := ecf.Encode(testEntity)
	putReq.Entity = cbor.RawMessage(raw)
	params, _ := putReq.ToEntity()
	resource := &types.ResourceTarget{Targets: []string{path}}

	resp, _, _, err := client.SendExecuteRaw(ctx, uri, "put", params, resource)
	if err != nil {
		return PassCheck(fmt.Sprintf("rejected %q (error: %v) — %s", path, err, why))
	}

	if resp.Status >= 400 {
		return PassCheck(fmt.Sprintf("rejected %q with status %d — %s", path, resp.Status, why))
	} else if resp.Status == 200 {
		// The put succeeded — this is wrong. Try to clean up.
		cleanParams, cleanResource, _ := createRemoveRequest(path)
		if cleanParams.Type != "" {
			client.SendExecute(ctx, uri, "put", cleanParams, cleanResource)
		}
		return FailCheck(fmt.Sprintf("accepted %q with status %d — should reject: %s", path, resp.Status, why))
	}
	// Non-200, non-4xx status — ambiguous but not a success.
	return PassCheck(fmt.Sprintf("did not accept %q (status %d) — %s", path, resp.Status, why))
}

// runExactPathRejection is a tree:put at path that must be refused
// 400 invalid_path (post-0.8.3.29 D-16: one code, at admission and at a tree
// write).
func runExactPathRejection(ctx context.Context, client *PeerClient, path string) CheckOutcome {
	uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))
	data, _ := ecf.Encode(map[string]string{"label": "reject-test"})
	ent, _ := entity.NewEntity("system/validate/reject-test", cbor.RawMessage(data))
	raw, _ := ecf.Encode(ent)
	params, _ := types.PutRequestData{Entity: cbor.RawMessage(raw)}.ToEntity()
	_, respEnv, _, err := client.SendExecuteRaw(ctx, uri, "put", params, &types.ResourceTarget{Targets: []string{path}})
	if err != nil {
		return FailCheck(fmt.Sprintf("put %q: %v", path, err))
	}
	st, code, _, _ := extractStatusAndCode(respEnv)
	if st == 200 {
		if cp, cr, _ := createRemoveRequest(path); cp.Type != "" {
			client.SendExecute(ctx, uri, "put", cp, cr)
		}
	}
	if st != 400 || code != "invalid_path" {
		return FailCheck(fmt.Sprintf("put %q answered %d/%q, want 400 invalid_path (§1.4, post-0.8.3.29 D-16)", path, st, code))
	}
	return PassCheck(fmt.Sprintf("put %q: 400 invalid_path", path))
}

// runPathRoundTrip is a tree:put at path that must be admitted and read back
// byte-identical, then removed.
func runPathRoundTrip(ctx context.Context, client *PeerClient, path string) CheckOutcome {
	data, _ := ecf.Encode(map[string]string{"v": "admitted-path"})
	ent, _ := entity.NewEntity("system/validate/core-tree", cbor.RawMessage(data))
	if _, err := client.TreePut(ctx, path, ent); err != nil {
		return FailCheck(fmt.Sprintf("put %q refused: %v — not in §1.4's refused set (post-0.8.3.29 D-16)", path, err))
	}
	defer func() {
		if cp, cr, _ := createRemoveRequest(path); cp.Type != "" {
			client.SendExecute(ctx, fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID())), "put", cp, cr)
		}
	}()
	got, _, err := client.TreeGet(ctx, path)
	if err != nil {
		return FailCheck(fmt.Sprintf("get %q after put: %v", path, err))
	}
	if got.ContentHash != ent.ContentHash {
		return FailCheck(fmt.Sprintf("get %q returned a different entity", path))
	}
	return PassCheck(fmt.Sprintf("put %q → get round-trips", path))
}

// createRemoveRequest creates a PUT request with no entity (removes binding).
func createRemoveRequest(path string) (entity.Entity, *types.ResourceTarget, error) {
	putReq := types.PutRequestData{}
	reqEntity, err := putReq.ToEntity()
	if err != nil {
		return entity.Entity{}, nil, err
	}
	return reqEntity, &types.ResourceTarget{Targets: []string{path}}, nil
}

// extractListingHash extracts the content hash from a listing entry value.
// Listing entries are maps with "hash" (byte string or nil) and "has_children" fields.
func extractListingHash(val interface{}) hash.Hash {
	m, ok := val.(map[interface{}]interface{})
	if !ok {
		return hash.Hash{}
	}
	h, ok := m["hash"]
	if !ok || h == nil {
		return hash.Hash{}
	}
	bs, ok := h.([]byte)
	if !ok {
		return hash.Hash{}
	}
	parsed, err := hash.FromBytes(bs)
	if err != nil {
		return hash.Hash{}
	}
	return parsed
}

// mapKeys returns the keys of a map[string]hash.Hash as a slice.
func mapKeys(m map[string]hash.Hash) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// mapKeysStr returns the keys of a map as a string slice — used by path validation.
func mapKeysStr(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// treeNodesOfExtract extracts prefix and returns the trie node entities its
// envelope carries, or nil when the extract fails or its trie is not the one
// rooted at wantRoot (a diff that carries the wrong trie proves nothing).
func treeNodesOfExtract(ctx context.Context, client *PeerClient, prefix string, wantRoot hash.Hash) map[hash.Hash]entity.Entity {
	resultEntity, err := client.TreeExtract(ctx, prefix)
	if err != nil {
		return nil
	}
	var env entity.Envelope
	if err := ecf.Decode(resultEntity.Data, &env); err != nil {
		return nil
	}
	snap, err := types.SnapshotDataFromEntity(env.Root)
	if err != nil || snap.Root != wantRoot {
		return nil
	}
	nodes := make(map[hash.Hash]entity.Entity)
	for h, e := range env.Included {
		if e.Type == types.TypeTreeSnapshotNode {
			nodes[h] = e
		}
	}
	return nodes
}

// emptyTrieCarriage is the empty trie's one node and a snapshot naming it,
// for a diff baseline the caller supplies rather than names by hash.
func emptyTrieCarriage() (entity.Entity, map[hash.Hash]entity.Entity, error) {
	scratch := store.NewMemoryContentStore()
	root, err := tree.BuildTrie(scratch, nil)
	if err != nil {
		return entity.Entity{}, nil, err
	}
	node, ok := scratch.Get(root)
	if !ok {
		return entity.Entity{}, nil, fmt.Errorf("empty trie node not built")
	}
	snap, err := types.SnapshotData{Root: root}.ToEntity()
	if err != nil {
		return entity.Entity{}, nil, err
	}
	return snap, map[hash.Hash]entity.Entity{root: node, snap.ContentHash: snap}, nil
}

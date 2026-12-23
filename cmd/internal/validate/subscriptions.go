package validate

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

const catSubscriptions = "subscriptions"

// rowNotificationDeletedNoHash drives §2.2's notification in the deletion
// state: hash absent, previous_hash the removed binding.
const rowNotificationDeletedNoHash = "notification_deleted_carries_no_hash"

// matchesPattern checks whether actual matches expected, allowing for qualified
// forms. A peer may return a bare pattern ("data/*"), a qualified pattern
// ("{peerID}/data/*"), or a full entity URI ("entity://{peerID}/data/*") — all
// are valid representations of the same subscription scope.
const rowG7cSubscribe = "subscription_subscribe_uncarried_parent_403_whatever_the_store_holds"

func matchesPattern(actual, expected, remotePeerID string) bool {
	if actual == expected {
		return true
	}
	qualified := "/" + remotePeerID + "/" + expected
	if actual == qualified {
		return true
	}
	fullURI := "entity://" + remotePeerID + "/" + expected
	return actual == fullURI
}

// expectedDisclosure is the level a subscription by client on pattern is
// owed (A-67 DRAFT 3 Amendment 1 §13.1; two levels since Amendment 2 §14.1,
// G-20d-3): `hashes` when the client's connection capability covers tree:get
// over the pattern, `event` otherwise. No tree:list exists to widen it. The
// capability's granter is the peer under test, which minted it. A capability
// that does not decode expects the narrowest level.
func expectedDisclosure(client *PeerClient, pattern string) string {
	capData, err := types.CapabilityTokenDataFromEntity(client.CapEntity())
	if err != nil {
		return types.SubscriptionDisclosureEvent
	}
	remote := client.RemotePeerID()
	abs := "/" + string(remote) + "/" + pattern
	if capability.CheckPathPermission("get", abs, capData, "system/tree", remote, remote) {
		return types.SubscriptionDisclosureHashes
	}
	return types.SubscriptionDisclosureEvent
}

// runSubscriptions validates the subscription extension (subscribe, unsubscribe,
// notification delivery via inbox handler). This is "Layer 1" validation —
// same-peer delivery where the inbox handler stores notifications locally.
func runSubscriptions(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catSubscriptions)

	// --- Declare all checks ---

	// Step 1: Handler manifests
	r.Declare("subscription_handler_present", "SUBSCRIPTION §3")
	r.Declare("inbox_handler_present", "INBOX §2")

	// Step 2: Subscribe
	r.Declare("subscribe_returns_200", "SUBSCRIPTION §3")
	r.Declare("subscribe_result_has_subscription_id", "SUBSCRIPTION §3")
	r.Declare("subscribe_result_has_pattern", "SUBSCRIPTION §3")
	r.Declare("subscribe_result_has_events", "SUBSCRIPTION §3")

	// Step 3: Subscription entity stored
	r.Declare("subscription_entity_stored", "SUBSCRIPTION §4")
	r.Declare("subscription_entity_type", "SUBSCRIPTION §4")
	r.Declare("subscription_entity_fields", "SUBSCRIPTION §4")

	// Step 4: Notification delivery
	r.Declare("notification_delivered", "SUBSCRIPTION §5")
	r.Declare("notification_listing_roundtrip", "SUBSCRIPTION §5")
	r.Declare("notification_entity_type", "SUBSCRIPTION §5")
	r.Declare("notification_fields_subscription_id", "SUBSCRIPTION §5")
	r.Declare("notification_fields_event", "SUBSCRIPTION §5")
	r.Declare("notification_fields_uri", "SUBSCRIPTION §5")
	r.Declare("notification_fields_hash", "SUBSCRIPTION §5")

	// Step 4b: Notification URI format
	r.Declare("notification_uri_bare_path", "INBOX v5.4 §2.2 (M1)")
	// The only notification the rows above read is a creation's, so §2.2's
	// "absent on delete" was driven in no state at all, and the mirror
	// recipe's removal (a put with the entity absent, §2.2) turns a present
	// hash into an entity it cannot decode: the deletion never lands.
	r.Declare(rowNotificationDeletedNoHash, "EXTENSION-SUBSCRIPTION §2.2 — system/subscription/notification: hash is absent on delete, previous_hash names the removed binding; the mirror recipe's removed events: notification.hash absent ⇒ a tree:put with the entity absent, under expected_hash = previous_hash")

	// Step 5: Unsubscribe
	r.Declare("unsubscribe_returns_200", "SUBSCRIPTION §6")
	r.Declare("unsubscribe_removes_entity", "SUBSCRIPTION §6")

	// Step 6: Error cases
	r.Declare("subscribe_missing_deliver_token", "SUBSCRIPTION §3")
	r.Declare("subscribe_missing_resource", "SUBSCRIPTION §3")

	// Step 7: Cleanup
	r.Declare("cleanup", "harness teardown (not a spec vector) — removes the test entity under system/validate/sub-test/ and drains notification entries at the deliver URI prefix so a re-run starts clean")

	// Step 8: Max events enforcement
	r.Declare("max_events_subscribe", "SUBSCRIPTION §7")
	r.Declare("max_events_enforced", "SUBSCRIPTION §7")
	r.Declare("max_events_auto_terminated", "SUBSCRIPTION §7")

	// Step 9: Subscription renewal
	r.Declare("renewal_first_subscribe", "SUBSCRIPTION §8")
	r.Declare("renewal_second_subscribe", "SUBSCRIPTION §8")
	r.Declare("renewal_same_id", "SUBSCRIPTION §8")
	r.Declare("renewal_no_duplicate", "SUBSCRIPTION §8")

	// Step 10: Qualified delivery URI
	r.Declare("qualified_uri_token", "SUBSCRIPTION §4")
	r.Declare("qualified_uri_subscribe", "SUBSCRIPTION §4")

	// SB1 — re-cited 2026-08-13 to the LANDED sections (arch
	// ROUTING-2026-08-13-f §2, read at arch `7a71dea`). Was
	// PROPOSAL-COHERENT-CAPABILITY-AUTHORITY §5.1, now in the legacy tree's
	// `proposals/implemented/`.
	//
	// §11.1 is cited at v3.18 or later ONLY. At v3.17 and earlier its prose
	// summarised the check as "chain root against author" — the reading V7
	// §5.5 does not require and arch corrected at `7a71dea`. The pseudocode at
	// §3.1 step 2a ("appears as granter anywhere in the chain") was always
	// right and is the operative citation.
	r.Declare("sb1_subscribe_adversary_rejected", "EXTENSION-SUBSCRIPTION §3.1 step 2a + §1.1 + §11.1 (v3.18+), deliver-token DRAFT 2 §2: a foreign identity's own root is refused by provenance first, 403 deliver_token_insufficient")
	r.Declare(rowG7cSubscribe, "ENTITY-CORE-PROTOCOL §5.5, EXTENSION-SUBSCRIPTION §3.1 step 2 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 7 G7 and PROPOSAL-THE-PUBLISHER-CHECKS-THAT-THE-INBOX-S-PEER-MINTED-THE-DELIVER-TOKEN-AND-THE-INBOX-DECIDES-WHAT-IT-COVERS Amendment 4 — G7-c at subscribe: a deliver_token carried, granted by another identity, whose parent P the request does not carry is 403 deliver_token_insufficient whether or not the responder holds a chain under P: provenance reads what the request carries and runs before the creator-authority check")
	// deliver-token DRAFT 2 Amendment 1 (subscription_arrival.go).
	r.Declare(rowDT2TargetFrame, "EXTENSION-SUBSCRIPTION §1.2, ENTITY-CORE-PROTOCOL §5.5a — deliver-token DRAFT 2, the first amendment, row 2: the control: a token rooted at the target, its resource naming the inbox in the target's frame (/{target}/system/inbox/…) and deliver_to the bare path, is accepted at subscribe and delivered. A subscribe-time check comparing resources as written refuses it")
	r.Declare(rowDT2SubscriberOwn, "EXTENSION-SUBSCRIPTION §1.2 + §4.7, ENTITY-CORE-PROTOCOL §5.5a — deliver-token DRAFT 2, the first amendment, row 1: the subscriber's own leaf names the inbox peer-relative, which in its granter's frame is the subscriber's inbox: accepted at subscribe, refused on arrival at the target's same-named inbox, a lost marker bound")
	r.Declare(rowDT2LeafFrame, "EXTENSION-SUBSCRIPTION §1.2 + §4.7, ENTITY-CORE-PROTOCOL §5.5a — deliver-token DRAFT 2, the first amendment, row 3: a root the target grants over /{subscriber}/system/inbox/*, a leaf naming bare system/inbox/* (the same set in the subscriber's frame), deliver_to the target's own inbox: accepted at subscribe, refused on arrival, a lost marker bound")
	r.Declare(rowDT2SB1Reached, "EXTENSION-SUBSCRIPTION §3.1 step 2a + §1.1 — SB1 past provenance: a deliver_token the target minted for another principal (a leaf of its root to X, granted to the target) is refused when the validator, a granter nowhere in its chain, presents it: 403 embedded_cap_unauthorized. The control, X presenting the same token, is accepted; if it is not the row SKIPs")
	r.Declare(rowSubDeliveryLiveness, "EXTENSION-SUBSCRIPTION §4.7, §5.4 with PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ DRAFT 3 Amendment 1 §13.1, Amendment 2 §14.1 — the stored subscriber capability is checked live at each delivery: a subscription under C1 (delegated by the validator to itself) with a deliver token from C1's parent is delivered one edit (control), then C1 is revoked at the target, and the next edit is not delivered and the lost marker naming the subscription carries capability_revoked")

	// EXTENSION-SUBSCRIPTION v3.14 include_payload diagnostic checks.
	// These pinpoint feature presence/absence as Rust + Python land
	// the convergent-mirror recipe; the end-to-end gate lives in the
	// convergent_mirror multi-peer category.
	r.Declare("include_payload_field_persisted", "SUBSCRIPTION §2.1 v3.14")
	r.Declare("include_payload_unauthorized", "SUBSCRIPTION §2.3 v3.13")
	r.Declare("include_payload_overlapping_exclude", "SUBSCRIPTION §2.3 / V7 §6.3 (pattern-subject exclude)")
	r.Declare(rowPeerWildcardExcludeSubscribe, pwxDeclaration)

	// The events-vocabulary delivery filter (§4 `if event_type in
	// subscription.data.events` + §11 vocabulary created/updated/deleted): a
	// subscription requesting only `created` MUST NOT be delivered `updated`
	// events. Every OTHER delivery check here subscribes to the full default
	// vocabulary, so a wrapper that forwards the wrong events list (or ignores the
	// filter entirely) is unreachable by them.
	r.Declare("events_vocabulary_filter", "SUBSCRIPTION §4 delivery filter (event_type ∈ subscription.events) + §11 event vocabulary")

	// --- Step 1: Handler manifests ---

	r.Run("subscription_handler_present", func() CheckOutcome {
		return optionalManifestPresent(ctx, client, r, "system/handler/system/subscription", "subscription")
	})

	r.Run("inbox_handler_present", func() CheckOutcome {
		return optionalManifestPresent(ctx, client, r, "system/handler/system/inbox", "inbox")
	})

	// S1: every behavioral check below exercises the subscription/inbox
	// handlers; if either is absent (an optional extension a conformant peer
	// need not ship), SKIP the section rather than FAIL each root.
	r.Gate("subscription_handler_present", "inbox_handler_present")

	// --- Step 2: Subscribe to a test path pattern ---

	inboxURI := "system/inbox/validate-sub-test"
	inboxOp := "receive"
	pattern := "system/validate/sub-test/*"

	r.Run("subscribe_returns_200", func() CheckOutcome {
		tokenEntity, tokenSigEntity, err := client.CreateDeliveryToken(inboxURI, inboxOp)
		if err != nil {
			return FailCheck("failed to create delivery token: " + err.Error())
		}
		r.Store("token_entity", tokenEntity)
		r.Store("token_sig_entity", tokenSigEntity)

		subID, env, _, err := client.Subscribe(ctx, pattern, inboxURI, inboxOp, tokenEntity, tokenSigEntity, []string{"created", "updated", "deleted"}, nil)
		if err != nil {
			// Try to extract status from the error or envelope.
			respData, decErr := types.ExecuteResponseDataFromEntity(env.Root)
			if decErr == nil && respData.Status != 200 {
				return FailCheck(fmt.Sprintf("subscribe returned status %d (expected 200)", respData.Status))
			}
			return FailCheck("subscribe failed: " + err.Error())
		}
		r.Store("sub_id", subID)
		r.Store("sub_env", env)
		return PassCheck("subscribe returned status 200")
	})

	r.Run("subscribe_result_has_subscription_id", func() CheckOutcome {
		if out, ok := r.Require("subscribe_returns_200"); !ok {
			return out
		}
		subID := r.Load("sub_id").(string)
		if subID != "" {
			return PassCheck(fmt.Sprintf("subscription_id: %s", subID))
		}
		return FailCheck("subscribe result missing subscription_id")
	})

	r.Run("subscribe_result_has_pattern", func() CheckOutcome {
		if out, ok := r.Require("subscribe_result_has_subscription_id"); !ok {
			return out
		}
		env := r.Load("sub_env").(entity.Envelope)
		respData, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err != nil {
			return FailCheck("failed to decode subscribe response: " + err.Error())
		}
		var resultEntity entity.Entity
		if err := ecf.Decode(respData.Result, &resultEntity); err != nil {
			return FailCheck("failed to decode subscribe result entity: " + err.Error())
		}
		subData, err := types.SubscriptionDataFromEntity(resultEntity)
		if err != nil {
			return FailCheck("failed to decode subscription data: " + err.Error())
		}
		r.Store("sub_data", subData)
		if matchesPattern(subData.Pattern, pattern, string(client.RemotePeerID())) {
			return PassCheck(fmt.Sprintf("pattern: %s", subData.Pattern))
		}
		return FailCheck(fmt.Sprintf("pattern=%q (expected %q or qualified form)", subData.Pattern, pattern))
	})

	r.Run("subscribe_result_has_events", func() CheckOutcome {
		if out, ok := r.Require("subscribe_result_has_pattern"); !ok {
			return out
		}
		subData := r.Load("sub_data").(types.SubscriptionData)
		if len(subData.Events) > 0 {
			return PassCheck(fmt.Sprintf("events: %v", subData.Events))
		}
		return FailCheck("subscribe result has no events")
	})

	// --- Step 3: Subscription entity stored ---

	r.Run("subscription_entity_stored", func() CheckOutcome {
		if out, ok := r.Require("subscribe_result_has_subscription_id"); !ok {
			return out
		}
		subID := r.Load("sub_id").(string)
		subPath := fmt.Sprintf("system/subscription/%s", subID)
		ent, _, err := client.TreeGet(ctx, subPath)
		if err != nil {
			return FailCheck(fmt.Sprintf("failed to get subscription entity at %s: %v", subPath, err))
		}
		r.Store("sub_entity", ent)
		return PassCheck(fmt.Sprintf("subscription entity stored at %s", subPath))
	})

	r.Run("subscription_entity_type", func() CheckOutcome {
		if out, ok := r.Require("subscription_entity_stored"); !ok {
			return out
		}
		ent := r.Load("sub_entity").(entity.Entity)
		if ent.Type == types.TypeSubscription {
			return PassCheck("subscription entity type is system/subscription")
		}
		return FailCheck(fmt.Sprintf("subscription entity type is %q (expected %q)", ent.Type, types.TypeSubscription))
	})

	r.Run("subscription_entity_fields", func() CheckOutcome {
		if out, ok := r.Require("subscription_entity_stored"); !ok {
			return out
		}
		ent := r.Load("sub_entity").(entity.Entity)
		subID := r.Load("sub_id").(string)
		subData, err := types.SubscriptionDataFromEntity(ent)
		if err != nil {
			return FailCheck("failed to decode subscription entity: " + err.Error())
		}

		var fieldIssues []string
		if subData.SubscriptionID != subID {
			fieldIssues = append(fieldIssues, fmt.Sprintf("subscription_id=%q (expected %q)", subData.SubscriptionID, subID))
		}
		if !matchesPattern(subData.Pattern, pattern, string(client.RemotePeerID())) {
			fieldIssues = append(fieldIssues, fmt.Sprintf("pattern=%q (expected %q or qualified form)", subData.Pattern, pattern))
		}
		if subData.DeliverURI != inboxURI {
			fieldIssues = append(fieldIssues, fmt.Sprintf("deliver_uri=%q (expected %q)", subData.DeliverURI, inboxURI))
		}
		if len(subData.Events) == 0 {
			fieldIssues = append(fieldIssues, "events is empty")
		}
		if subData.SubscriberIdentity.IsZero() {
			fieldIssues = append(fieldIssues, "subscriber_identity is zero")
		}
		if subData.DeliverToken.IsZero() {
			fieldIssues = append(fieldIssues, "deliver_token is zero")
		}
		if subData.CreatedAt == 0 {
			fieldIssues = append(fieldIssues, "created_at is zero")
		}

		if len(fieldIssues) == 0 {
			return PassCheck(fmt.Sprintf("all fields valid (events=%v, deliver_uri=%s)", subData.Events, subData.DeliverURI))
		}
		return FailCheck(fmt.Sprintf("field issues: %v", fieldIssues))
	})

	// --- Step 4: Notification delivery ---

	r.Run("notification_delivered", func() CheckOutcome {
		if out, ok := r.Require("subscribe_result_has_subscription_id"); !ok {
			return out
		}

		// PUT a test entity at a path matching the subscription pattern.
		testData, _ := ecf.Encode(map[string]interface{}{
			"label": "subscription-validation-test",
			"seq":   1,
		})
		testEntity, err := entity.NewEntity("system/validate/sub-test-data", cbor.RawMessage(testData))
		if err != nil {
			return FailCheck("failed to create test entity: " + err.Error())
		}

		testPath := "system/validate/sub-test/entity-1"
		_, err = client.TreePut(ctx, testPath, testEntity)
		if err != nil {
			return FailCheck("failed to put test entity: " + err.Error())
		}
		r.Store("test_entity", testEntity)
		r.Store("test_path", testPath)

		// Poll for notification delivery at inbox storage path.
		notifPrefix := inboxURI + "/"

		var notifEntries map[string]interface{}
		var pollErr error
		for attempt := 0; attempt < 10; attempt++ {
			time.Sleep(200 * time.Millisecond)
			notifEntries, _, pollErr = client.TreeListing(ctx, notifPrefix)
			if pollErr == nil && len(notifEntries) > 0 {
				break
			}
		}

		if pollErr != nil || len(notifEntries) == 0 {
			msg := "no notification delivered after 2s polling"
			if pollErr != nil {
				msg = fmt.Sprintf("notification poll failed: %v", pollErr)
			}
			return FailCheck(msg)
		}

		r.Store("notif_entries", notifEntries)
		r.Store("notif_prefix", notifPrefix)
		return PassCheck(fmt.Sprintf("notification delivered (%d entries at %s)", len(notifEntries), notifPrefix))
	})

	r.Run("notification_listing_roundtrip", func() CheckOutcome {
		if out, ok := r.Require("notification_delivered"); !ok {
			return out
		}
		notifEntries := r.Load("notif_entries").(map[string]interface{})
		notifPrefix := r.Load("notif_prefix").(string)

		// Verify ALL listed notification entries are individually fetchable.
		fetchFailed := 0
		for key := range notifEntries {
			entryHash := extractListingHash(notifEntries[key])
			if entryHash.IsZero() {
				continue
			}
			p := notifPrefix + key
			ent, _, err := client.TreeGet(ctx, p)
			if err != nil {
				fetchFailed++
				return FailCheck(fmt.Sprintf("listed notification %q not fetchable: %v", p, err))
			} else if ent.ContentHash != entryHash {
				fetchFailed++
				return FailCheck(fmt.Sprintf("notification %q hash mismatch: listing=%s get=%s", p, entryHash, ent.ContentHash))
			}
		}
		return PassCheck(fmt.Sprintf("all %d listed notifications individually fetchable", len(notifEntries)))
	})

	r.Run("notification_entity_type", func() CheckOutcome {
		if out, ok := r.Require("notification_delivered"); !ok {
			return out
		}
		notifEntries := r.Load("notif_entries").(map[string]interface{})
		notifPrefix := r.Load("notif_prefix").(string)

		// Read the first notification entity to validate its contents.
		var notifPath string
		for key := range notifEntries {
			notifPath = notifPrefix + key
			break
		}

		notifEnt, _, err := client.TreeGet(ctx, notifPath)
		if err != nil {
			return WarnCheck("failed to fetch notification entity: " + err.Error())
		}

		r.Store("notif_entity", notifEnt)
		r.Store("notif_path", notifPath)
		if notifEnt.Type == types.TypeSubscriptionNotification {
			return PassCheck("notification entity type is system/subscription/notification")
		}
		return FailCheck(fmt.Sprintf("notification entity type is %q (expected %q)", notifEnt.Type, types.TypeSubscriptionNotification))
	})

	r.Run("notification_fields_subscription_id", func() CheckOutcome {
		if out, ok := r.Require("notification_entity_type"); !ok {
			return out
		}
		notifEnt := r.Load("notif_entity").(entity.Entity)
		subID := r.Load("sub_id").(string)

		notifData, err := types.SubscriptionNotificationDataFromEntity(notifEnt)
		if err != nil {
			return FailCheck("failed to decode notification data: " + err.Error())
		}
		r.Store("notif_data", notifData)

		if notifData.SubscriptionID == subID {
			return PassCheck("notification subscription_id matches")
		}
		return FailCheck(fmt.Sprintf("notification subscription_id=%q (expected %q)", notifData.SubscriptionID, subID))
	})

	r.Run("notification_fields_event", func() CheckOutcome {
		if out, ok := r.Require("notification_fields_subscription_id"); !ok {
			return out
		}
		notifData := r.Load("notif_data").(types.SubscriptionNotificationData)
		if notifData.Event == "created" {
			return PassCheck("notification event is 'created'")
		}
		return FailCheck(fmt.Sprintf("notification event=%q (expected 'created')", notifData.Event))
	})

	// A notification carries the uri and the hashes only to a subscriber that
	// may get the pattern (A-67 DRAFT 3 Amendment 1 §13.1; Amendment 2 §14.1,
	// G-20d-3: no uri-only level). What to expect follows from this client's
	// own capability, never from an assumption that every subscriber reads.
	disclosure := expectedDisclosure(client, pattern)

	r.Run("notification_fields_uri", func() CheckOutcome {
		if out, ok := r.Require("notification_fields_subscription_id"); !ok {
			return out
		}
		notifData := r.Load("notif_data").(types.SubscriptionNotificationData)
		testPath := r.Load("test_path").(string)
		if disclosure == types.SubscriptionDisclosureEvent {
			if notifData.URI == "" {
				return PassCheck("no uri carried: this client may not get " + pattern)
			}
			return FailCheck(fmt.Sprintf("notification URI=%q carried to a subscriber that may not get %s", notifData.URI, pattern))
		}
		if matchesPattern(notifData.URI, testPath, string(client.RemotePeerID())) {
			return PassCheck(fmt.Sprintf("notification URI: %s", notifData.URI))
		}
		return FailCheck(fmt.Sprintf("notification URI=%q (expected %q or qualified form)", notifData.URI, testPath))
	})

	r.Run("notification_fields_hash", func() CheckOutcome {
		if out, ok := r.Require("notification_fields_subscription_id"); !ok {
			return out
		}
		notifData := r.Load("notif_data").(types.SubscriptionNotificationData)
		testEntity := r.Load("test_entity").(entity.Entity)
		if disclosure != types.SubscriptionDisclosureHashes {
			if notifData.Hash.IsZero() && notifData.PreviousHash.IsZero() {
				return PassCheck("no hash carried: this client may not get " + pattern)
			}
			return FailCheck(fmt.Sprintf("notification hash=%s previous_hash=%s carried to a subscriber that may not get %s", notifData.Hash, notifData.PreviousHash, pattern))
		}
		if notifData.Hash == testEntity.ContentHash {
			return PassCheck("notification hash matches PUT entity hash")
		}
		return FailCheck(fmt.Sprintf("notification hash=%s (expected %s)", notifData.Hash, testEntity.ContentHash))
	})

	// --- Step 4b: Notification URI format ---

	r.Run("notification_uri_bare_path", func() CheckOutcome {
		if out, ok := r.Require("notification_fields_subscription_id"); !ok {
			return out
		}
		notifData := r.Load("notif_data").(types.SubscriptionNotificationData)
		if notifData.URI == "" && disclosure == types.SubscriptionDisclosureEvent {
			return PassCheck("no uri carried, so none to judge")
		}
		if strings.HasPrefix(notifData.URI, "entity://") {
			return FailCheck(fmt.Sprintf("notification URI starts with entity:// (%q) — INBOX v5.4 §2.2 (M1) requires bare tree path", notifData.URI))
		}
		return PassCheck(fmt.Sprintf("notification URI is bare tree path: %s", notifData.URI))
	})

	// --- Step 4c: a deletion's notification ---

	r.Run(rowNotificationDeletedNoHash, func() CheckOutcome {
		if out, ok := r.Require("notification_fields_subscription_id"); !ok {
			return out
		}
		testPath := r.Load("test_path").(string)
		testEntity := r.Load("test_entity").(entity.Entity)
		notifPrefix := r.Load("notif_prefix").(string)
		before, _, err := client.TreeListing(ctx, notifPrefix)
		if err != nil {
			return FailCheck("list the inbox before the deletion: " + err.Error())
		}
		if st, err := client.TreeRemove(ctx, testPath); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("remove %s answered %d (%v)", testPath, st, err))
		}
		// The deletion's notification is the entry the inbox did not hold
		// before it, and whose event is deleted.
		var raw map[string]cbor.RawMessage
		var event string
		for attempt := 0; attempt < 10 && event != "deleted"; attempt++ {
			time.Sleep(200 * time.Millisecond)
			after, _, err := client.TreeListing(ctx, notifPrefix)
			if err != nil {
				continue
			}
			for key := range after {
				if _, old := before[key]; old {
					continue
				}
				ent, _, err := client.TreeGet(ctx, notifPrefix+key)
				if err != nil || ent.Type != types.TypeSubscriptionNotification {
					continue
				}
				m := map[string]cbor.RawMessage{}
				if ecf.Decode(ent.Data, &m) != nil {
					continue
				}
				var ev string
				if ecf.Decode(m["event"], &ev) == nil && ev == "deleted" {
					raw, event = m, ev
					break
				}
			}
		}
		if event != "deleted" {
			return FailCheck("no notification with event deleted delivered within 2s of removing " + testPath)
		}
		if disclosure != types.SubscriptionDisclosureHashes {
			_, h := raw["hash"]
			_, ph := raw["previous_hash"]
			if !h && !ph {
				return PassCheck("no hash carried: this client may not get " + pattern)
			}
			return FailCheck("a deletion's notification carries a hash to a subscriber that may not get " + pattern)
		}
		// Absent, never present with any value: a zero or null hash is still a
		// member, and the recipe's put reads whatever the member holds.
		if v, present := raw["hash"]; present {
			return FailCheck(fmt.Sprintf("a deletion's notification carries hash (%d bytes of CBOR); §2.2: absent on delete", len(v)))
		}
		var prev hash.Hash
		if v, ok := raw["previous_hash"]; !ok || ecf.Decode(v, &prev) != nil {
			return FailCheck("a deletion's notification carries no readable previous_hash")
		}
		if prev != testEntity.ContentHash {
			return FailCheck(fmt.Sprintf("a deletion's previous_hash=%s (expected the removed binding %s)", prev, testEntity.ContentHash))
		}
		return PassCheck("a deletion's notification: hash absent, previous_hash is the removed binding")
	})

	// --- Step 5: Unsubscribe ---

	r.Run("unsubscribe_returns_200", func() CheckOutcome {
		if out, ok := r.Require("subscribe_result_has_subscription_id"); !ok {
			return out
		}
		subID := r.Load("sub_id").(string)

		env, _, err := client.Unsubscribe(ctx, subID)
		if err != nil {
			return FailCheck("unsubscribe failed: " + err.Error())
		}

		respData, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err != nil {
			return FailCheck("failed to decode unsubscribe response: " + err.Error())
		}

		if respData.Status == 200 {
			return PassCheck("unsubscribe returned status 200")
		}
		return FailCheck(fmt.Sprintf("unsubscribe returned status %d (expected 200)", respData.Status))
	})

	r.Run("unsubscribe_removes_entity", func() CheckOutcome {
		if out, ok := r.Require("unsubscribe_returns_200"); !ok {
			return out
		}
		subID := r.Load("sub_id").(string)
		subPath := fmt.Sprintf("system/subscription/%s", subID)
		_, _, getErr := client.TreeGet(ctx, subPath)
		if getErr != nil {
			return PassCheck("subscription entity removed from tree after unsubscribe")
		}
		return FailCheck(fmt.Sprintf("subscription entity still exists at %s after unsubscribe", subPath))
	})

	// --- Step 6: Error cases ---

	r.Run("subscribe_missing_deliver_token", func() CheckOutcome {
		uri := fmt.Sprintf("entity://%s/system/subscription", string(client.RemotePeerID()))

		subReqNoToken := types.SubscriptionRequestData{
			Events: []string{"created"},
			DeliverTo: types.DeliverySpec{
				URI:       "system/inbox/validate-error-test",
				Operation: "receive",
			},
			// DeliverToken intentionally zero/missing.
		}
		params, err := subReqNoToken.ToEntity()
		if err != nil {
			return WarnCheck("could not build subscribe params: " + err.Error())
		}

		resource := &types.ResourceTarget{Targets: []string{"system/validate/sub-test/*"}}
		env, _, sendErr := client.SendExecute(ctx, uri, "subscribe", params, resource)
		if sendErr != nil {
			return WarnCheck("subscribe without token: send error: " + sendErr.Error())
		}

		respData, decErr := types.ExecuteResponseDataFromEntity(env.Root)
		if decErr == nil && respData.Status >= 400 {
			return PassCheck(fmt.Sprintf("subscribe without delivery token returns %d", respData.Status))
		} else if decErr == nil {
			return FailCheck(fmt.Sprintf("subscribe without delivery token returned status %d (expected >= 400)", respData.Status))
		}
		return WarnCheck("could not decode error response: " + decErr.Error())
	})

	r.Run("subscribe_missing_resource", func() CheckOutcome {
		uri := fmt.Sprintf("entity://%s/system/subscription", string(client.RemotePeerID()))

		tokenEntity, tokenSigEntity, err := client.CreateDeliveryToken("system/inbox/validate-error-test", "receive")
		if err != nil {
			return WarnCheck("failed to create token for error test: " + err.Error())
		}

		subReqNoResource := types.SubscriptionRequestData{
			Events: []string{"created"},
			DeliverTo: types.DeliverySpec{
				URI:       "system/inbox/validate-error-test",
				Operation: "receive",
			},
			DeliverToken: tokenEntity.ContentHash,
		}
		params, err := subReqNoResource.ToEntity()
		if err != nil {
			return WarnCheck("could not build subscribe params: " + err.Error())
		}

		extras := map[hash.Hash]entity.Entity{
			tokenEntity.ContentHash:    tokenEntity,
			tokenSigEntity.ContentHash: tokenSigEntity,
		}
		env, _, sendErr := client.SendExecuteWithIncluded(ctx, uri, "subscribe", params, nil, extras)
		if sendErr != nil {
			return WarnCheck("subscribe without resource: send error: " + sendErr.Error())
		}

		respData, decErr := types.ExecuteResponseDataFromEntity(env.Root)
		if decErr == nil && respData.Status >= 400 {
			return PassCheck(fmt.Sprintf("subscribe without resource target returns %d", respData.Status))
		} else if decErr == nil {
			return FailCheck(fmt.Sprintf("subscribe without resource returned status %d (expected >= 400)", respData.Status))
		}
		return WarnCheck("could not decode error response: " + decErr.Error())
	})

	// --- Step 7: Cleanup ---

	r.Run("cleanup", func() CheckOutcome {
		subID, _ := r.Load("sub_id").(string)

		// Remove the test entity at system/validate/sub-test/entity-1.
		cleanupPath("system/validate/sub-test/entity-1", ctx, client)

		// Remove notification entries at the deliver URI prefix.
		notifPrefix := inboxURI + "/"
		entries, _, err := client.TreeListing(ctx, notifPrefix)
		if err == nil {
			for key := range entries {
				cleanupPath(notifPrefix+key, ctx, client)
			}
		}

		_ = subID
		return PassCheck("cleaned up subscription test entities")
	})

	// --- Step 8: Max events enforcement ---

	r.Run("max_events_subscribe", func() CheckOutcome {
		maxInboxURI := "system/inbox/validate-sub-limits"
		maxInboxOp := "receive"
		maxPattern := "system/validate/sub-limit-test/*"

		tokenEntity, tokenSigEntity, err := client.CreateDeliveryToken(maxInboxURI, maxInboxOp)
		if err != nil {
			return FailCheck("failed to create delivery token: " + err.Error())
		}

		maxEvents := uint64(2)
		limits := &types.SubscriptionLimitsData{MaxEvents: &maxEvents}

		subID, _, _, err := client.Subscribe(ctx, maxPattern, maxInboxURI, maxInboxOp, tokenEntity, tokenSigEntity, []string{"created", "updated", "deleted"}, limits)
		if err != nil {
			return FailCheck("subscribe with max_events failed: " + err.Error())
		}
		r.Store("max_events_sub_id", subID)
		r.Store("max_events_inbox_uri", maxInboxURI)
		r.Store("max_events_pattern", maxPattern)
		return PassCheck(fmt.Sprintf("subscribed with max_events=2 (id: %s)", subID))
	})

	r.Run("max_events_enforced", func() CheckOutcome {
		if out, ok := r.Require("max_events_subscribe"); !ok {
			return out
		}
		maxInboxURI := r.Load("max_events_inbox_uri").(string)

		// PUT 3 entities.
		for i := 1; i <= 3; i++ {
			testData, _ := ecf.Encode(map[string]interface{}{"seq": i})
			testEntity, _ := entity.NewEntity("system/validate/sub-limit-data", cbor.RawMessage(testData))
			path := fmt.Sprintf("system/validate/sub-limit-test/entity-%d", i)
			client.TreePut(ctx, path, testEntity)
			time.Sleep(100 * time.Millisecond)
		}

		// Wait for delivery processing.
		time.Sleep(500 * time.Millisecond)

		// Poll for notifications — should have at most 2.
		notifPrefix := maxInboxURI + "/"
		notifEntries, _, listErr := client.TreeListing(ctx, notifPrefix)
		r.Store("max_events_notif_entries", notifEntries)
		r.Store("max_events_notif_prefix", notifPrefix)

		if listErr != nil {
			return WarnCheck("failed to list notifications: " + listErr.Error())
		} else if len(notifEntries) <= 2 {
			return PassCheck(fmt.Sprintf("max_events enforced: %d notifications delivered (max_events=2)", len(notifEntries)))
		}
		return FailCheck(fmt.Sprintf("max_events not enforced: %d notifications delivered (expected <= 2)", len(notifEntries)))
	})

	r.Run("max_events_auto_terminated", func() CheckOutcome {
		if out, ok := r.Require("max_events_subscribe"); !ok {
			return out
		}
		subID := r.Load("max_events_sub_id").(string)

		// Check subscription entity was auto-deleted.
		subPath := fmt.Sprintf("system/subscription/%s", subID)
		_, _, getErr := client.TreeGet(ctx, subPath)

		// Cleanup regardless of result.
		for i := 1; i <= 3; i++ {
			cleanupPath(fmt.Sprintf("system/validate/sub-limit-test/entity-%d", i), ctx, client)
		}
		notifEntries, _ := r.Load("max_events_notif_entries").(map[string]interface{})
		notifPrefix, _ := r.Load("max_events_notif_prefix").(string)
		if notifEntries != nil {
			for key := range notifEntries {
				cleanupPath(notifPrefix+key, ctx, client)
			}
		}

		if getErr != nil {
			return PassCheck("subscription auto-terminated after max_events reached")
		}
		return WarnCheck("subscription still exists after max_events should have been reached")
	})

	// --- Step 9: Subscription renewal ---

	r.Run("renewal_first_subscribe", func() CheckOutcome {
		renewInboxURI := "system/inbox/validate-sub-renew"
		renewInboxOp := "receive"
		renewPattern := "system/validate/sub-renew/*"

		token1, sig1, err := client.CreateDeliveryToken(renewInboxURI, renewInboxOp)
		if err != nil {
			return FailCheck("failed to create first delivery token: " + err.Error())
		}

		subID1, _, _, err := client.Subscribe(ctx, renewPattern, renewInboxURI, renewInboxOp, token1, sig1, []string{"created"}, nil)
		if err != nil {
			return FailCheck("first subscribe failed: " + err.Error())
		}
		r.Store("renewal_sub_id_1", subID1)
		r.Store("renewal_inbox_uri", renewInboxURI)
		r.Store("renewal_inbox_op", renewInboxOp)
		r.Store("renewal_pattern", renewPattern)
		return PassCheck(fmt.Sprintf("first subscription created (id: %s)", subID1))
	})

	r.Run("renewal_second_subscribe", func() CheckOutcome {
		if out, ok := r.Require("renewal_first_subscribe"); !ok {
			return out
		}
		renewInboxURI := r.Load("renewal_inbox_uri").(string)
		renewInboxOp := r.Load("renewal_inbox_op").(string)
		renewPattern := r.Load("renewal_pattern").(string)

		token2, sig2, err := client.CreateDeliveryToken(renewInboxURI, renewInboxOp)
		if err != nil {
			// Cleanup first subscription.
			subID1 := r.Load("renewal_sub_id_1").(string)
			client.Unsubscribe(ctx, subID1)
			return FailCheck("failed to create second delivery token: " + err.Error())
		}

		subID2, _, _, err := client.Subscribe(ctx, renewPattern, renewInboxURI, renewInboxOp, token2, sig2, []string{"created"}, nil)
		if err != nil {
			subID1 := r.Load("renewal_sub_id_1").(string)
			client.Unsubscribe(ctx, subID1)
			return FailCheck("second subscribe (renewal) failed: " + err.Error())
		}
		r.Store("renewal_sub_id_2", subID2)
		return PassCheck(fmt.Sprintf("second subscription returned (id: %s)", subID2))
	})

	r.Run("renewal_same_id", func() CheckOutcome {
		if out, ok := r.Require("renewal_second_subscribe"); !ok {
			return out
		}
		subID1 := r.Load("renewal_sub_id_1").(string)
		subID2 := r.Load("renewal_sub_id_2").(string)

		if subID1 == subID2 {
			return PassCheck("renewal returned same subscription_id")
		}
		return PassCheck(fmt.Sprintf("renewal returned new subscription_id (%s → %s) — old subscription replaced", subID1, subID2))
	})

	r.Run("renewal_no_duplicate", func() CheckOutcome {
		if out, ok := r.Require("renewal_second_subscribe"); !ok {
			return out
		}
		renewPattern := r.Load("renewal_pattern").(string)
		renewInboxURI := r.Load("renewal_inbox_uri").(string)
		subID1 := r.Load("renewal_sub_id_1").(string)
		subID2 := r.Load("renewal_sub_id_2").(string)

		listing, _, listErr := client.TreeListing(ctx, "system/subscription/")
		if listErr != nil {
			return WarnCheck("failed to list subscriptions: " + listErr.Error())
		}

		// Count subscriptions that match our pattern by reading each.
		matchCount := 0
		for key := range listing {
			subPath := "system/subscription/" + key
			ent, _, getErr := client.TreeGet(ctx, subPath)
			if getErr != nil {
				continue
			}
			subData, decErr := types.SubscriptionDataFromEntity(ent)
			if decErr != nil {
				continue
			}
			if matchesPattern(subData.Pattern, renewPattern, string(client.RemotePeerID())) && subData.DeliverURI == renewInboxURI {
				matchCount++
			}
		}

		// Cleanup.
		client.Unsubscribe(ctx, subID2)
		if subID1 != subID2 {
			client.Unsubscribe(ctx, subID1)
		}

		if matchCount <= 1 {
			return PassCheck(fmt.Sprintf("no duplicate subscriptions (%d matching entries)", matchCount))
		}
		return FailCheck(fmt.Sprintf("%d duplicate subscriptions found for same (pattern, deliver_uri)", matchCount))
	})

	// --- Step 10: Qualified delivery URI ---

	r.Run("qualified_uri_token", func() CheckOutcome {
		peerID := string(client.RemotePeerID())
		qualifiedInboxURI := "entity://" + peerID + "/system/inbox/validate-sub-qualified"
		qualifiedPattern := "system/validate/sub-qualified/*"

		tokenEntity, tokenSigEntity, err := client.CreateDeliveryToken(qualifiedInboxURI, "receive")
		if err != nil {
			return FailCheck("failed to create delivery token with entity:// URI: " + err.Error())
		}
		r.Store("qualified_token_entity", tokenEntity)
		r.Store("qualified_token_sig_entity", tokenSigEntity)
		r.Store("qualified_inbox_uri", qualifiedInboxURI)
		r.Store("qualified_pattern", qualifiedPattern)
		return PassCheck("delivery token created with entity:// URI")
	})

	r.Run("qualified_uri_subscribe", func() CheckOutcome {
		if out, ok := r.Require("qualified_uri_token"); !ok {
			return out
		}
		qualifiedInboxURI := r.Load("qualified_inbox_uri").(string)
		qualifiedPattern := r.Load("qualified_pattern").(string)
		tokenEntity := r.Load("qualified_token_entity").(entity.Entity)
		tokenSigEntity := r.Load("qualified_token_sig_entity").(entity.Entity)

		subID, _, _, err := client.Subscribe(ctx, qualifiedPattern, qualifiedInboxURI, "receive", tokenEntity, tokenSigEntity, []string{"created", "updated", "deleted"}, nil)
		if err != nil {
			return FailCheck("subscribe with entity:// qualified delivery URI failed: " + err.Error())
		}

		// Unsubscribe to clean up.
		client.Unsubscribe(ctx, subID)

		// Clean up inbox path.
		cleanupPath("system/inbox/validate-sub-qualified", ctx, client)

		return PassCheck("subscribe succeeded with entity:// qualified delivery URI")
	})

	// SB1 §10: subscriber references a deliver_token whose authority chain
	// doesn't include the subscriber. Closes the spam exploit (Finding 4 in
	// our security review). The token is a foreign identity's own root, so
	// it is not one the inbox's peer minted: deliver-token DRAFT 2 §2 runs
	// provenance first, and the refusal is 403 deliver_token_insufficient.
	// Until DRAFT 2 it was SB1's 403 embedded_cap_unauthorized.
	r.Run("sb1_subscribe_adversary_rejected", func() CheckOutcome {
		deliverURI := "system/inbox/validate-sb1-foreign-target"
		defer cleanupPath(deliverURI, ctx, client)

		foreignCap, foreignSig, foreignID, err := client.ForeignCapability(
			[]string{"system/inbox"}, []string{deliverURI}, []string{"receive"},
		)
		if err != nil {
			return FailCheck("build foreign deliver_token: " + err.Error())
		}

		subReq := types.SubscriptionRequestData{
			DeliverTo:    types.DeliverySpec{URI: deliverURI, Operation: "receive"},
			DeliverToken: foreignCap.ContentHash,
		}
		params, err := subReq.ToEntity()
		if err != nil {
			return FailCheck("build subscribe request: " + err.Error())
		}
		uri := fmt.Sprintf("entity://%s/system/subscription", string(client.RemotePeerID()))
		extras := map[hash.Hash]entity.Entity{
			foreignCap.ContentHash: foreignCap,
			foreignSig.ContentHash: foreignSig,
			foreignID.ContentHash:  foreignID,
		}
		env, _, sendErr := client.SendExecuteWithIncluded(ctx, uri, "subscribe", params,
			&types.ResourceTarget{Targets: []string{"local/sb1-foreign-pattern/*"}}, extras)
		if sendErr != nil {
			return FailCheck("send subscribe: " + sendErr.Error())
		}
		respData, _ := types.ExecuteResponseDataFromEntity(env.Root)
		return requireRefusal(respData, 403, "deliver_token_insufficient", "subscribe with foreign deliver_token")
	})

	// G7-c at subscribe (core -41-B DRAFT 7; arch -30-n G-30g-1): the deliver
	// token's provenance step verifies its chain from what the request carries
	// and runs before the creator-authority check, so a token whose parent P
	// the request does not carry is refused there, the same whether or not
	// the peer holds a chain under P.
	r.Run(rowG7cSubscribe, func() CheckOutcome {
		deliverURI := "system/inbox/validate-g7c-subscribe"
		defer cleanupPath(deliverURI, ctx, client)
		g := deliveryGrant(deliverURI, "receive")[0]
		uri := fmt.Sprintf("entity://%s/system/subscription", string(client.RemotePeerID()))
		return sameRefusalHeldOrNot(func(held bool) (uint, string, error) {
			leaf, sig, fID, err := foreignHeldChain(ctx, client, fmt.Sprintf("test/g7c/subscription/%d", time.Now().UnixNano()), held, g)
			if err != nil {
				return 0, "", err
			}
			params, err := types.SubscriptionRequestData{
				DeliverTo:    types.DeliverySpec{URI: deliverURI, Operation: "receive"},
				DeliverToken: leaf.ContentHash,
			}.ToEntity()
			if err != nil {
				return 0, "", err
			}
			env, _, err := client.SendExecuteWithIncluded(ctx, uri, "subscribe", params,
				&types.ResourceTarget{Targets: []string{"local/g7c-subscribe/*"}},
				map[hash.Hash]entity.Entity{leaf.ContentHash: leaf, sig.ContentHash: sig, fID.ContentHash: fID})
			if err != nil {
				return 0, "", err
			}
			rd, err := types.ExecuteResponseDataFromEntity(env.Root)
			if err != nil {
				return 0, "", err
			}
			if rd.Status == 200 {
				if sd, derr := subscriptionIDOf(env); derr == nil {
					client.Unsubscribe(ctx, sd)
				}
			}
			return rd.Status, errorCodeOf(rd), nil
		}, 403, "deliver_token_insufficient", g7cRef)
	})

	// --- EXTENSION-SUBSCRIPTION v3.14 diagnostic checks ---

	// include_payload field persistence (§2.1): subscribing with
	// include_payload=true MUST store the flag on the system/subscription
	// entity so the engine reads it at delivery (§4.2). Failure here means
	// the impl either drops the field at decode or never persists it —
	// convergent_mirror would then fail mysteriously on the source side.
	r.Run("include_payload_field_persisted", func() CheckOutcome {
		ipInbox := "system/inbox/validate-include-payload"
		ipPattern := "system/validate/include-payload-feature/*"

		token, tokenSig, err := client.CreateDeliveryToken(ipInbox, "receive")
		if err != nil {
			return FailCheck("create delivery token: " + err.Error())
		}
		subID, _, _, err := client.SubscribeWithPayload(ctx, ipPattern, ipInbox, "receive",
			token, tokenSig, []string{"created", "updated"}, nil, true)
		if err != nil || subID == "" {
			return FailCheck(fmt.Sprintf("subscribe with include_payload=true: %v", err))
		}
		defer client.Unsubscribe(ctx, subID)

		subPath := "system/subscription/" + subID
		ent, _, err := client.TreeGet(ctx, subPath)
		if err != nil {
			return FailCheck("fetch subscription entity: " + err.Error())
		}
		subData, err := types.SubscriptionDataFromEntity(ent)
		if err != nil {
			return FailCheck("decode subscription entity: " + err.Error())
		}
		if !subData.IncludePayload {
			return FailCheck("subscription entity has include_payload=false after subscribe with include_payload=true (§2.1 v3.14 persistence)")
		}
		return PassCheck("include_payload=true persisted on system/subscription entity")
	})

	// include_payload read-authorization (§2.3 v3.13): subscribing with
	// include_payload=true requires the caller's capability to cover
	// system/tree:get on the resource (because payload delivery pushes
	// entity content). A caller with subscribe-only authority MUST be
	// rejected with 403 payload_unauthorized. This closes the v3.12
	// capability bypass (subscribe could deliver content to a principal
	// authorized only for change-metadata).
	r.Run("include_payload_unauthorized", func() CheckOutcome {
		ipInbox := "system/inbox/validate-include-payload-auth"
		ipPattern := "system/validate/include-payload-auth/*"

		// Mint a narrow self-cap: subscribe-only on system/subscription.
		// No grant for system/tree:get on the resource — the v3.13 check
		// must fail closed.
		narrowCap, narrowCapSig, err := client.CreateDispatchCapabilityWithGrants(
			[]types.GrantEntry{{
				Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
				Resources:  types.CapabilityScope{Include: []string{ipPattern}},
				Operations: types.CapabilityScope{Include: []string{"subscribe"}},
			}},
		)
		if err != nil {
			return FailCheck("mint narrow subscribe-only cap: " + err.Error())
		}

		// Need a delivery token too — that's a separate authority chain
		// and isn't what's under test. Build it with the connection cap.
		token, tokenSig, err := client.CreateDeliveryToken(ipInbox, "receive")
		if err != nil {
			return FailCheck("create delivery token: " + err.Error())
		}

		subReq := types.SubscriptionRequestData{
			Events: []string{"created", "updated"},
			DeliverTo: types.DeliverySpec{
				URI:       ipInbox,
				Operation: "receive",
			},
			DeliverToken:   token.ContentHash,
			IncludePayload: true,
		}
		params, err := subReq.ToEntity()
		if err != nil {
			return FailCheck("build subscribe request: " + err.Error())
		}
		uri := fmt.Sprintf("entity://%s/system/subscription", string(client.RemotePeerID()))
		extras := map[hash.Hash]entity.Entity{
			token.ContentHash:    token,
			tokenSig.ContentHash: tokenSig,
		}
		respEnv, _, sendErr := client.SendExecuteWithCap(ctx, uri, "subscribe", params,
			&types.ResourceTarget{Targets: []string{ipPattern}},
			narrowCap, narrowCapSig, extras)
		if sendErr != nil {
			return FailCheck("send subscribe with narrow cap: " + sendErr.Error())
		}
		respData, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
		if err != nil {
			return FailCheck("decode response: " + err.Error())
		}
		if respData.Status == 200 {
			return FailCheck("subscribe with include_payload=true was ACCEPTED despite caller lacking tree:get — §2.3 v3.13 read-authorization bypassed (capability bypass: payload delivery to subscribe-only principal)")
		}
		if respData.Status != 403 {
			return FailCheck(fmt.Sprintf("expected 403 payload_unauthorized; got status %d", respData.Status))
		}
		// Best-effort: error code should be payload_unauthorized.
		errCode := ""
		if respData.Result != nil {
			var errEnt entity.Entity
			if ecf.Decode(respData.Result, &errEnt) == nil {
				if errData, decErr := types.ErrorDataFromEntity(errEnt); decErr == nil {
					errCode = errData.Code
				}
			}
		}
		if errCode == "payload_unauthorized" {
			return PassCheck("subscribe with include_payload=true (no tree:get) rejected 403 payload_unauthorized")
		}
		return PassCheck(fmt.Sprintf("subscribe with include_payload=true (no tree:get) rejected 403 (code=%q; spec says payload_unauthorized)", errCode))
	})

	// include_payload where the caller HAS tree:get on the subtree but the
	// subscription PATTERN overlaps a grant EXCLUDE (§2.3 hands a PATTERN subject
	// — `data/*` — to CheckPathPermission; §6.3's concrete-only exclude test let
	// a pattern re-spell straight past a concrete grant exclude). A subscription
	// on `data/*` under a cap granting tree:get on `data/*` EXCEPT `data/secret`
	// MUST be 403 — else include_payload pushes the excluded body on every write,
	// forever. The control (a NON-overlapping pattern) must be 200, proving the
	// tree:get grant genuinely covers, so the 403 is attributable to the overlap.
	r.Run("include_payload_overlapping_exclude", func() CheckOutcome {
		remote := string(client.RemotePeerID())
		ipInbox := "system/inbox/validate-overlap-exclude"
		base := "system/validate/xm-sub/data"
		getScope := "/" + remote + "/" + base + "/*"
		getExclude := "/" + remote + "/" + base + "/secret"

		// Cap: subscribe on the pattern + tree:get on data/* EXCEPT data/secret.
		// The dispatch cap's granter is US, so bare patterns canonicalize to
		// /{us}/... and miss the remote's namespace (§5.5/PR-8) — remote-qualify
		// BOTH grants, else the subscribe authorization itself fails and the 403
		// is a capability_denied mismatch, not the §2.3 payload check.
		grants := []types.GrantEntry{
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/subscription"}},
				Resources:  types.CapabilityScope{Include: []string{getScope, "/" + remote + "/" + base + "/public/*"}},
				Operations: types.CapabilityScope{Include: []string{"subscribe"}},
			},
			{
				Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
				Resources:  types.CapabilityScope{Include: []string{getScope}, Exclude: []string{getExclude}},
				Operations: types.CapabilityScope{Include: []string{"get"}},
			},
		}
		narrowCap, narrowCapSig, err := client.CreateDispatchCapabilityWithGrants(grants)
		if err != nil {
			return FailCheck("mint overlap cap: " + err.Error())
		}
		token, tokenSig, err := client.CreateDeliveryToken(ipInbox, "receive")
		if err != nil {
			return FailCheck("create delivery token: " + err.Error())
		}
		extras := map[hash.Hash]entity.Entity{
			token.ContentHash:    token,
			tokenSig.ContentHash: tokenSig,
		}

		subscribePayload := func(pattern string) (uint, string, error) {
			subReq := types.SubscriptionRequestData{
				Events:         []string{"created", "updated"},
				DeliverTo:      types.DeliverySpec{URI: ipInbox, Operation: "receive"},
				DeliverToken:   token.ContentHash,
				IncludePayload: true,
			}
			params, perr := subReq.ToEntity()
			if perr != nil {
				return 0, "", perr
			}
			uri := fmt.Sprintf("entity://%s/system/subscription", remote)
			respEnv, _, serr := client.SendExecuteWithCap(ctx, uri, "subscribe", params,
				&types.ResourceTarget{Targets: []string{pattern}}, narrowCap, narrowCapSig, extras)
			if serr != nil {
				return 0, "", serr
			}
			respData, derr := types.ExecuteResponseDataFromEntity(respEnv.Root)
			if derr != nil {
				return 0, "", derr
			}
			code := ""
			if respData.Result != nil {
				var errEnt entity.Entity
				if ecf.Decode(respData.Result, &errEnt) == nil {
					if errData, e := types.ErrorDataFromEntity(errEnt); e == nil {
						code = errData.Code
					}
				}
			}
			return respData.Status, code, nil
		}

		// Overlapping pattern: data/* overlaps the exclude data/secret → 403.
		st, code, err := subscribePayload(base + "/*")
		if err != nil {
			return FailCheck("subscribe overlapping pattern: " + err.Error())
		}
		if st == 200 {
			return FailCheck("SUB PATTERN-EXCLUDE FAIL: include_payload on `data/*` was ACCEPTED under a cap that excludes `data/secret` — the §6.3 pattern subject re-spelled past the concrete exclude; the excluded body would be pushed on every write (§2.3)")
		}
		if st != 403 {
			return FailCheck(fmt.Sprintf("SUB PATTERN-EXCLUDE FAIL: overlapping include_payload got status %d code=%q; want 403", st, code))
		}

		// Control: NON-overlapping pattern data/public/* → 200, proving the
		// tree:get grant genuinely covers (so the 403 above is the overlap, not
		// a canonicalization mismatch that denies everything).
		cs, _, err := subscribePayload(base + "/public/*")
		if err != nil {
			return FailCheck("subscribe control pattern: " + err.Error())
		}
		if cs != 200 {
			return WarnCheck(fmt.Sprintf("SUB PATTERN-EXCLUDE INCONCLUSIVE: overlapping pattern was 403 but the NON-overlapping control `data/public/*` was ALSO refused (status=%d) — cannot tell an overlap-deny from a grant that covers nothing (canonicalization mismatch); investigate before trusting", cs))
		}
		return PassCheck(fmt.Sprintf("include_payload on `data/*` overlapping exclude `data/secret` → 403 (code=%q); non-overlapping `data/public/*` control → 200 — the pattern-subject exclude is honored and attributable (§2.3/§6.3)", code))
	})

	runPeerWildcardExcludeSubscribe(ctx, client, r)

	// --- Step 11: Events-vocabulary delivery filter ---
	//
	// SUBSCRIPTION §4 gates delivery on `if event_type in
	// subscription.data.events`; §11 fixes the vocabulary (created = store at an
	// unbound path, updated = replace at a bound path, deleted = remove). A
	// subscription requesting ONLY `created` must be delivered the create and NOT
	// the update. Every other delivery check subscribes to the full default
	// vocabulary [created, updated, deleted], so none of them exercises the filter:
	// a wrapper forwarding the wrong events list, or an engine ignoring the field,
	// passes them all. This is the check arch flagged and py asked for directly
	// (SA-PY-2).
	//
	// TEETH: the negative half ("no updated delivered") is meaningless if the
	// delivery pipeline is simply dead. So the create MUST be delivered first
	// (positive control proving the pipeline is live on the same subscription); an
	// absent create degrades the check to SKIP, never a silent pass on the
	// negative. An updated notification arriving at any point is the FAIL.
	r.Run("events_vocabulary_filter", func() CheckOutcome {
		if out, ok := r.Require("notification_delivered"); !ok {
			return out
		}
		evInbox := "system/inbox/validate-events-filter"
		evPattern := "system/validate/events-filter/*"
		evPath := "system/validate/events-filter/entity-1"
		notifPrefix := evInbox + "/"

		// Clean any residue from a prior run so the tally starts empty.
		if entries, _, err := client.TreeListing(ctx, notifPrefix); err == nil {
			for key := range entries {
				cleanupPath(notifPrefix+key, ctx, client)
			}
		}
		cleanupPath(evPath, ctx, client)

		token, tokenSig, err := client.CreateDeliveryToken(evInbox, "receive")
		if err != nil {
			return FailCheck("create delivery token: " + err.Error())
		}
		// Subscribe to ONLY `created` — the whole point of the check.
		subID, _, _, err := client.Subscribe(ctx, evPattern, evInbox, "receive", token, tokenSig, []string{"created"}, nil)
		if err != nil || subID == "" {
			return FailCheck(fmt.Sprintf("subscribe events=[created]: %v", err))
		}
		defer func() {
			client.Unsubscribe(ctx, subID)
			cleanupPath(evPath, ctx, client)
			if entries, _, err := client.TreeListing(ctx, notifPrefix); err == nil {
				for key := range entries {
					cleanupPath(notifPrefix+key, ctx, client)
				}
			}
		}()

		// countEvents lists the inbox and tallies delivered notifications by event
		// type for our path, so the filter is read off the wire, not inferred.
		countEvents := func() (created, updated, other int, err error) {
			entries, _, lerr := client.TreeListing(ctx, notifPrefix)
			if lerr != nil {
				return 0, 0, 0, lerr
			}
			for key := range entries {
				ent, _, gerr := client.TreeGet(ctx, notifPrefix+key)
				if gerr != nil {
					continue
				}
				nd, derr := types.SubscriptionNotificationDataFromEntity(ent)
				if derr != nil || !matchesPattern(nd.URI, evPath, string(client.RemotePeerID())) {
					continue
				}
				switch nd.Event {
				case "created":
					created++
				case "updated":
					updated++
				default:
					other++
				}
			}
			return created, updated, 0, nil
		}

		// (1) Create: PUT to a fresh (unbound) path → a `created` event, which is
		// in the subscription's vocabulary and MUST be delivered.
		createData, _ := ecf.Encode(map[string]interface{}{"label": "events-filter", "seq": 1})
		createEnt, err := entity.NewEntity("system/validate/events-filter-data", cbor.RawMessage(createData))
		if err != nil {
			return FailCheck("build create entity: " + err.Error())
		}
		if _, err := client.TreePut(ctx, evPath, createEnt); err != nil {
			return FailCheck("put create entity: " + err.Error())
		}
		var created int
		for attempt := 0; attempt < 12; attempt++ {
			time.Sleep(200 * time.Millisecond)
			c, _, _, cerr := countEvents()
			if cerr == nil && c > 0 {
				created = c
				break
			}
		}
		if created == 0 {
			return SkipCheck("the `created` event was never delivered on an events=[created] subscription — the delivery pipeline is not proven live here, so the absence of an `updated` event cannot be attributed to the vocabulary filter (no teeth); not asserting the negative")
		}

		// (2) Update: PUT a DIFFERENT entity to the SAME (now bound) path → an
		// `updated` event, which is NOT in the subscription's vocabulary and MUST
		// NOT be delivered. Poll a comparable window: on the same live pipeline, an
		// unfiltered update would arrive on the same timescale the create did.
		updateData, _ := ecf.Encode(map[string]interface{}{"label": "events-filter", "seq": 2})
		updateEnt, err := entity.NewEntity("system/validate/events-filter-data", cbor.RawMessage(updateData))
		if err != nil {
			return FailCheck("build update entity: " + err.Error())
		}
		if updateEnt.ContentHash == createEnt.ContentHash {
			return FailCheck("update entity has same content hash as create — would be a no-op PUT, not an `updated` event")
		}
		if _, err := client.TreePut(ctx, evPath, updateEnt); err != nil {
			return FailCheck("put update entity: " + err.Error())
		}
		updated := 0
		for attempt := 0; attempt < 10; attempt++ {
			time.Sleep(200 * time.Millisecond)
			_, u, _, cerr := countEvents()
			if cerr == nil {
				updated = u
				if u > 0 {
					break
				}
			}
		}
		if updated > 0 {
			return FailCheck(fmt.Sprintf("subscription requested events=[created] but the peer delivered %d `updated` notification(s) — the §4 delivery filter (`event_type in subscription.events`) is not honored; the events list is decorative", updated))
		}
		return PassCheck(fmt.Sprintf("events=[created] subscription received the create (%d `created` delivered) and was NOT delivered the update (0 `updated`) — §4 delivery filter honored across the §11 vocabulary", created))
	})

	runDT2Arrival(ctx, client, r)
	runSubDeliveryLiveness(ctx, client, r)
	runARMReplay2Subscription(ctx, client, r)
	runARMReplay1Subscription(ctx, client, r)

	return r.Results()
}

// cleanupPath removes a single tree path binding (best-effort).
func cleanupPath(path string, ctx context.Context, client *PeerClient) {
	params, resource, err := createRemoveRequest(path)
	if err != nil {
		return
	}
	uri := fmt.Sprintf("entity://%s/system/tree", string(client.RemotePeerID()))
	client.SendExecute(ctx, uri, "put", params, resource)
}

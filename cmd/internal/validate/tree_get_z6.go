package validate

// Core -41-A DRAFT 5 Z6, row Z-k: a field whose definition enumerates its
// values, given a value outside that set ("" included), holds a value the
// field does not define. In params that is 400 invalid_params, never the
// absent field's default. get-request's mode is such a field; its limit says
// "0 returns no entries", so limit: 0 is a value, not the absent default.
//
// Both arms send params as raw CBOR, because GetRequestData's omitempty
// would drop the very empty value the row is about. Each arm has a control
// driven the same way, so the verdict is attributable: the path the mode
// arm reads is gettable, and the prefix the limit arm lists has entries.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowZkEmptyMode400  = "get_empty_mode_400_invalid_params"
	rowZkLimitZeroNone = "get_listing_limit_zero_returns_no_entries"
)

func runTreeGetZ6(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catTreeOps)
	r.Declare(rowZkEmptyMode400, "ENTITY-CORE-PROTOCOL §1.3, EXTENSION-TREE get as amended by core PROPOSAL-POST-0.8.3.41-A DRAFT 5 Z6, row Z-k — a get whose mode is a present \"\" holds a value mode does not define → 400 invalid_params, never the absent default (entity); control: the same path with mode \"entity\" → 200")
	r.Declare(rowZkLimitZeroNone, "ENTITY-CORE-PROTOCOL §1.3, EXTENSION-TREE get-request.limit as amended by core PROPOSAL-POST-0.8.3.41-A DRAFT 5 Z6, row Z-k — a listing get with limit: 0 → 200 with no entries, never the absent default; control: the same listing with no limit has the seeded entries")

	if !client.Connected() {
		skip := func() CheckOutcome { return SkipCheck("client not connected/handshaked") }
		r.Run(rowZkEmptyMode400, skip)
		r.Run(rowZkLimitZeroNone, skip)
		return r.Results()
	}

	uri := fmt.Sprintf("entity://%s/system/tree", client.remotePeerID)
	nonce := make([]byte, 6)
	_, _ = rand.Read(nonce)
	base := "system/validate/z6-get-" + hex.EncodeToString(nonce)

	marker := func(tag string) entity.Entity {
		data, _ := ecf.Encode(map[string]string{"v": tag})
		ent, _ := entity.NewEntity("system/validate/z6-get", cbor.RawMessage(data))
		return ent
	}
	// getRaw sends a get whose params data is `fields` encoded as is.
	getRaw := func(path string, fields map[string]interface{}) (uint, string, *types.ListingData, error) {
		data, err := ecf.Encode(fields)
		if err != nil {
			return 0, "", nil, err
		}
		params, err := entity.NewEntity(types.TypeTreeGetRequest, cbor.RawMessage(data))
		if err != nil {
			return 0, "", nil, err
		}
		env, _, err := client.SendExecute(ctx, uri, "get", params, &types.ResourceTarget{Targets: []string{path}})
		if err != nil {
			return 0, "", nil, err
		}
		status, code, _, err := extractStatusAndCode(env)
		if err != nil || status != 200 {
			return status, code, nil, err
		}
		respData, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err != nil {
			return status, code, nil, err
		}
		var res entity.Entity
		if err := ecf.Decode(respData.Result, &res); err != nil {
			return status, code, nil, err
		}
		if res.Type != types.TypeTreeListing {
			return status, code, nil, nil
		}
		ld, err := types.ListingDataFromEntity(res)
		if err != nil {
			return status, code, nil, fmt.Errorf("decode listing: %w", err)
		}
		return status, code, &ld, nil
	}

	r.Run(rowZkEmptyMode400, func() CheckOutcome {
		path := base + "/mode"
		if _, err := client.TreePut(ctx, path, marker("mode")); err != nil {
			return SkipCheck("cannot bind the path the row reads, so the row is unattributable: " + err.Error())
		}
		if st, code, _, err := getRaw(path, map[string]interface{}{"mode": "entity"}); err != nil || st != 200 {
			return SkipCheck(fmt.Sprintf("control: get with mode \"entity\" answered %d/%q (%v), so the row is unattributable", st, code, err))
		}
		st, code, _, err := getRaw(path, map[string]interface{}{"mode": ""})
		if err != nil {
			return FailCheck("mode \"\": send/recv: " + err.Error())
		}
		if st != 400 || code != "invalid_params" {
			return FailCheck(fmt.Sprintf("get with a present mode \"\" answered %d/%q, want 400/invalid_params (a value mode does not define, never the absent default)", st, code))
		}
		return PassCheck("mode \"\" → 400 invalid_params; the control, mode \"entity\" at the same path → 200")
	})

	r.Run(rowZkLimitZeroNone, func() CheckOutcome {
		prefix := base + "/list/"
		for _, n := range []string{"a", "b"} {
			if _, err := client.TreePut(ctx, prefix+n, marker("list-"+n)); err != nil {
				return SkipCheck("cannot seed the listing, so the row is unattributable: " + err.Error())
			}
		}
		st, code, ld, err := getRaw(prefix, map[string]interface{}{})
		if err != nil || st != 200 || ld == nil || len(ld.Entries) == 0 {
			n := -1
			if ld != nil {
				n = len(ld.Entries)
			}
			return SkipCheck(fmt.Sprintf("control: the listing with no limit answered %d/%q with %d entries (%v), so the row is unattributable", st, code, n, err))
		}
		control := len(ld.Entries)
		st, code, ld, err = getRaw(prefix, map[string]interface{}{"limit": uint64(0)})
		if err != nil {
			return FailCheck("limit: 0: send/recv: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("a listing get with limit: 0 answered %d/%q, want 200 with no entries", st, code))
		}
		if ld == nil {
			return FailCheck("a listing get with limit: 0 answered 200 with a result that is not a listing")
		}
		if len(ld.Entries) != 0 {
			return FailCheck(fmt.Sprintf("a listing get with limit: 0 returned %d entries, want none (limit: 0 is a value, never the absent default)", len(ld.Entries)))
		}
		return PassCheck(fmt.Sprintf("limit: 0 → 200 with no entries; the control, no limit → %d entries", control))
	})

	return r.Results()
}

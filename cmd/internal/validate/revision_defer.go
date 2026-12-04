package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// rowRevisionDeferFetchEntities — the frame-budget proposal's
// DEFER-FETCH-ENTITIES (PROPOSAL-A-RESPONSE-THAT-STOPS-AT-THE-FRAME-BUDGET-
// DEFERS-THE-REST-AND-MISSING-STAYS-TERMINAL DRAFT 2 §6), the falsifier for
// D-1 at REVISION: a fetch-entities whose ideal response exceeds the
// connection's frame budget returns a partial `found`, the rest in
// `deferred` and nothing held in `missing`, and re-asking for `deferred`
// completes the set. The single-peer half: the peer is driven as a
// responder directly. The two-peer `pull` half rides the multi-peer pass.
const rowRevisionDeferFetchEntities = "defer_fetch_entities"

const revisionDeferFetchEntitiesDeclaration = "REVISION §4.4.7 / frame-budget proposal DRAFT 2 D-1, D-4 MUST — fetch-entities respects the frame budget, defers the rest, and missing stays terminal"

func runRevisionDeferRows(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Run(rowRevisionDeferFetchEntities, func() CheckOutcome {
		return revisionDeferFetchEntities(ctx, client)
	})
}

func revisionDeferFetchEntities(ctx context.Context, client *PeerClient) CheckOutcome {
	// 24 leaves of ~1 MiB: ~24 MiB of entities behind the 16 MiB default
	// budget. Each put is its own ~1 MiB frame.
	const leaves, leafSize = 24, 1 << 20
	prefix := revisionTestPrefix("defer")
	held := make([]hash.Hash, 0, leaves)
	for i := 0; i < leaves; i++ {
		body := make([]byte, leafSize)
		for j := range body {
			body[j] = byte(i ^ (j >> 8) ^ (j >> 16) ^ (j & 0xFF))
		}
		ent := mustCreateEntity("test/defer-leaf", map[string][]byte{"b": body})
		if _, err := client.TreePut(ctx, fmt.Sprintf("%sleaf%02d", prefix, i), ent); err != nil {
			return FailCheck(fmt.Sprintf("seed leaf %d: %v", i, err))
		}
		held = append(held, ent.ContentHash)
	}
	cr, err := client.RevisionExecute(ctx, "commit", types.RevisionCommitParamsData{Prefix: prefix})
	if err != nil || cr.Status != 200 {
		return FailCheck(fmt.Sprintf("commit the seeded prefix: %v %v", cr.Status, err))
	}
	var commit types.RevisionCommitResultData
	if _, err := decodeRevisionResult(cr, &commit); err != nil {
		return FailCheck("decode commit: " + err.Error())
	}

	absent, _ := hash.FromBytes(append([]byte{hash.AlgorithmSHA256}, makeDigest(0xD3)...))
	fetch := func(hashes []hash.Hash) (types.RevisionFetchEntitiesResultData, int, error) {
		var out types.RevisionFetchEntitiesResultData
		resp, err := client.RevisionExecute(ctx, "fetch-entities", types.RevisionFetchEntitiesParamsData{
			Prefix: prefix, Snapshot: commit.Root, Hashes: hashes,
		})
		if err != nil {
			return out, 0, err
		}
		if resp.Status != 200 {
			return out, 0, fmt.Errorf("status %d", resp.Status)
		}
		// The result is a system/envelope: the fetch-entities-result is its
		// root and the entities ride in its included.
		var resEnt entity.Entity
		if err := ecf.Decode(resp.Result, &resEnt); err != nil {
			return out, 0, fmt.Errorf("decode result entity: %w", err)
		}
		inner, included, err := unwrapResultEnvelope(resEnt)
		if err != nil {
			return out, 0, err
		}
		if inner.Type != types.TypeRevisionFetchEntitiesResult {
			return out, 0, fmt.Errorf("result is %q, want %s", inner.Type, types.TypeRevisionFetchEntitiesResult)
		}
		out, err = types.RevisionFetchEntitiesResultDataFromEntity(inner)
		return out, len(included), err
	}

	first, nInc, err := fetch(append(append([]hash.Hash{}, held...), absent))
	if err != nil {
		return FailCheck("fetch-entities for every leaf: " + err.Error())
	}
	if len(first.Deferred) == 0 {
		return FailCheck(fmt.Sprintf("D-1: fetch-entities for ~%d MiB of leaves answered found=%d with nothing deferred: the response does not respect the frame budget",
			leaves*leafSize>>20, len(first.Found)))
	}
	isHeld := make(map[hash.Hash]bool, len(held))
	for _, h := range held {
		isHeld[h] = true
	}
	for _, h := range first.Missing {
		if isHeld[h] {
			return FailCheck("D-1: a held leaf that did not fit is in `missing`; it belongs in `deferred`")
		}
	}
	inMissing := false
	for _, h := range first.Missing {
		inMissing = inMissing || h == absent
	}
	for _, h := range first.Deferred {
		if h == absent {
			return FailCheck("D-1: a hash outside the snapshot is `deferred`; it is `missing` at every budget")
		}
	}
	if !inMissing {
		return FailCheck("D-1: a hash outside the snapshot is not in `missing`")
	}
	if len(first.Found) == 0 || nInc < len(first.Found) {
		return FailCheck(fmt.Sprintf("D-2: found=%d with %d included: no progress", len(first.Found), nInc))
	}

	got, pending := len(first.Found), first.Deferred
	for round := 1; len(pending) > 0; round++ {
		if round > leaves {
			return FailCheck("D-4: re-asking for `deferred` did not finish")
		}
		rr, _, err := fetch(pending)
		if err != nil {
			return FailCheck(fmt.Sprintf("re-ask round %d: %v", round, err))
		}
		if len(rr.Found) == 0 || len(rr.Missing) != 0 {
			return FailCheck(fmt.Sprintf("re-ask round %d: found=%d missing=%d for %d deferred leaves", round, len(rr.Found), len(rr.Missing), len(pending)))
		}
		got += len(rr.Found)
		pending = rr.Deferred
	}
	if got != leaves {
		return FailCheck(fmt.Sprintf("D-4: re-asking completed %d of %d leaves", got, leaves))
	}
	return PassCheck(fmt.Sprintf("D-1/D-4: fetch-entities found=%d deferred=%d of %d held leaves, the absent hash in missing; re-asking completed the set",
		len(first.Found), len(first.Deferred), leaves))
}

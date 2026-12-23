package query

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestPost084G5_QueryAppliesTheEntryDispatchMatched is core -G Amendment 1
// row G-5 (§10.3), in process through the whole road: a signed EXECUTE of
// system/query find, verified and dispatched by the core Dispatcher, served
// by this handler. §1's split: A passes dispatch and carries no allowances;
// B, peers {include: [Q]}, carries allowances.scope content_store. The
// handler applies A's (G4: the entry dispatch matched, the first in grants
// order that passes every test of check_permission's loop): tree mode, 200.
// Control: B's peers absent and B first in grants → B's allowances apply.
//
// The discriminator is query's own rule that content_store without a
// type_scope constraint is refused (EXTENSION-QUERY §5.2): B carries none,
// so B's allowances applied answer 403 and A's answer 200.
func TestPost084G5_QueryAppliesTheEntryDispatchMatched(t *testing.T) {
	q, _ := crypto.Generate()
	a := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/query"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"find"}},
	}
	b := func(peers *types.CapabilityScope) types.GrantEntry {
		g := a
		g.Peers = peers
		g.Allowances = encodeCBOR(t, types.QueryAllowancesData{Scope: "content_store"})
		return g
	}
	for _, tc := range []struct {
		name   string
		grants []types.GrantEntry
		want   uint
	}{
		{"A, then B scoped to Q: A's allowances", []types.GrantEntry{a, b(&types.CapabilityScope{Include: []string{string(q.PeerID())}})}, 200},
		{"B scoped to Q first, then A: A's allowances", []types.GrantEntry{b(&types.CapabilityScope{Include: []string{string(q.PeerID())}}), a}, 200},
		{"control: B, peers absent, first: B's allowances", []types.GrantEntry{b(nil), a}, 403},
		{"control: A first, B peers absent: A's allowances", []types.GrantEntry{a, b(nil)}, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, road := range []g5Road{g5Wire, g5InProcess} {
				st, code := g5Find(t, tc.grants, "app/user", road)
				if st != tc.want || (st == 403 && code != "content_store_requires_type_scope") {
					t.Fatalf("%s: find answered %d/%q, want %d (%s)", road, st, code, tc.want, tc.name)
				}
			}
		})
	}
}

// TestPost084G4_TheInProcessRoadHandsTheHandlerTheEntryDispatchMatched is G4
// (-G Amendment 1 §10.2) on the road a wire row cannot see: the in-process
// dispatch (DispatchLocalExecute, and through it every §6.8 sub-dispatch). G4
// binds "when check_permission allows a request", whichever entry point the
// request came in by. The entry's constraints must reach the handler: a find
// for app/order under an entry whose type_scope is {app/user} is refused on
// both roads, 403 type_not_authorized. Control: the same find for app/user
// is served on both.
//
// Red before the fix: the in-process road matched the entry and dropped it,
// so query applied no constraints at all and served app/order (200).
func TestPost084G4_TheInProcessRoadHandsTheHandlerTheEntryDispatchMatched(t *testing.T) {
	g := types.GrantEntry{
		Handlers:    types.CapabilityScope{Include: []string{"system/query"}},
		Resources:   types.CapabilityScope{Include: []string{"/*/*"}},
		Operations:  types.CapabilityScope{Include: []string{"find"}},
		Constraints: encodeCBOR(t, types.QueryConstraintsData{TypeScope: &types.CapabilityScope{Include: []string{"app/user"}}}),
	}
	for _, road := range []g5Road{g5Wire, g5InProcess} {
		if st, code := g5Find(t, []types.GrantEntry{g}, "app/order", road); st != 403 || code != "type_not_authorized" {
			t.Errorf("%s: find app/order under type_scope {app/user} answered %d/%q, want 403 type_not_authorized", road, st, code)
		}
		if st, code := g5Find(t, []types.GrantEntry{g}, "app/user", road); st != 200 {
			t.Errorf("%s control: find app/user under type_scope {app/user} answered %d/%q, want 200", road, st, code)
		}
	}
}

// TestPost084G4_BothRoadsMatchTheSameEntry pins that "the entry dispatch
// matched" is one entry whichever road the request came by: the in-process
// loop is the wire's, S-13 rev 6's value test included. X's type_scope
// carries a member query does not understand, so X is unreadable for query
// and skipped; Y, type_scope {app/user}, is the entry matched, and a find for
// app/order is refused on both roads. An in-process loop without the value
// test matches X, whose include names app/order, and serves it.
func TestPost084G4_BothRoadsMatchTheSameEntry(t *testing.T) {
	base := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/query"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"find"}},
	}
	x := base
	x.Constraints = encodeCBOR(t, map[string]any{"type_scope": map[string]any{"include": []string{"app/order"}, "future": []string{"app/order"}}})
	y := base
	y.Constraints = encodeCBOR(t, types.QueryConstraintsData{TypeScope: &types.CapabilityScope{Include: []string{"app/user"}}})
	for _, road := range []g5Road{g5Wire, g5InProcess} {
		if st, code := g5Find(t, []types.GrantEntry{x, y}, "app/order", road); st != 403 || code != "type_not_authorized" {
			t.Errorf("%s: find app/order answered %d/%q, want 403 type_not_authorized (Y matched, X unreadable)", road, st, code)
		}
		if st, code := g5Find(t, []types.GrantEntry{x, y}, "app/user", road); st != 200 {
			t.Errorf("%s control: find app/user answered %d/%q, want 200 (Y matched)", road, st, code)
		}
	}
}

// g5Road is the entry a request comes in by.
type g5Road string

const (
	g5Wire      g5Road = "wire (DispatchEnvelope)"
	g5InProcess g5Road = "in process (DispatchLocalExecute)"
)

// g5Find dispatches a find for typeFilter under a root this peer minted for
// the caller with grants, by road, and returns the status and code. On the
// wire the EXECUTE is signed and verified; in process the root is the
// caller capability an SDK entry supplies.
func g5Find(t *testing.T, grants []types.GrantEntry, typeFilter string, road g5Road) (uint, string) {
	t.Helper()
	localKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	callerKP, _ := crypto.Generate()
	callerID, _ := callerKP.IdentityEntity()
	cs := store.NewMemoryContentStore()
	// The peer holds its own identity, as a running peer does: an in-process
	// caller capability's granter resolves against the store, not the envelope.
	if _, err := cs.Put(localID); err != nil {
		t.Fatal(err)
	}
	li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(localKP.PeerID()))
	maint := NewIndexMaintainer(cs)
	reg := handler.NewRegistry()
	reg.Register("system/query", NewHandler(maint.TypeIndex(), maint.ReverseHashIndex(), maint.PathLinkIndex(), cs))
	if err := protocol.SeedHandlersFromRegistry(cs, li, reg); err != nil {
		t.Fatal(err)
	}
	d := protocol.NewDispatcher(reg, cs, li, localKP, nil)

	root, err := types.CapabilityTokenData{
		Grants:    grants,
		Granter:   types.SingleSigGranter(localID.ContentHash),
		Grantee:   callerID.ContentHash,
		CreatedAt: capability.FreshnessNow() - 1000,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	if err := capability.RecordIssuance(cs, li.Set, root); err != nil {
		t.Fatal(err)
	}
	sig, err := types.SignatureData{Target: root.ContentHash, Signer: localID.ContentHash, Signature: localKP.Sign(root.ContentHash.Bytes())}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	params, err := types.QueryExpressionData{TypeFilter: typeFilter}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	uri := entity.PathToURI("/" + string(localKP.PeerID()) + "/system/query")
	if road == g5InProcess {
		resp, err := d.DispatchLocalExecute(context.Background(), protocol.LocalExecuteRequest{
			URI: uri, Operation: "find", Params: params,
			CallerCapability: root,
			Author:           callerKP.PeerID(), AuthorHash: callerID.ContentHash,
			RequestID: "g5-local",
		})
		if err != nil {
			t.Fatal(err)
		}
		var code string
		if resp.Status != 200 {
			if e, err := types.ErrorDataFromEntity(resp.Result); err == nil {
				code = e.Code
			}
		}
		return resp.Status, code
	}
	env, err := protocol.CreateAuthenticatedExecute(callerKP, callerID, root, "g5", uri, "find", params, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []entity.Entity{root, localID, sig, callerID} {
		env.Include(e)
	}
	conn := protocol.NewConnectionState()
	conn.Completed = true
	conn.RemoteIdentityHash = callerID.ContentHash
	conn.RemotePeerID = callerKP.PeerID()
	// A session over a secure binding whose peer is the author: the request
	// is not carried, so it needs no deadline of its own.
	conn.SessionBinding = make([]byte, 32)
	conn.SessionChannel = "ecs"
	conn.SessionSecure = true
	resp, err := d.DispatchEnvelope(context.Background(), env, conn)
	if err != nil {
		t.Fatal(err)
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		t.Fatal(err)
	}
	var code string
	var re entity.Entity
	if rd.Status != 200 && ecf.Decode(rd.Result, &re) == nil {
		if e, err := types.ErrorDataFromEntity(re); err == nil {
			code = e.Code
		}
	}
	return rd.Status, code
}

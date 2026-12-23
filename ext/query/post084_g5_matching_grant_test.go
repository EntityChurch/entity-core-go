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
			st, code := g5Find(t, tc.grants)
			if st != tc.want || (st == 403 && code != "content_store_requires_type_scope") {
				t.Fatalf("find answered %d/%q, want %d (%s)", st, code, tc.want, tc.name)
			}
		})
	}
}

// g5Find dispatches a signed find under a root this peer minted for the
// caller with grants, and returns the status and code.
func g5Find(t *testing.T, grants []types.GrantEntry) (uint, string) {
	t.Helper()
	localKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	callerKP, _ := crypto.Generate()
	callerID, _ := callerKP.IdentityEntity()
	cs := store.NewMemoryContentStore()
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
	params, err := types.QueryExpressionData{TypeFilter: "app/user"}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	uri := entity.PathToURI("/" + string(localKP.PeerID()) + "/system/query")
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

package continuation

import (
	"context"
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// installTestEnv holds the identities and the handler/context needed for
// install tests. writer is the EXECUTE author (who sees their identity hash
// threaded into hctx.AuthorHash).
type installTestEnv struct {
	h       *Handler
	hctx    *handler.HandlerContext
	writer  entity.Entity // identity entity for the writer
	other   entity.Entity // a separate identity (for adversary scenarios)
	handler entity.Entity // this peer's identity: the grantee, granted by the armer
}

func newInstallEnv(t *testing.T) *installTestEnv {
	t.Helper()
	writerKP, _ := crypto.Generate()
	otherKP, _ := crypto.Generate()
	handlerKP, _ := crypto.Generate()
	writerID, _ := writerKP.IdentityEntity()
	otherID, _ := otherKP.IdentityEntity()
	handlerID, _ := handlerKP.IdentityEntity()

	hctx := newTestContext()
	hctx.AuthorHash = writerID.ContentHash
	hctx.LocalPeerID = writerKP.PeerID()
	hctx.Included[writerID.ContentHash] = writerID
	hctx.Included[otherID.ContentHash] = otherID
	hctx.Included[handlerID.ContentHash] = handlerID
	// The grantee the deferred dispatch runs under is this peer, granted by
	// the armer (CONTINUATION §4.2 case 3; core §6.8 row 1): a leaf granted
	// to anyone else is a third party's and refused at install.
	hctx.LocalIdentityHash = handlerID.ContentHash

	return &installTestEnv{
		h:       NewHandler(),
		hctx:    hctx,
		writer:  writerID,
		other:   otherID,
		handler: handlerID,
	}
}

// makeCap builds a cap entity with the given granter/grantee and optional parent,
// puts it in the envelope's Included map, and returns the entity.
func (env *installTestEnv) makeCap(t *testing.T, granter, grantee hash.Hash, parent *hash.Hash) entity.Entity {
	t.Helper()
	capData := types.CapabilityTokenData{
		Grants: []types.GrantEntry{
			{
				Handlers:   types.CapabilityScope{Include: []string{"*"}},
				Resources:  types.CapabilityScope{Include: []string{"*"}},
				Operations: types.CapabilityScope{Include: []string{"put"}},
			},
		},
		Granter:   types.SingleSigGranter(granter),
		Grantee:   grantee,
		Parent:    parent,
		CreatedAt: 1000,
	}
	capEnt, err := capData.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	env.hctx.Included[capEnt.ContentHash] = capEnt
	return capEnt
}

// makeInstallRequest builds an install handler.Request. installPath is set
// in hctx.Resource per V7 §3.2 path-as-resource; contEnt is a
// system/continuation or system/continuation/join entity passed as params
// (one op, two accepted entity types — discriminated on params.type).
func makeInstallRequest(t *testing.T, hctx *handler.HandlerContext, installPath string, contEnt entity.Entity) *handler.Request {
	t.Helper()
	hctx.Resource = &types.ResourceTarget{Targets: []string{installPath}}
	return &handler.Request{
		Path:      "system/continuation",
		Operation: "install",
		Params:    contEnt,
		Context:   hctx,
	}
}

// makeForward builds a system/continuation entity with the given fields.
func makeForward(t *testing.T, target, op string, dispatchCap hash.Hash) entity.Entity {
	t.Helper()
	ent, err := types.ContinuationData{
		Target:             target,
		Operation:          op,
		DispatchCapability: dispatchCap,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return ent
}

// makeJoin builds a system/continuation/join entity with the given fields.
func makeJoin(t *testing.T, target, op string, dispatchCap hash.Hash, expected []string) entity.Entity {
	t.Helper()
	ent, err := types.ContinuationJoinData{
		Expected:           expected,
		Target:             target,
		Operation:          op,
		DispatchCapability: dispatchCap,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return ent
}

func TestInstallForwardWriterIsRootGranter(t *testing.T) {
	// System-handler-equivalent case: writer (local peer) is the granter
	// of the embedded cap. Should succeed.
	env := newInstallEnv(t)
	cap := env.makeCap(t, env.writer.ContentHash, env.handler.ContentHash, nil)

	cont := makeForward(t, "/peer/system/tree", "put", cap.ContentHash)
	resp, err := env.h.handleInstall(context.Background(),
		makeInstallRequest(t, env.hctx, "/peer/system/continuation/test1", cont))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 200 {
		t.Fatalf("expected 200, got %d (result type %s)", resp.Status, resp.Result.Type)
	}

	// Verify the continuation entity landed at the path.
	storedHash, ok := env.hctx.LocationIndex.Get("/peer/system/continuation/test1")
	if !ok {
		t.Fatal("install did not write to tree")
	}
	storedEnt, ok := env.hctx.Store.Get(storedHash)
	if !ok {
		t.Fatal("continuation entity not in store")
	}
	if storedEnt.Type != types.TypeContinuation {
		t.Fatalf("expected stored type %s, got %s", types.TypeContinuation, storedEnt.Type)
	}
}

func TestInstallForwardAdversaryRejected(t *testing.T) {
	// Finding 3 case: cap has granter=other, grantee=handler. Writer is not
	// in the granter chain. R1 rejects with 403 embedded_cap_unauthorized.
	env := newInstallEnv(t)
	cap := env.makeCap(t, env.other.ContentHash, env.handler.ContentHash, nil)

	cont := makeForward(t, "/peer/system/tree", "put", cap.ContentHash)
	resp, err := env.h.handleInstall(context.Background(),
		makeInstallRequest(t, env.hctx, "/peer/system/continuation/finding3", cont))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 403 {
		t.Fatalf("expected 403, got %d", resp.Status)
	}
	errData, _ := types.ErrorDataFromEntity(resp.Result)
	if errData.Code != "embedded_cap_unauthorized" {
		t.Fatalf("expected embedded_cap_unauthorized, got %q", errData.Code)
	}

	// Tree should not have been written.
	if _, ok := env.hctx.LocationIndex.Get("/peer/system/continuation/finding3"); ok {
		t.Fatal("install should not have written to tree on rejection")
	}
}

func TestInstallForwardAttenuatedChainAccepted(t *testing.T) {
	// Re-attenuation pattern: root issued by other to writer, leaf issued by
	// writer to handler. Writer is leaf granter → R1 passes.
	env := newInstallEnv(t)
	root := env.makeCap(t, env.other.ContentHash, env.writer.ContentHash, nil)
	rootHash := root.ContentHash
	leaf := env.makeCap(t, env.writer.ContentHash, env.handler.ContentHash, &rootHash)

	cont := makeForward(t, "/peer/system/tree", "put", leaf.ContentHash)
	resp, err := env.h.handleInstall(context.Background(),
		makeInstallRequest(t, env.hctx, "/peer/system/continuation/atten", cont))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 200 {
		t.Fatalf("expected 200, got %d", resp.Status)
	}
}

// The armer as a strict MIDDLE granter is not the armer's authority: the
// leaf below it was granted by someone else (core §6.8 row 1; arch
// A-25o-2). This test asserted the opposite, the in-chain rule, until the
// third-party fix; the cross-peer shape it protected is the next test.
func TestInstallMidChainGranterIsNotTheArmersAuthority(t *testing.T) {
	env := newInstallEnv(t)

	interKP, _ := crypto.Generate()
	interID, _ := interKP.IdentityEntity()
	env.hctx.Included[interID.ContentHash] = interID

	// root:  other  -> writer
	// mid:   writer -> intermediate
	// leaf:  inter  -> this peer   (leaf granter is not the armer)
	root := env.makeCap(t, env.other.ContentHash, env.writer.ContentHash, nil)
	rootHash := root.ContentHash
	mid := env.makeCap(t, env.writer.ContentHash, interID.ContentHash, &rootHash)
	midHash := mid.ContentHash
	leaf := env.makeCap(t, interID.ContentHash, env.handler.ContentHash, &midHash)

	assertInstallStatus(t, env, leaf, "midchain", 403, "capability_denied")
}

// The cross-peer shape (CONTINUATION §4.2 case 3): B-rooted, B grants the
// armer, and the armer re-attenuates to this peer. Rooted elsewhere, so a
// chain-ROOT check would refuse it; the armer granted the leaf, so it lands.
func TestInstallCrossPeerShapeArmerGrantsThisPeer(t *testing.T) {
	env := newInstallEnv(t)
	root := env.makeCap(t, env.other.ContentHash, env.writer.ContentHash, nil)
	rootHash := root.ContentHash
	leaf := env.makeCap(t, env.writer.ContentHash, env.handler.ContentHash, &rootHash)

	assertInstallStatus(t, env, leaf, "case3", 200, "")
}

// A third party's token: granted to neither the armer nor this peer, even
// when the armer granted it (arch A-25o-2; the wire row is
// continuations.dispatch_capability_third_party_grantee_never_dispatches).
func TestInstallThirdPartyGranteeRefused(t *testing.T) {
	env := newInstallEnv(t)
	byArmer := env.makeCap(t, env.writer.ContentHash, env.other.ContentHash, nil)
	assertInstallStatus(t, env, byArmer, "third-by-armer", 403, "capability_denied")

	// Granted to the third party below the armer: the armer is in the chain
	// as a granter, which is what the in-chain check alone admitted.
	root := env.makeCap(t, env.writer.ContentHash, env.other.ContentHash, nil)
	rootHash := root.ContentHash
	below := env.makeCap(t, env.other.ContentHash, env.other.ContentHash, &rootHash)
	assertInstallStatus(t, env, below, "third-below-armer", 403, "capability_denied")
}

func assertInstallStatus(t *testing.T, env *installTestEnv, dispatchCap entity.Entity, name string, status uint, code string) {
	t.Helper()
	cont := makeForward(t, "/peer/system/tree", "put", dispatchCap.ContentHash)
	resp, err := env.h.handleInstall(context.Background(),
		makeInstallRequest(t, env.hctx, "/peer/system/continuation/"+name, cont))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if uint(resp.Status) != status {
		errData, _ := types.ErrorDataFromEntity(resp.Result)
		t.Fatalf("%s: got %d %q, want %d %q", name, resp.Status, errData.Code, status, code)
	}
	if code != "" {
		errData, _ := types.ErrorDataFromEntity(resp.Result)
		if errData.Code != code {
			t.Fatalf("%s: code %q, want %q", name, errData.Code, code)
		}
	}
}

func TestInstallChainUnreachable(t *testing.T) {
	// Leaf cap references a parent that's not in envelope or store. Helper
	// returns ErrChainUnreachable; handler surfaces 404 chain_unreachable.
	env := newInstallEnv(t)
	missingParent := hash.Hash{Algorithm: hash.AlgorithmSHA256}
	for i := 0; i < hash.SHA256DigestSize; i++ {
		missingParent.Digest[i] = byte(i + 1)
	}
	leaf := env.makeCap(t, env.other.ContentHash, env.handler.ContentHash, &missingParent)

	cont := makeForward(t, "/peer/system/tree", "put", leaf.ContentHash)
	resp, err := env.h.handleInstall(context.Background(),
		makeInstallRequest(t, env.hctx, "/peer/system/continuation/unreach", cont))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 404 {
		t.Fatalf("expected 404, got %d", resp.Status)
	}
	errData, _ := types.ErrorDataFromEntity(resp.Result)
	if errData.Code != "chain_unreachable" {
		t.Fatalf("expected chain_unreachable, got %q", errData.Code)
	}
}

func TestInstallDispatchCapNotFound(t *testing.T) {
	// Install request references a cap hash that's not in envelope or store.
	env := newInstallEnv(t)
	bogus := hash.Hash{Algorithm: hash.AlgorithmSHA256}
	for i := 0; i < hash.SHA256DigestSize; i++ {
		bogus.Digest[i] = byte(i + 7)
	}

	cont := makeForward(t, "/peer/system/tree", "put", bogus)
	resp, err := env.h.handleInstall(context.Background(),
		makeInstallRequest(t, env.hctx, "/peer/system/continuation/missing", cont))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 404 {
		t.Fatalf("expected 404, got %d", resp.Status)
	}
	errData, _ := types.ErrorDataFromEntity(resp.Result)
	if errData.Code != "dispatch_capability_not_found" {
		t.Fatalf("expected dispatch_capability_not_found, got %q", errData.Code)
	}
}

func TestInstallJoinAccepted(t *testing.T) {
	// Join continuation install with writer-issued cap. Should produce a
	// system/continuation/join entity at the path.
	env := newInstallEnv(t)
	cap := env.makeCap(t, env.writer.ContentHash, env.handler.ContentHash, nil)

	join := makeJoin(t, "/peer/system/tree", "put", cap.ContentHash, []string{"a", "b"})
	resp, err := env.h.handleInstall(context.Background(),
		makeInstallRequest(t, env.hctx, "/peer/system/continuation/join1", join))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 200 {
		t.Fatalf("expected 200, got %d", resp.Status)
	}

	storedHash, _ := env.hctx.LocationIndex.Get("/peer/system/continuation/join1")
	storedEnt, _ := env.hctx.Store.Get(storedHash)
	if storedEnt.Type != types.TypeContinuationJoin {
		t.Fatalf("expected join type, got %s", storedEnt.Type)
	}
}

func TestInstallJoinAdversaryRejected(t *testing.T) {
	// Join variant of Finding 3 (proposal §10 row 10).
	env := newInstallEnv(t)
	cap := env.makeCap(t, env.other.ContentHash, env.handler.ContentHash, nil)

	join := makeJoin(t, "/peer/system/tree", "put", cap.ContentHash, []string{"a", "b"})
	resp, err := env.h.handleInstall(context.Background(),
		makeInstallRequest(t, env.hctx, "/peer/system/continuation/join-adv", join))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 403 {
		t.Fatalf("expected 403, got %d", resp.Status)
	}
}

func TestInstallMissingFields(t *testing.T) {
	env := newInstallEnv(t)
	cap := env.makeCap(t, env.writer.ContentHash, env.handler.ContentHash, nil)
	tests := []struct {
		name    string
		cont    types.ContinuationData
		wantMsg string
	}{
		{
			"no target",
			types.ContinuationData{Operation: "put", DispatchCapability: cap.ContentHash},
			"forward continuation requires target and operation",
		},
		{
			"no operation",
			types.ContinuationData{Target: "x", DispatchCapability: cap.ContentHash},
			"forward continuation requires target and operation",
		},
		{
			"no dispatch_capability",
			types.ContinuationData{Target: "x", Operation: "put"},
			"continuation requires dispatch_capability",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ent, err := tt.cont.ToEntity()
			if err != nil {
				t.Fatalf("build continuation: %v", err)
			}
			resp, err := env.h.handleInstall(context.Background(),
				makeInstallRequest(t, env.hctx, "/p/x", ent))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if resp.Status != 400 {
				t.Fatalf("expected 400, got %d", resp.Status)
			}
			errData, _ := types.ErrorDataFromEntity(resp.Result)
			if !strings.Contains(errData.Message, tt.wantMsg) {
				t.Fatalf("expected message to contain %q, got %q", tt.wantMsg, errData.Message)
			}
		})
	}
}

// TestInstallResourceCardinality pins §3.3's cardinality on the EFFECTIVE set
// (§5.2, 0.8.2.20): install requires exactly one effective resource target, so
// an ABSENT resource is path_required (NOT the collapsed ambiguous_resource the
// pre-0.8.2.20 code emitted — that inverted the two remedies) and MORE THAN ONE
// is ambiguous_resource. A lone self-excluded target is the absent case.
func TestInstallResourceCardinality(t *testing.T) {
	mkReq := func(env *installTestEnv, res *types.ResourceTarget) *handler.Request {
		cap := env.makeCap(t, env.writer.ContentHash, env.handler.ContentHash, nil)
		cont := makeForward(t, "/peer/system/tree", "put", cap.ContentHash)
		env.hctx.Resource = res
		return &handler.Request{
			Path:      "system/continuation",
			Operation: "install",
			Params:    cont,
			Context:   env.hctx,
		}
	}
	cases := []struct {
		name     string
		resource *types.ResourceTarget
		wantCode string
	}{
		{"absent", nil, "path_required"},
		{"empty-targets", &types.ResourceTarget{}, "path_required"},
		{"self-excluded", &types.ResourceTarget{Targets: []string{"/peer/x"}, Exclude: []string{"/peer/x"}}, "path_required"},
		{"two-targets", &types.ResourceTarget{Targets: []string{"/peer/x", "/peer/y"}}, "ambiguous_resource"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newInstallEnv(t)
			resp, err := env.h.handleInstall(context.Background(), mkReq(env, tc.resource))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if resp.Status != 400 {
				t.Fatalf("expected 400, got %d", resp.Status)
			}
			errData, _ := types.ErrorDataFromEntity(resp.Result)
			if errData.Code != tc.wantCode {
				t.Fatalf("expected %q, got %q", tc.wantCode, errData.Code)
			}
		})
	}
}

func TestInstallInvalidParamsType(t *testing.T) {
	env := newInstallEnv(t)
	// Pass a non-continuation entity as params — should reject 400 invalid_params.
	bogus, _ := types.ContinuationAdvanceRequestData{}.ToEntity()
	resp, err := env.h.handleInstall(context.Background(),
		makeInstallRequest(t, env.hctx, "/peer/system/continuation/bogus", bogus))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Status != 400 {
		t.Fatalf("expected 400, got %d", resp.Status)
	}
	errData, _ := types.ErrorDataFromEntity(resp.Result)
	if errData.Code != "invalid_params" {
		t.Fatalf("expected invalid_params, got %q", errData.Code)
	}
}

// Note: the prior TestInstallJoinWithResultTransformRejected case is
// structurally impossible after the wrapper elimination —
// system/continuation/join has no result_transform field, so a join entity
// can never carry one.

func TestInstallPersistsChainToStore(t *testing.T) {
	// After successful install, the embedded cap and its full chain MUST be
	// in the local store (proposal §2 chain-entity persistence).
	env := newInstallEnv(t)
	root := env.makeCap(t, env.other.ContentHash, env.writer.ContentHash, nil)
	rootHash := root.ContentHash
	leaf := env.makeCap(t, env.writer.ContentHash, env.handler.ContentHash, &rootHash)

	cont := makeForward(t, "/peer/system/tree", "put", leaf.ContentHash)
	resp, err := env.h.handleInstall(context.Background(),
		makeInstallRequest(t, env.hctx, "/peer/system/continuation/persist", cont))
	if err != nil || resp.Status != 200 {
		t.Fatalf("install failed: status=%d err=%v", resp.Status, err)
	}
	if _, ok := env.hctx.Store.Get(leaf.ContentHash); !ok {
		t.Fatal("leaf cap not persisted to local store")
	}
	if _, ok := env.hctx.Store.Get(rootHash); !ok {
		t.Fatal("root cap not persisted to local store")
	}
}

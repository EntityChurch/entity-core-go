package interop

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/cmd/internal/validate"
	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	ecerrors "go.entitychurch.org/entity-core-go/core/errors"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
	extcapability "go.entitychurch.org/entity-core-go/ext/capability"
)

// Core post-0.8.3.33 -K §8, driven from the contract over the wire against an
// in-process peer and an injected restart: the same key, the tree lost (the
// default --storage memory posture, keystone F271). Before -K the restart row
// answered 200 for a revoked token: root trust consulted nothing stored, so a
// token was its own evidence, and losing the tree lost only the markers.

const kDocPath = "test/k-doc"

type kPeer struct {
	p      *peer.Peer
	client *validate.PeerClient
	cancel context.CancelFunc
}

// startKPeer starts a memory-backed peer under kp and connects a client under
// clientKP. Its connection grant covers tree get/put and capability
// request/revoke, so the rows can mint and revoke a token of their own.
func startKPeer(t *testing.T, kp, clientKP crypto.Keypair, opts ...peer.Option) *kPeer {
	t.Helper()
	grants := []types.GrantEntry{
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"test/*"}},
			Operations: types.CapabilityScope{Include: []string{"get", "put"}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"request", "revoke"}},
		},
	}
	capH := extcapability.NewHandler()
	p, err := peer.New(append([]peer.Option{
		peer.WithIdentity(kp),
		peer.WithListenAddr("127.0.0.1:0"),
		peer.WithConnectionGrants(grants),
		peer.WithHandler("system/capability", capH),
	}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	capH.SetupAuthority(p.Keypair(), p.Identity())
	lctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	go func() { _ = p.ListenReady(lctx, ready) }()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("listener not ready")
	}
	client, err := validate.NewPeerClientWithKeypair(p.Addr().String(), clientKP)
	if err != nil {
		t.Fatal(err)
	}
	cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer ccancel()
	if err := client.Connect(cctx); err != nil {
		t.Fatal(err)
	}
	client.PerformHandshake(cctx)
	if !client.Connected() {
		t.Fatal("handshake failed")
	}
	kp2 := &kPeer{p: p, client: client, cancel: cancel}
	t.Cleanup(func() { kp2.stop() })
	return kp2
}

func (k *kPeer) stop() {
	if k.client != nil {
		k.client.Close()
	}
	if k.cancel != nil {
		k.cancel()
	}
	if k.p != nil {
		_ = k.p.Close()
	}
}

// heldToken is a token the client holds, with what presenting it needs.
type heldToken struct {
	cap, sig entity.Entity
	extras   map[hash.Hash]entity.Entity
}

func handshakeToken(t *testing.T, c *validate.PeerClient) heldToken {
	t.Helper()
	tok := heldToken{cap: c.CapEntity(), extras: map[hash.Hash]entity.Entity{}}
	for h, e := range c.AuthenticateIncluded() {
		if e.Type == types.TypeSignature {
			if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == tok.cap.ContentHash {
				tok.sig = e
				continue
			}
		}
		tok.extras[h] = e
	}
	if tok.sig.ContentHash.IsZero() {
		t.Fatal("the authenticate answer carries no signature over its token")
	}
	return tok
}

// requestToken mints a root through system/capability:request.
func requestToken(t *testing.T, c *validate.PeerClient) heldToken {
	t.Helper()
	return requestTokenTTL(t, c, nil)
}

// requestTokenTTL is requestToken with the request's ttl_ms.
func requestTokenTTL(t *testing.T, c *validate.PeerClient, ttlMs *uint64) heldToken {
	t.Helper()
	params, err := types.CapabilityRequestData{Grants: []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"test/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}}, TTLMs: ttlMs}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	env, _, err := c.SendExecute(context.Background(), "entity://"+string(c.RemotePeerID())+"/system/capability", "request", params, nil)
	if err != nil {
		t.Fatal(err)
	}
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil || rd.Status != 200 {
		st, code := statusCode(t, env)
		t.Fatalf("request: got (%d, %q), want 200", st, code)
	}
	var res entity.Entity
	if err := ecf.Decode(rd.Result, &res); err != nil {
		t.Fatal(err)
	}
	var g types.CapabilityGrantData
	if err := ecf.Decode(res.Data, &g); err != nil {
		t.Fatal(err)
	}
	tok := heldToken{extras: map[hash.Hash]entity.Entity{}}
	for h, e := range env.Included {
		switch {
		case h == g.Token:
			tok.cap = e
		case e.Type == types.TypeSignature:
			if sd, err := types.SignatureDataFromEntity(e); err == nil && sd.Target == g.Token {
				tok.sig = e
				continue
			}
			tok.extras[h] = e
		default:
			tok.extras[h] = e
		}
	}
	if tok.cap.ContentHash.IsZero() || tok.sig.ContentHash.IsZero() {
		t.Fatal("request answer does not carry its token and signature")
	}
	return tok
}

func revokeToken(t *testing.T, c *validate.PeerClient, tok heldToken) {
	t.Helper()
	params, err := types.CapabilityRevokeRequestData{Token: tok.cap.ContentHash, Reason: "k-row"}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	env, _, err := c.SendExecute(context.Background(), "entity://"+string(c.RemotePeerID())+"/system/capability", "revoke", params,
		&types.ResourceTarget{Targets: []string{capability.RevocationPathFor(tok.cap.ContentHash)}})
	if err != nil {
		t.Fatal(err)
	}
	if st, code := statusCode(t, env); st != 200 {
		t.Fatalf("revoke: got (%d, %q), want 200", st, code)
	}
}

// present reads kDocPath under tok on c's session.
func present(t *testing.T, c *validate.PeerClient, tok heldToken) (uint, string) {
	t.Helper()
	return presentAt(t, c, tok, kDocPath)
}

// presentAt reads path under tok on c's session.
func presentAt(t *testing.T, c *validate.PeerClient, tok heldToken, path string) (uint, string) {
	t.Helper()
	params, res, err := tree.CreateGetRequest(path, "entity")
	if err != nil {
		t.Fatal(err)
	}
	env, _, err := c.SendExecuteWithCap(context.Background(), "entity://"+string(c.RemotePeerID())+"/system/tree", "get",
		params, res, tok.cap, tok.sig, tok.extras)
	if err != nil {
		t.Fatal(err)
	}
	return statusCode(t, env)
}

func putDoc(t *testing.T, c *validate.PeerClient) {
	t.Helper()
	raw, _ := ecf.Encode(map[string]string{"k": "doc"})
	doc, _ := entity.NewEntity("primitive/any", raw)
	if _, err := c.TreePut(context.Background(), kDocPath, doc); err != nil {
		t.Fatal(err)
	}
}

// TestKARestartUnderTheSameKeyHonorsNothingIssuedBefore is -K §8's restart
// pair: after a restart that keeps the key and loses the tree, a token issued
// before it is refused 403 capability_denied, revoked or not.
func TestKARestartUnderTheSameKeyHonorsNothingIssuedBefore(t *testing.T) {
	kp, _ := crypto.Generate()
	clientKP, _ := crypto.Generate()

	before := startKPeer(t, kp, clientKP)
	putDoc(t, before.client)
	hs := handshakeToken(t, before.client)
	unrevoked := requestToken(t, before.client)
	revoked := requestToken(t, before.client)
	if st, code := present(t, before.client, hs); st != 200 {
		t.Fatalf("control, the handshake token before the restart: got (%d, %q), want 200", st, code)
	}
	if st, code := present(t, before.client, unrevoked); st != 200 {
		t.Fatalf("control, a requested token before the restart: got (%d, %q), want 200", st, code)
	}
	revokeToken(t, before.client, revoked)
	if st, code := present(t, before.client, revoked); st != 403 || code != "capability_revoked" {
		t.Fatalf("a revoked token before the restart: got (%d, %q), want 403 capability_revoked", st, code)
	}
	before.stop()

	// The restart: the same key, a new memory store.
	after := startKPeer(t, kp, clientKP)
	putDoc(t, after.client)
	for _, row := range []struct {
		name string
		tok  heldToken
	}{
		{"the handshake token issued before it", hs},
		{"an unrevoked requested token issued before it", unrevoked},
		{"a revoked token whose marker the restart lost", revoked},
	} {
		if st, code := present(t, after.client, row.tok); st != 403 || code != "capability_denied" {
			t.Errorf("after the restart, %s: got (%d, %q), want 403 capability_denied — the peer holds no record of it", row.name, st, code)
		}
	}
	// Control: what the restarted peer issued itself is honored.
	if st, code := present(t, after.client, handshakeToken(t, after.client)); st != 200 {
		t.Fatalf("control, the token the restarted peer issued: got (%d, %q), want 200", st, code)
	}
}

// TestKBADroppedRecordIsRefused: a peer MAY drop a record at any time, and the
// root is then refused at this peer (§5.1) — not revoked, refused.
func TestKBADroppedRecordIsRefused(t *testing.T) {
	kp, _ := crypto.Generate()
	clientKP, _ := crypto.Generate()
	k := startKPeer(t, kp, clientKP)
	putDoc(t, k.client)
	tok := requestToken(t, k.client)
	if st, code := present(t, k.client, tok); st != 200 {
		t.Fatalf("control: got (%d, %q), want 200", st, code)
	}
	if _, ok, err := k.p.LocationIndex().Remove(capability.IssuancePathFor(tok.cap.ContentHash)); err != nil || !ok {
		t.Fatal("the requested token has no issuance record to drop — request wrote none (K3)")
	}
	if st, code := present(t, k.client, tok); st != 403 || code != "capability_denied" {
		t.Fatalf("a root whose record was dropped: got (%d, %q), want 403 capability_denied", st, code)
	}
}

// TestKCARecordCannotUnrevoke: re-binding the record of a marked root leaves
// it revoked (K4).
func TestKCARecordCannotUnrevoke(t *testing.T) {
	kp, _ := crypto.Generate()
	clientKP, _ := crypto.Generate()
	k := startKPeer(t, kp, clientKP)
	putDoc(t, k.client)
	tok := requestToken(t, k.client)
	revokeToken(t, k.client, tok)
	if err := capability.RecordIssuance(k.p.Store(), k.p.LocationIndex().Set, tok.cap); err != nil {
		t.Fatal(err)
	}
	if !capability.HoldsIssuanceRecord(k.p.LocationIndex(), tok.cap.ContentHash) {
		t.Fatal("setup: the record is not bound")
	}
	if st, code := present(t, k.client, tok); st != 403 || code != "capability_revoked" {
		t.Fatalf("a marked root with its record re-bound: got (%d, %q), want 403 capability_revoked", st, code)
	}
}

// TestKDAMarkedRootWithItsRecordDroppedAnswersRevoked: -K DRAFT 2 §3.3 and §8.
// A peer MAY drop a record at any time; a root that also carries a marker is
// revoked, and says so. The record check runs in the chain step, ahead of
// revocation, so before the pin a revoked root whose record was dropped
// answered 403 capability_denied.
func TestKDAMarkedRootWithItsRecordDroppedAnswersRevoked(t *testing.T) {
	kp, _ := crypto.Generate()
	clientKP, _ := crypto.Generate()
	k := startKPeer(t, kp, clientKP)
	putDoc(t, k.client)
	tok := requestToken(t, k.client)
	revokeToken(t, k.client, tok)
	if _, ok, err := k.p.LocationIndex().Remove(capability.IssuancePathFor(tok.cap.ContentHash)); err != nil || !ok {
		t.Fatalf("drop the record: ok=%v err=%v — revoke must not unbind it (DRAFT 2 deletes that MAY)", ok, err)
	}
	if st, code := present(t, k.client, tok); st != 403 || code != "capability_revoked" {
		t.Fatalf("a marked root with its record dropped: got (%d, %q), want 403 capability_revoked, never capability_denied", st, code)
	}
}

// failingListIndex is a memory index whose checked listing under failPrefix
// returns the entries it read before the store "failed" — the shape of a
// SQLite iteration cut short (rows.Err) — and the error.
type failingListIndex struct {
	*store.MemoryLocationIndex
	failPrefix string
}

func (f failingListIndex) ListErr(prefix string) ([]store.LocationEntry, error) {
	entries := f.MemoryLocationIndex.List(prefix)
	if strings.Contains(prefix, f.failPrefix) {
		if len(entries) > 1 {
			entries = entries[:1]
		}
		return entries, fmt.Errorf("%w: injected: iteration stopped partway", ecerrors.ErrStorage)
	}
	return entries, nil
}

// TestKEAListingWhoseReadFailsPartwayIsStorageError: -K DRAFT 2 §11.1 and §8.
// A listing (system/tree:get on a prefix) whose store read fails partway
// answers 500 storage_error, never a shorter 200: a shortened listing is an
// answer of absence (these are all the children) for a read that did not
// happen. Control: the same listing over an index that reads in full is 200.
func TestKEAListingWhoseReadFailsPartwayIsStorageError(t *testing.T) {
	kp, _ := crypto.Generate()
	clientKP, _ := crypto.Generate()
	idx := failingListIndex{MemoryLocationIndex: store.NewMemoryLocationIndex(), failPrefix: "test/k-list/"}
	k := startKPeer(t, kp, clientKP, peer.WithLocationIndex(idx))
	raw, _ := ecf.Encode(map[string]string{"k": "doc"})
	doc, _ := entity.NewEntity("primitive/any", raw)
	for _, p := range []string{"test/k-list/a", "test/k-list/b", "test/k-list/c", "test/k-other/a"} {
		if _, err := k.client.TreePut(context.Background(), p, doc); err != nil {
			t.Fatal(err)
		}
	}
	list := func(prefix string) (uint, string) {
		params, res, err := tree.CreateGetRequest(prefix, "") // a listing takes no mode; "listing" is not a value -41-A Z6 lets through
		if err != nil {
			t.Fatal(err)
		}
		env, _, err := k.client.SendExecute(context.Background(), "entity://"+string(k.client.RemotePeerID())+"/system/tree", "get", params, res)
		if err != nil {
			t.Fatal(err)
		}
		return statusCode(t, env)
	}
	if st, code := list("test/k-other/"); st != 200 {
		t.Fatalf("control, a listing read in full: got (%d, %q), want 200", st, code)
	}
	if st, code := list("test/k-list/"); st != 500 || code != "storage_error" {
		t.Fatalf("a listing whose store read failed partway: got (%d, %q), want 500 storage_error, never a shorter 200", st, code)
	}
}

// dropRecord unbinds tok's issuance record at k's peer, as a peer MAY (§5.1).
func dropRecord(t *testing.T, k *kPeer, tok heldToken) {
	t.Helper()
	if _, ok, err := k.p.LocationIndex().Remove(capability.IssuancePathFor(tok.cap.ContentHash)); err != nil || !ok {
		t.Fatalf("drop the record: ok=%v err=%v", ok, err)
	}
}

// TestKFAnExpiredRootWithItsRecordDroppedAnswersExpired: -K DRAFT 3 §8 (F277).
// The record is its own step after revocation, so validity answers first:
// under DRAFT 2 the record check sat in the chain step and an expired root
// whose record was dropped answered capability_denied.
func TestKFAnExpiredRootWithItsRecordDroppedAnswersExpired(t *testing.T) {
	if err := capability.SetSkew(0); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = capability.SetSkew(capability.DefaultSkewMs) }()
	kp, _ := crypto.Generate()
	clientKP, _ := crypto.Generate()
	k := startKPeer(t, kp, clientKP)
	putDoc(t, k.client)
	ttl := uint64(1)
	tok := requestTokenTTL(t, k.client, &ttl)
	time.Sleep(10 * time.Millisecond)
	if st, code := present(t, k.client, tok); st != 403 || code != "capability_expired" {
		t.Fatalf("control, an expired root with its record: got (%d, %q), want 403 capability_expired", st, code)
	}
	dropRecord(t, k, tok)
	if st, code := present(t, k.client, tok); st != 403 || code != "capability_expired" {
		t.Fatalf("an expired root with its record dropped: got (%d, %q), want 403 capability_expired — the code must not depend on the record", st, code)
	}
}

// TestKGAnOutOfScopeRevokedRootAnswersScopesCode: -K DRAFT 3 §8 (F278). Scope
// runs before revocation and the record, so a revoked root presented outside
// its scope answers scope's code, with its record held and with it dropped.
// Under DRAFT 2's pin it answered capability_denied with the record and
// capability_revoked without it.
func TestKGAnOutOfScopeRevokedRootAnswersScopesCode(t *testing.T) {
	kp, _ := crypto.Generate()
	clientKP, _ := crypto.Generate()
	k := startKPeer(t, kp, clientKP)
	putDoc(t, k.client)
	tok := requestToken(t, k.client) // tree get on test/*
	revokeToken(t, k.client, tok)
	const outside = "other/k-doc"
	held, heldCode := presentAt(t, k.client, tok, outside)
	if held != 403 || heldCode != "capability_denied" {
		t.Fatalf("an out-of-scope revoked root, record held: got (%d, %q), want scope's 403 capability_denied", held, heldCode)
	}
	dropRecord(t, k, tok)
	if st, code := presentAt(t, k.client, tok, outside); st != held || code != heldCode {
		t.Fatalf("an out-of-scope revoked root, record dropped: got (%d, %q), want (%d, %q) as with the record held", st, code, held, heldCode)
	}
	// In scope, the marker still answers, with the record dropped (DRAFT 2's row, unchanged).
	if st, code := present(t, k.client, tok); st != 403 || code != "capability_revoked" {
		t.Fatalf("an in-scope revoked root, record dropped: got (%d, %q), want 403 capability_revoked", st, code)
	}
}

// slowClock is a freshness clock that advances one millisecond every `per`
// reads, so a restart and a re-authentication land in the same millisecond
// unless something waits for the clock — the timing keystone's F280 needed by
// luck, made certain.
func slowClock(base uint64, per uint64) func() uint64 {
	var mu sync.Mutex
	var reads uint64
	return func() uint64 {
		mu.Lock()
		defer mu.Unlock()
		reads++
		return base + reads/per
	}
}

// TestKHAPostRestartRootIsDistinctAndAPreRestartChildIsRefused: -K DRAFT 3 §8
// (F280). A memory-only peer restarts under the same key; the same holder
// re-authenticates in the restart's first millisecond and is issued a root
// again. The new root differs from the old, so a child the holder delegated
// to a third party before the restart is refused: nothing re-admits it.
func TestKHAPostRestartRootIsDistinctAndAPreRestartChildIsRefused(t *testing.T) {
	restore := capability.SetFreshnessClock(slowClock(capability.FreshnessNow(), 100_000))
	defer restore()
	kp, _ := crypto.Generate()
	holderKP, _ := crypto.Generate()
	thirdKP, _ := crypto.Generate()

	before := startKPeer(t, kp, holderKP)
	putDoc(t, before.client)
	root := handshakeToken(t, before.client)

	third := startKPeerClient(t, before, thirdKP)
	child := delegateTo(t, before.client, root, third.IdentityEntity())
	if st, code := present(t, third, child); st != 200 {
		t.Fatalf("control, the third party's child before the restart: got (%d, %q), want 200", st, code)
	}
	third.Close()
	before.stop()

	after := startKPeer(t, kp, holderKP)
	again := handshakeToken(t, after.client)
	if again.cap.ContentHash == root.cap.ContentHash {
		t.Fatalf("the root issued after the restart is byte-identical to the one issued before it (%s): its new record re-admits every pre-restart child (§3.4)", root.cap.ContentHash)
	}
	putDoc(t, after.client)
	third2 := startKPeerClient(t, after, thirdKP)
	if st, code := present(t, third2, child); st != 403 || code != "capability_denied" {
		t.Fatalf("after the restart, the third party's child delegated before it: got (%d, %q), want 403 capability_denied", st, code)
	}
}

// startKPeerClient connects one more client under kp to k's peer.
func startKPeerClient(t *testing.T, k *kPeer, kp crypto.Keypair) *validate.PeerClient {
	t.Helper()
	c, err := validate.NewPeerClientWithKeypair(k.p.Addr().String(), kp)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	c.PerformHandshake(ctx)
	if !c.Connected() {
		t.Fatal("handshake failed")
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// delegateTo mints, as c's identity, a child of root for grantee: root's
// grants, expiring with its parent. It carries root, root's signature
// and what root's chain resolves through.
func delegateTo(t *testing.T, c *validate.PeerClient, root heldToken, grantee entity.Entity) heldToken {
	t.Helper()
	rd, err := types.CapabilityTokenDataFromEntity(root.cap)
	if err != nil {
		t.Fatal(err)
	}
	parent := root.cap.ContentHash
	holder := c.IdentityEntity()
	// §PR-8: a link's relative patterns name its own granter's namespace, so a
	// child granted by the holder names the issuer's paths absolutely.
	qualify := func(sc types.CapabilityScope) types.CapabilityScope {
		out := sc
		out.Include = nil
		for _, p := range sc.Include {
			if !strings.HasPrefix(p, "/") {
				p = "/" + string(c.RemotePeerID()) + "/" + p
			}
			out.Include = append(out.Include, p)
		}
		return out
	}
	var grants []types.GrantEntry
	for _, g := range rd.Grants {
		g.Handlers, g.Resources = qualify(g.Handlers), qualify(g.Resources)
		grants = append(grants, g)
	}
	cd := types.CapabilityTokenData{
		Grants:    grants,
		Granter:   types.SingleSigGranter(holder.ContentHash),
		Grantee:   grantee.ContentHash,
		Parent:    &parent,
		CreatedAt: rd.CreatedAt,
		ExpiresAt: rd.ExpiresAt,
	}
	capEnt, err := cd.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	kp := c.Keypair()
	sigEnt, err := types.SignatureData{
		Target:    capEnt.ContentHash,
		Signer:    holder.ContentHash,
		Signature: kp.Sign(capEnt.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	extras := map[hash.Hash]entity.Entity{
		root.cap.ContentHash: root.cap,
		root.sig.ContentHash: root.sig,
		holder.ContentHash:   holder,
	}
	for h, e := range root.extras {
		extras[h] = e
	}
	return heldToken{cap: capEnt, sig: sigEnt, extras: extras}
}

package validate

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/capability"
	"go.entitychurch.org/entity-core-go/ext/handlers"
)

// sessionDefaultsForTest runs the client in session mode for one test and
// puts the package's globals back after it.
func sessionDefaultsForTest(t *testing.T) {
	t.Helper()
	mode, defaults := SessionMode, types.ExecuteDefaults
	EnableSessionDefaults()
	t.Cleanup(func() { SessionMode, types.ExecuteDefaults = mode, defaults })
}

// post084Peer is an in-process open-access peer built from this tree, with
// the capability and handler extensions armed, and a session client on it.
func post084Peer(t *testing.T) (string, *PeerClient, context.Context) {
	t.Helper()
	_, addr, client, ctx := post084PeerP(t)
	return addr, client, ctx
}

// post084PeerP is post084Peer, with the peer itself.
func post084PeerP(t *testing.T) (*peer.Peer, string, *PeerClient, context.Context) {
	t.Helper()
	sessionDefaultsForTest(t)
	capH := capability.NewHandler()
	hH := handlers.NewHandler()
	p := startOrderPeer(t, peer.WithSession(true), peer.WithHandler("system/capability", capH), peer.WithHandler("system/handler", hH))
	capH.SetupAuthority(p.Keypair(), p.Identity())
	hH.SetupAuthority(p.Keypair(), p.Identity())
	addr := p.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	client, err := NewPeerClient(addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	for _, c := range client.PerformHandshake(ctx) {
		if c.Severity == Fail {
			t.Fatalf("handshake: %s: %s", c.Name, c.Message)
		}
	}
	return p, addr, client, ctx
}

// TestPost084RowsPassAgainstThisTree drives the rows this round added or
// changed — the shared client's bare renew, the carried party (which learns
// its grant from the authenticate), -A R4, -E E6 and R7's mid-link row —
// against this tree, and requires every one to PASS. A row that cannot pass
// against the kernel it was written beside is a harness defect, not a finding.
func TestPost084RowsPassAgainstThisTree(t *testing.T) {
	addr, client, ctx := post084Peer(t)

	for i := 0; i < 2; i++ {
		if err := client.Renew(ctx); err != nil {
			t.Fatalf("PeerClient.Renew #%d: %v", i+1, err)
		}
	}
	if _, _, err := client.TreeGet(ctx, securityAdmitPath); err != nil {
		t.Fatalf("the renewed token does not read %s: %v", securityAdmitPath, err)
	}

	a, err := newCarriedParty(addr)
	if err != nil {
		t.Fatalf("carried party: %v", err)
	}
	if tok, _, ok := responseGrantToken(a.rs.authResp); !ok || a.token.ContentHash != tok {
		t.Error("the carried party's token is not the one its authenticate delivered")
	}
	a.rs.close()

	s := NewCheckRunner(catSecurity)
	s.Declare("chain_mid_link_expiry_denied", "test")
	s.Run("chain_mid_link_expiry_denied", func() CheckOutcome { return toOutcome(probeChainMidLinkExpiryDenied(client)) })
	runPost084AERows(s, client, securityAdmitArmed(client))
	for _, c := range s.Results() {
		if c.Severity != Pass {
			t.Errorf("%s.%s: %s: %s", c.Category, c.Name, c.Severity, c.Message)
		}
	}
}

// TestFRowsPassAgainstThisTree drives core -F §6's rows, and Amendment 1's
// F-7 and F-8, against this tree. A mint here revokes nothing, a dropped
// record ends nothing built under its token, and a withdrawal names every
// root, so each row PASSes. F-4 needs the target to dial a harness peer,
// which this rig may not do, and is then inconclusive (a WARN), never a pass
// and never a FAIL. F-8 is driven through the target's own naming, which no
// peer exposes on the wire: here it is the peer's IssuedRootsFor, in process.
func TestFRowsPassAgainstThisTree(t *testing.T) {
	p, _, client, ctx := post084PeerP(t)
	client.rootNamer = peerRootNamer(p)
	r := NewCheckRunner(catSecurity)
	runFRows(ctx, r, client)
	for _, c := range r.Results() {
		if c.Name == rowF4Dialer && c.Severity == Warn {
			t.Logf("%s: %s", c.Name, c.Message)
			continue
		}
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
}

// TestGRowsPassAgainstThisTree drives core -G §6's wire rows against this
// tree: check_path_permission reads peers, so a grant scoped to another peer
// authorizes none of this peer's paths, and each row PASSes. Each row's
// control (B's peers absent) must reach the path, so a token the target
// refused at dispatch fails here rather than passing.
func TestGRowsPassAgainstThisTree(t *testing.T) {
	_, client, ctx := post084Peer(t)
	r := NewCheckRunner(catSecurity)
	runGRows(ctx, r, client)
	for _, c := range r.Results() {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
}

// TestHRowsPassAgainstThisTree drives core -H §6's wire rows, H-1 and H-2,
// against this tree: verify_capability_chain reads every collected link's
// type, so a presented entity or a parent link of another type is 403
// capability_denied, and each row PASSes. Each row's control (every link a
// system/capability/token, the same fields) must be served, so a row the
// target refuses for any other reason fails here rather than passing.
func TestHRowsPassAgainstThisTree(t *testing.T) {
	_, client, ctx := post084Peer(t)
	r := NewCheckRunner(catSecurity)
	runHRows(ctx, r, client)
	if n := len(r.Results()); n != 2 {
		t.Fatalf("%d H rows ran, want 2", n)
	}
	for _, c := range r.Results() {
		if c.Severity != Pass {
			t.Errorf("%s: %s: %s", c.Name, c.Severity, c.Message)
		}
	}
}

// TestGRowsUnderCoreProfileSkipAsProfileKeyed: under --profile core G-2 and
// G-3 (EXTENSION-TREE §9 operations) skip, and the gate's core pass accepts
// a skip only when HasFailures reads it as profile-keyed. A skip it does not
// recognize fails that pass (it did, at 8adbf74e: "V7 §9.0" without
// "v7.72"); G-1 is a core row and still passes.
func TestGRowsUnderCoreProfileSkipAsProfileKeyed(t *testing.T) {
	_, client, ctx := post084Peer(t)
	client.SetProfile(ProfileCore)
	r := NewCheckRunner(catSecurity)
	runGRows(ctx, r, client)
	for _, c := range r.Results() {
		switch {
		case c.Name == rowG1Listing && c.Severity != Pass:
			t.Errorf("%s under --profile core: %s: %s", c.Name, c.Severity, c.Message)
		case c.Name != rowG1Listing && (c.Severity != Skip || !isProfileKeyedSkip(c)):
			t.Errorf("%s under --profile core: %s, profile-keyed=%v: %s", c.Name, c.Severity, isProfileKeyedSkip(c), c.Message)
		}
	}
}

// peerRootNamer is F-8's naming for an in-process peer: core -F F3 as the
// peer implements it.
func peerRootNamer(p *peer.Peer) RootNamer {
	return func(_ context.Context, grantee hash.Hash) (map[hash.Hash]bool, error) {
		roots, err := p.IssuedRootsFor(grantee)
		if err != nil {
			return nil, err
		}
		out := make(map[hash.Hash]bool, len(roots))
		for _, h := range roots {
			out[h] = true
		}
		return out, nil
	}
}

// TestF8IsInconclusiveWithNoNaming: with no exposure to call, F-8 is a WARN
// marked INCONCLUSIVE, never a pass.
func TestF8IsInconclusiveWithNoNaming(t *testing.T) {
	_, client, ctx := post084Peer(t)
	out := probeF8WithdrawalReachesDropped(ctx, client)
	if out.severity != Warn || !strings.HasPrefix(out.message, "INCONCLUSIVE") {
		t.Fatalf("F-8 with no naming: %v %q, want an INCONCLUSIVE WARN", out.severity, out.message)
	}
}

// TestJudgeRedialFreshMintLeavesEarlierLive drives judgeRedial's fresh-mint
// arm, which no default run reaches: every kernel reuses on a same-scope
// redial, so only a peer that mints fresh (keystone's) took it, and there it
// still asserted the withdrawn replace-revoke (keystone -07-b). The entry
// changes between the two sessions, so the second mint is fresh. Under -F F1
// the earlier token is admitted (PASS); revoked by an operation, it is not
// (FAIL), so the verdict turns on the earlier token's liveness.
func TestJudgeRedialFreshMintLeavesEarlierLive(t *testing.T) {
	_, client, ctx := post084Peer(t)
	stamp := fStamp()
	redial := func() (*PeerClient, *PeerClient, heldToken) {
		t.Helper()
		kp, pattern, err := pIdentity()
		if err != nil {
			t.Fatal(err)
		}
		if err := pConfigure(ctx, client, pattern, fVariant(pWideGrants(), stamp, 0), nil); err != nil {
			t.Fatal(err)
		}
		z1, err := connectAsKeypair(ctx, client.addr, kp)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = z1.Close() })
		if err := pConfigure(ctx, client, pattern, fVariant(pWideGrants(), stamp, 1), nil); err != nil {
			t.Fatal(err)
		}
		z2, err := connectAsKeypair(ctx, client.addr, kp)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = z2.Close() })
		first := holdToken(z1)
		if z2.CapEntity().ContentHash == first.cap.ContentHash {
			t.Fatal("the redial after the entry changed reused the token; the fresh arm was not reached")
		}
		return z1, z2, first
	}

	z1, z2, first := redial()
	if out := judgeRedial(ctx, z1, z2, first, "redial"); out.Severity() != Pass {
		t.Errorf("fresh mint, earlier token untouched: %s: %s", out.Severity(), out.message)
	}

	z1, z2, first = redial()
	if ok, why := revokeAtPeer(client, first.cap.ContentHash, nil); !ok {
		t.Fatalf("revoke the earlier token: %s", why)
	}
	if out := judgeRedial(ctx, z1, z2, first, "redial"); out.Severity() != Fail {
		t.Errorf("fresh mint, earlier token revoked: want FAIL, got %s: %s", out.Severity(), out.message)
	}
}

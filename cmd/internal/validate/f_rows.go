package validate

// Core PROPOSAL-POST-0.8.4-F DRAFT 1 §6: a mint revokes nothing (F1), and a
// withdrawal names every root issued to the identity (F3). They replace the
// rows 0.8.3.38's replace-revoke owed, which asserted the opposite.
//
//	F-1  a scope change leaves the earlier token live
//	F-2  a renewal leaves the earlier token live, by renew and by authenticate
//	F-3  a renew on one session reaches no other (on every binding the run uses)
//	F-4  the dialing end leaves its earlier grant live
//	F-5  a withdrawal reaches every root: handshake, renew, request, a
//	     delegated child, a handler registered under one
//	F-6  a re-mint ends nothing built under the old token
//
// and, from Amendment 1 §10.3:
//
//	F-7  a dropped record ends nothing built under its token (F6)
//	F-8  a withdrawal reaches what a dropped record leaves (§10.2)
//
// and, from Amendment 2 §11.4:
//
//	F-9  a withdrawal of a delegate leaves what another delegated to it (F7)
//	F-10 the naming counts an entry its readers refuse, in process (F9)
//
// Each row changes the identity's entry before every mint it relies on, so
// the mint is fresh: a granter that reuses under §4.2 would otherwise pass
// without exercising anything (-F §6).

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowF1ScopeChange    = "handshake_token_scope_change_leaves_earlier_live"
	rowF2Renewal        = "handshake_token_renewal_leaves_earlier_live"
	rowF3RenewOneSess   = "renew_on_one_session_reaches_no_other"
	rowF4Dialer         = "handshake_token_dialer_remint_leaves_earlier_live"
	rowF5Withdrawal     = "withdrawal_reaches_every_root"
	rowF6RemintKeeps    = "remint_ends_nothing_built_under_the_old_token"
	rowF7DropKeeps      = "dropped_record_ends_nothing_built_under_its_token"
	rowF8DropWithdrawn  = "withdrawal_reaches_what_a_dropped_record_leaves"
	rowF9Delegate       = "withdrawal_of_a_delegate_leaves_what_another_delegated"
	rowF10NamingRefused = "withdrawal_naming_counts_an_entry_its_readers_refuse"
	fRef                = "ENTITY-CORE-PROTOCOL §4.2, §5.1, §6.2 CAP-4 as core PROPOSAL-POST-0.8.4-F DRAFT 1 amends them"
	fIssuedPrefix       = "system/capability/issued/" // capability.IssuedRoot
	fListingPageLimit   = 500
	fListingMaxEntries  = 200_000
)

func runFRows(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Declare(rowF1ScopeChange, fRef+" §6 F-1 — R authenticates and keeps T1; R's entry changes; R reconnects and receives T2 ≠ T1; T1 presented on a fresh session for an operation it covers → admitted (F1: a mint revokes nothing). Control: the fresh session's own token admitted")
	r.Declare(rowF2Renewal, fRef+" §6 F-2 — R holds T1; R's entry changes, so each mint is fresh; a renew on the same session delivers T2; R's entry changes again; a fresh authenticate delivers T3; T1 presented after each → admitted both times (F1: drops no record because it minted another)")
	r.Declare(rowF3RenewOneSess, fRef+" §6 F-3 — R holds sessions s1 and s2; T1 is s1's token; R's entry changes; a renew on s2 delivers a fresh token; a request under T1 on s1 → admitted (§4.0: a connect operation has no effect beyond its own session; F4). Runs on the run's binding: the gate's plain pass drives it on plain")
	r.Declare(rowF4Dialer, fRef+" §6 F-4 — the target dials a harness peer twice, the entry for that peer changed between the dials; the token the target delivered on the first dial, presented back to it on a fresh session → admitted. Inconclusive (never a pass) where the target sends no grant when it dials")
	r.Declare(rowF5Withdrawal, fRef+" §6 F-5 — R holds T1 (authenticate), T2 (renew, entry changed between), T3 (request), a child C of T1 delegated to Q, and a handler registered under T1; the harness, as peer operator, writes R's entry empty, names R's roots from the target's issuance records by grantee, and revokes each → T1, T2, T3 and C each 403 capability_revoked; a dispatch through the handler 403 permission_denied; a later authenticate by R carries nothing from the old entry")
	r.Declare(rowF6RemintKeeps, fRef+" §6 F-6 — under T1, R registers a handler and configures a policy entry for a third identity Q; R's entry changes; R renews, and separately reconnects, each minting fresh; the dispatch through the handler is served and Q receives the entry's grant. Control: after revoke of T1, the dispatch is 403 permission_denied and Q receives nothing from the entry")
	r.Run(rowF1ScopeChange, func() CheckOutcome { return probeF1ScopeChange(ctx, client) })
	r.Run(rowF2Renewal, func() CheckOutcome { return probeF2Renewal(ctx, client) })
	r.Run(rowF3RenewOneSess, func() CheckOutcome { return probeF3RenewReachesNoOther(ctx, client) })
	r.Run(rowF4Dialer, func() CheckOutcome { return probeF4Dialer(ctx, client) })
	r.Run(rowF5Withdrawal, func() CheckOutcome { return probeF5Withdrawal(ctx, client) })
	r.Declare(rowF7DropKeeps, fRef+" Amendment 1 §10.3 F-7 — under T1, R registers a handler and configures a policy entry for Q; the harness, as peer operator, drops T1's issuance record; the dispatch through the handler is served and Q receives the entry's grant (F6: a stored minted_under entry does not read its root's record, §5.1); T1 itself presented is 403 capability_denied (§5.2 step 4b). Control: after revoke of T1, the dispatch is 403 permission_denied and Q receives nothing from the entry")
	r.Declare(rowF8DropWithdrawn, fRef+" Amendment 1 §10.3 F-8 — F-7's setup and drop; the harness writes R's entry empty and revokes every root the target names for R through its own exposure (F3's SHOULD) → T1 is named, the dispatch is 403 permission_denied, and Q receives nothing from the entry. Inconclusive (never a pass) where the target exposes no naming: a listing of system/capability/issued/ cannot name a root whose record is gone")
	r.Run(rowF6RemintKeeps, func() CheckOutcome { return probeF6RemintKeeps(ctx, client) })
	r.Run(rowF7DropKeeps, func() CheckOutcome { return probeF7DroppedRecordKeeps(ctx, client) })
	r.Run(rowF8DropWithdrawn, func() CheckOutcome { return probeF8WithdrawalReachesDropped(ctx, client) })
	r.Declare(rowF9Delegate, fRef+" Amendment 2 §11.4 F-9 — S holds T_S and delegates L1 and L2 to R; R registers H1 under L1 and H2 under L2; as F-5, the harness withdraws R → both are served (F7: authority S delegated rests on S's root). Controls: a revoke of L1 → H1 403 permission_denied, H2 served; a withdrawal of S → H2 403 permission_denied")
	r.Declare(rowF10NamingRefused, fRef+" Amendment 2 §11.4 F-10, in process — R registers a handler under L, a link of T1; T1's record dropped; the naming for R names T1 (control); L revoked, the handler 403 permission_denied → the naming for R still names T1 (F9: the naming applies no reader's verdict to the links between). Inconclusive (never a pass) where the target exposes no naming")
	r.Run(rowF9Delegate, func() CheckOutcome { return probeF9WithdrawalOfADelegate(ctx, client) })
	r.Run(rowF10NamingRefused, func() CheckOutcome { return probeF10NamingCountsARefusedEntry(ctx, client) })
}

// fVariant is the wide grants plus one grant that names variant n, so each n
// is a different scope and a mint under it cannot reuse one minted under
// another (§4.2: reuse needs the same grants).
func fVariant(base []types.GrantEntry, stamp string, n int) []types.GrantEntry {
	return append(append([]types.GrantEntry(nil), base...), treeGetGrant(fmt.Sprintf("/*/app/f-%s-v%d/*", stamp, n)))
}

func fStamp() string { return fmt.Sprintf("%d", time.Now().UnixNano()) }

// fPresentEarlier opens a fresh session as kp and presents old on pProbePath.
// It passes when old is admitted and the session's own token is admitted.
func fPresentEarlier(ctx context.Context, client *PeerClient, kp crypto.Keypair, old heldToken, what string) CheckOutcome {
	z, err := connectAsKeypair(ctx, client.addr, kp)
	if err != nil {
		return FailCheck("fresh session to present the earlier token: " + err.Error())
	}
	defer z.Close()
	if _, _, err := z.TreeGet(ctx, pProbePath); err != nil {
		return FailCheck("control: the session's own token is refused on " + pProbePath + ", so the row cannot discriminate: " + err.Error())
	}
	st, code, out := useUnder(ctx, z, serverTreeURI(z), pProbePath, old.cap, entity.Entity{}, old.included)
	if out != nil {
		return *out
	}
	if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("%s: the earlier token, unexpired and covering %s, answered %d/%q; a mint revokes nothing and drops no record because it minted another (-F F1), so it is admitted", what, pProbePath, st, code))
	}
	return PassCheck(what + ": the earlier token is admitted on a fresh session, and the session's own token is admitted")
}

func probeF1ScopeChange(ctx context.Context, client *PeerClient) CheckOutcome {
	kp, pattern, err := pIdentity()
	if err != nil {
		return FailCheck("generate identity: " + err.Error())
	}
	if err := pConfigure(ctx, client, pattern, pWideGrants(), nil); err != nil {
		return FailCheck("configure the wide entry: " + err.Error())
	}
	z1, err := connectAsKeypair(ctx, client.addr, kp)
	if err != nil {
		return FailCheck("authenticate under the wide entry: " + err.Error())
	}
	t1 := holdToken(z1)
	z1.Close()
	if err := pConfigure(ctx, client, pattern, pNarrowGrants(), nil); err != nil {
		return FailCheck("narrow the entry: " + err.Error())
	}
	z2, err := connectAsKeypair(ctx, client.addr, kp)
	if err != nil {
		return FailCheck("authenticate under the narrowed entry: " + err.Error())
	}
	t2 := z2.CapEntity()
	z2.Close()
	if t2.ContentHash == t1.cap.ContentHash {
		return FailCheck("the authenticate after the entry was narrowed handed back T1; §4.2 reuses a token only for the same scope")
	}
	return fPresentEarlier(ctx, client, kp, t1, "scope change")
}

func probeF2Renewal(ctx context.Context, client *PeerClient) CheckOutcome {
	kp, pattern, err := pIdentity()
	if err != nil {
		return FailCheck("generate identity: " + err.Error())
	}
	stamp := fStamp()
	if err := pConfigure(ctx, client, pattern, fVariant(pWideGrants(), stamp, 0), nil); err != nil {
		return FailCheck("configure the entry: " + err.Error())
	}
	z1, err := connectAsKeypair(ctx, client.addr, kp)
	if err != nil {
		return FailCheck("authenticate: " + err.Error())
	}
	defer z1.Close()
	t1 := holdToken(z1)

	if err := pConfigure(ctx, client, pattern, fVariant(pWideGrants(), stamp, 1), nil); err != nil {
		return FailCheck("change the entry before the renew: " + err.Error())
	}
	if err := z1.Renew(ctx); err != nil {
		return FailCheck("connect:renew on the established session: " + err.Error())
	}
	if z1.CapEntity().ContentHash == t1.cap.ContentHash {
		return FailCheck("the renew after the entry changed handed back T1; §4.2 reuses a token only for the same scope")
	}
	if out := fPresentEarlier(ctx, client, kp, t1, "after a renew"); out.Severity() != Pass {
		return out
	}

	if err := pConfigure(ctx, client, pattern, fVariant(pWideGrants(), stamp, 2), nil); err != nil {
		return FailCheck("change the entry before the fresh authenticate: " + err.Error())
	}
	z3, err := connectAsKeypair(ctx, client.addr, kp)
	if err != nil {
		return FailCheck("fresh authenticate: " + err.Error())
	}
	t3 := z3.CapEntity().ContentHash
	z3.Close()
	if t3 == t1.cap.ContentHash || t3 == z1.CapEntity().ContentHash {
		return FailCheck("the authenticate after the entry changed again handed back an earlier token; §4.2 reuses a token only for the same scope")
	}
	if out := fPresentEarlier(ctx, client, kp, t1, "after a fresh authenticate"); out.Severity() != Pass {
		return out
	}
	return PassCheck("T1 is admitted after a renew delivered T2 and after a fresh authenticate delivered T3, each minted fresh under a changed entry")
}

func probeF3RenewReachesNoOther(ctx context.Context, client *PeerClient) CheckOutcome {
	kp, pattern, err := pIdentity()
	if err != nil {
		return FailCheck("generate identity: " + err.Error())
	}
	stamp := fStamp()
	if err := pConfigure(ctx, client, pattern, fVariant(pWideGrants(), stamp, 0), nil); err != nil {
		return FailCheck("configure the entry: " + err.Error())
	}
	s1, err := connectAsKeypair(ctx, client.addr, kp)
	if err != nil {
		return FailCheck("authenticate s1: " + err.Error())
	}
	defer s1.Close()
	t1 := holdToken(s1)
	s2, err := connectAsKeypair(ctx, client.addr, kp)
	if err != nil {
		return FailCheck("authenticate s2: " + err.Error())
	}
	defer s2.Close()
	before := s2.CapEntity().ContentHash
	if err := pConfigure(ctx, client, pattern, fVariant(pWideGrants(), stamp, 1), nil); err != nil {
		return FailCheck("change the entry: " + err.Error())
	}
	if err := s2.Renew(ctx); err != nil {
		return FailCheck("connect:renew on s2: " + err.Error())
	}
	if after := s2.CapEntity().ContentHash; after == before || after == t1.cap.ContentHash {
		return FailCheck("the renew on s2 after the entry changed handed back an earlier token; §4.2 reuses a token only for the same scope")
	}
	st, code, out := useUnder(ctx, s1, serverTreeURI(s1), pProbePath, t1.cap, entity.Entity{}, t1.included)
	if out != nil {
		return *out
	}
	if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("a request under T1 on s1, after a renew on s2 minted fresh, answered %d/%q; a connect operation has no effect beyond its own session (§4.0, -F F1/F4)", st, code))
	}
	return PassCheck("a renew on s2 minted fresh, and s1's token T1 is still admitted on s1")
}

func probeF4Dialer(ctx context.Context, client *PeerClient) CheckOutcome {
	if !client.GrantsAllow("system/peer/transport/*") {
		return SkipCheck("connection grants do not allow writes under system/peer/transport/* — run with -identity framework-admin")
	}
	kp, err := crypto.Generate()
	if err != nil {
		return FailCheck("generate the harness identity: " + err.Error())
	}
	id, err := kp.IdentityEntity()
	if err != nil {
		return FailCheck("harness identity: " + err.Error())
	}
	pattern := hex.EncodeToString(id.ContentHash.Bytes())
	if err := pConfigure(ctx, client, pattern, pWideGrants(), nil); err != nil {
		return FailCheck("configure the wide entry for the harness peer: " + err.Error())
	}
	g1, err := startGrantCatcher(kp)
	if err != nil {
		return FailCheck(err.Error())
	}
	if err := dialHarness(ctx, client, g1, 1); err != nil {
		g1.close()
		if err == errNoDial {
			return g1.noDial("on the first forward")
		}
		return FailCheck(err.Error())
	}
	t1 := g1.delivered()[0]
	// End the first session so the next forward dials again, at a new
	// address under the same key.
	g1.close()
	if err := pConfigure(ctx, client, pattern, pNarrowGrants(), nil); err != nil {
		return FailCheck("narrow the entry for the harness peer: " + err.Error())
	}
	time.Sleep(300 * time.Millisecond)
	g2, err := startGrantCatcher(kp)
	if err != nil {
		return FailCheck(err.Error())
	}
	defer g2.close()
	if err := dialHarness(ctx, client, g2, 1); err != nil {
		if err == errNoDial {
			return g2.noDial("after the first session ended,")
		}
		return FailCheck(err.Error())
	}
	t2 := g2.delivered()[0]
	if t2.cap.ContentHash == t1.cap.ContentHash {
		return FailCheck("the target's second dial, after the entry was narrowed, delivered T1 again; §4.2 reuses a token only for the same scope")
	}
	return fPresentEarlier(ctx, client, kp, t1, "dialing end")
}

// fRootsNamedFor reads every issuance record the target holds, page by page,
// and returns the roots whose grantee is grantee. It fails closed: a listing
// it cannot finish, or a record whose root it cannot read, is an error, so a
// withdrawal is never judged on a partial view.
func fRootsNamedFor(ctx context.Context, reader *PeerClient, grantee hash.Hash) (map[hash.Hash]entity.Entity, error) {
	uri := fmt.Sprintf("entity://%s/system/tree", reader.RemotePeerID())
	names := map[string]bool{}
	limit := uint64(fListingPageLimit)
	for offset := uint64(0); ; {
		o := offset
		params, err := types.GetRequestData{Limit: &limit, Offset: &o}.ToEntity()
		if err != nil {
			return nil, err
		}
		env, _, err := reader.SendExecute(ctx, uri, "get", params, &types.ResourceTarget{Targets: []string{fIssuedPrefix}})
		if err != nil {
			return nil, fmt.Errorf("list %s: %w", fIssuedPrefix, err)
		}
		st, code, rd, err := extractStatusAndCode(env)
		if err != nil || st != 200 {
			return nil, fmt.Errorf("list %s at offset %d answered %d/%q (%v)", fIssuedPrefix, offset, st, code, err)
		}
		var res entity.Entity
		if err := ecf.Decode(rd.Result, &res); err != nil {
			return nil, fmt.Errorf("decode the listing: %w", err)
		}
		ld, err := types.ListingDataFromEntity(res)
		if err != nil {
			return nil, fmt.Errorf("decode the listing: %w", err)
		}
		for k := range ld.Entries {
			names[strings.TrimSuffix(k, "/")] = true
		}
		if ld.NextPage == nil || len(ld.Entries) == 0 {
			break
		}
		offset += uint64(len(ld.Entries))
		if offset > fListingMaxEntries {
			return nil, fmt.Errorf("more than %d issuance records: the listing was not read to its end", fListingMaxEntries)
		}
	}
	out := map[hash.Hash]entity.Entity{}
	for name := range names {
		root, _, err := reader.TreeGet(ctx, fIssuedPrefix+name)
		if err != nil {
			return nil, fmt.Errorf("read the root the record %s names: %w", name, err)
		}
		td, err := types.CapabilityTokenDataFromEntity(root)
		if err != nil {
			return nil, fmt.Errorf("the record %s binds something that is not a capability token: %w", name, err)
		}
		if td.Grantee == grantee {
			out[root.ContentHash] = root
		}
	}
	return out, nil
}

// fRegister registers a handler at pattern under cl's own token (its
// handshake token), with the expression the admin client put at pattern/expr.
func fRegister(ctx context.Context, cl *PeerClient, pattern string, scope []types.GrantEntry) (uint, string, error) {
	reqEnt, err := types.RegisterRequestData{RequestedScope: scope, Manifest: types.HandlerManifestData{
		Pattern: pattern, Name: pattern,
		Operations:     map[string]types.HandlerOperationSpec{"compute": {InputType: "primitive/any", OutputType: "primitive/any"}},
		ExpressionPath: pattern + "/expr",
	}}.ToEntity()
	if err != nil {
		return 0, "", err
	}
	env, _, err := cl.SendExecute(ctx, fmt.Sprintf("entity://%s/system/handler", cl.RemotePeerID()), "register", reqEnt,
		&types.ResourceTarget{Targets: []string{"system/handler/" + pattern}})
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := extractStatusAndCode(env)
	return st, code, err
}

// fRBase is what R's entry grants in F-5 and F-6: tree get anywhere, request
// and configure at the target, register under system/handler, and a marker
// read that shows whether a later token still carries the entry.
func fRBase(marker string) []types.GrantEntry {
	return []types.GrantEntry{
		treeGetGrant("/*/*"),
		{Handlers: types.CapabilityScope{Include: []string{"system/capability"}}, Resources: types.CapabilityScope{Include: []string{"/*/*"}}, Operations: types.CapabilityScope{Include: []string{"request", "configure"}}},
		{Handlers: types.CapabilityScope{Include: []string{"system/handler"}}, Resources: types.CapabilityScope{Include: []string{"/*/system/handler/*"}}, Operations: types.CapabilityScope{Include: []string{"register", "unregister"}}},
		treeGetGrant("/*/" + marker + "/*"),
	}
}

// fHandlerUnderToken puts an expression with the admin client and registers a
// handler at slot under cl's token, then requires a first dispatch to pass
// the handler-grant check (200, or 501 unsupported_operation from a peer with
// no evaluator: §6.1 places it after the grant).
func fHandlerUnderToken(ctx context.Context, admin, cl *PeerClient, slot string) *CheckOutcome {
	fail := func(o CheckOutcome) *CheckOutcome { return &o }
	lookup, _ := types.ComputeLookupTreeData{Path: fmt.Sprintf("/%s/system/type/%s", admin.RemotePeerID(), types.TypePeer)}.ToEntity()
	if _, err := admin.TreePut(ctx, slot+"/expr", lookup); err != nil {
		return fail(FailCheck("put the handler's expression: " + err.Error()))
	}
	if st, code, err := fRegister(ctx, cl, slot, []types.GrantEntry{treeGetGrant("/*/system/type/*")}); err != nil || st != 200 {
		return fail(FailCheck(fmt.Sprintf("register under the handshake token answered %d/%q (%v), want 200", st, code, err)))
	}
	st, code, err := dispatchStatus(ctx, admin, slot, "compute")
	if err != nil || !(st == 200 || (st == 501 && code == "unsupported_operation")) {
		return fail(FailCheck(fmt.Sprintf("positive control: the registered handler answered %d/%q (%v), want 200, or 501 unsupported_operation from a peer with no evaluator (§6.1)", st, code, err)))
	}
	return nil
}

func dispatchServed(st uint, code string) bool {
	return st == 200 || (st == 501 && code == "unsupported_operation")
}

func probeF5Withdrawal(ctx context.Context, client *PeerClient) CheckOutcome {
	stamp := fStamp()
	marker := "app/f5-" + stamp + "-mark"
	rkp, rpat, err := pIdentity()
	if err != nil {
		return FailCheck("generate R: " + err.Error())
	}
	rid, _ := rkp.IdentityEntity()
	if err := pConfigure(ctx, client, rpat, fVariant(fRBase(marker), stamp, 0), nil); err != nil {
		return FailCheck("configure R's entry: " + err.Error())
	}
	z1, err := connectAsKeypair(ctx, client.addr, rkp)
	if err != nil {
		return FailCheck("authenticate R: " + err.Error())
	}
	defer z1.Close()
	t1 := holdToken(z1)
	t1.included[rid.ContentHash] = rid

	// A handler R registers under T1.
	slot := "app/f5-reg-" + stamp
	if out := fHandlerUnderToken(ctx, client, z1, slot); out != nil {
		return *out
	}
	defer func() { _ = unregisterHandler(ctx, client, string(client.RemotePeerID()), slot) }()

	// A child C of T1, delegated by R to Q.
	qkp, _, err := pIdentity()
	if err != nil {
		return FailCheck("generate Q: " + err.Error())
	}
	qid, _ := qkp.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60_000
	t1h := t1.cap.ContentHash
	childCap, childSig, err := createCapabilityToken(types.CapabilityTokenData{
		Grants:    []types.GrantEntry{treeGetGrant("/*/" + pProbePath)},
		Granter:   types.SingleSigGranter(rid.ContentHash),
		Grantee:   qid.ContentHash,
		Parent:    &t1h,
		CreatedAt: now - 1000,
		ExpiresAt: &exp,
	}, rkp, rid)
	if err != nil {
		return FailCheck("delegate C from T1 to Q: " + err.Error())
	}
	q, err := connectAsKeypair(ctx, client.addr, qkp)
	if err != nil {
		return FailCheck("authenticate Q: " + err.Error())
	}
	defer q.Close()
	cExtras := map[hash.Hash]entity.Entity{}
	for h, e := range t1.included {
		cExtras[h] = e
	}
	cExtras[t1h] = t1.cap
	if st, code, out := useUnder(ctx, q, serverTreeURI(q), pProbePath, childCap, childSig, cExtras); out != nil {
		return *out
	} else if st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("positive control: Q's use of C, delegated from T1, answered %d/%q before any withdrawal", st, code))
	}

	// T2 by renew, fresh: R's entry changes first.
	if err := pConfigure(ctx, client, rpat, fVariant(fRBase(marker), stamp, 1), nil); err != nil {
		return FailCheck("change R's entry before the renew: " + err.Error())
	}
	if err := z1.Renew(ctx); err != nil {
		return FailCheck("R's renew: " + err.Error())
	}
	t2 := holdToken(z1)
	if t2.cap.ContentHash == t1h {
		return FailCheck("R's renew after its entry changed handed back T1; §4.2 reuses a token only for the same scope")
	}
	// T3 by request.
	t3, out := requestNarrowRoot(ctx, z1, fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID()))
	if out != nil {
		return *out
	}

	// The withdrawal: the policy write, then revoke every root the records
	// name for R.
	if err := pConfigure(ctx, client, rpat, []types.GrantEntry{}, nil); err != nil {
		return FailCheck("write R's entry empty: " + err.Error())
	}
	named, err := fRootsNamedFor(ctx, client.recordWriter(), rid.ContentHash)
	if err != nil {
		return FailCheck("name R's roots from the target's issuance records: " + err.Error())
	}
	for _, want := range []struct {
		name string
		h    hash.Hash
	}{{"T1 (authenticate)", t1h}, {"T2 (renew)", t2.cap.ContentHash}, {"T3 (request)", t3.cap.ContentHash}} {
		if _, ok := named[want.h]; !ok {
			return FailCheck(fmt.Sprintf("%s is not among the %d roots the target's issuance records name for R: a withdrawal through the records misses it (-F F3; a mint drops no record because it minted another, F1)", want.name, len(named)))
		}
	}
	for h := range named {
		if ok, why := revokeAtPeer(client, h, nil); !ok {
			return SkipCheck("revoke a root named for R: " + why)
		}
	}

	// Every root, and what hangs from them, is ended.
	zf, err := connectAsKeypair(ctx, client.addr, rkp)
	if err != nil {
		return FailCheck("R's authenticate after the withdrawal: " + err.Error())
	}
	defer zf.Close()
	var bad []string
	for _, tk := range []struct {
		name     string
		cap, sig entity.Entity
		inc      map[hash.Hash]entity.Entity
	}{{"T1", t1.cap, entity.Entity{}, t1.included}, {"T2", t2.cap, entity.Entity{}, t2.included}, {"T3", t3.cap, t3.sig, nil}} {
		st, code, out := useUnder(ctx, zf, serverTreeURI(zf), pProbePath, tk.cap, tk.sig, tk.inc)
		if out != nil {
			return *out
		}
		if st != 403 || code != "capability_revoked" {
			bad = append(bad, fmt.Sprintf("%s answered %d/%q", tk.name, st, code))
		}
	}
	if st, code, out := useUnder(ctx, q, serverTreeURI(q), pProbePath, childCap, childSig, cExtras); out != nil {
		return *out
	} else if st != 403 || code != "capability_revoked" {
		bad = append(bad, fmt.Sprintf("C (delegated from T1) answered %d/%q", st, code))
	}
	if st, code, err := dispatchStatus(ctx, client, slot, "compute"); err != nil || st != 403 || code != "permission_denied" {
		bad = append(bad, fmt.Sprintf("the handler registered under T1 answered %d/%q (%v), want 403 permission_denied", st, code, err))
	}
	if has, err := grantsName(zf, marker); err != nil || has {
		bad = append(bad, fmt.Sprintf("R's next token still carries the old entry's grant (%v)", err))
	}
	if len(bad) > 0 {
		return FailCheck("after the policy write and a revoke of every root the records name for R: " + strings.Join(bad, "; ") + " — want each root and C 403 capability_revoked, the handler 403 permission_denied (-F F3)")
	}
	return PassCheck(fmt.Sprintf("the records named %d roots for R, T1, T2 and T3 among them; after revoking each, T1, T2, T3 and C are 403 capability_revoked, the handler 403 permission_denied, and R's next token carries nothing from the old entry", len(named)))
}

func probeF6RemintKeeps(ctx context.Context, client *PeerClient) CheckOutcome {
	stamp := fStamp()
	marker := "app/f6-" + stamp + "-mark"
	qMarker := "app/f6-" + stamp + "-q"
	rkp, rpat, err := pIdentity()
	if err != nil {
		return FailCheck("generate R: " + err.Error())
	}
	if err := pConfigure(ctx, client, rpat, fVariant(fRBase(marker), stamp, 0), nil); err != nil {
		return FailCheck("configure R's entry: " + err.Error())
	}
	z1, err := connectAsKeypair(ctx, client.addr, rkp)
	if err != nil {
		return FailCheck("authenticate R: " + err.Error())
	}
	defer z1.Close()
	t1 := holdToken(z1)

	slot := "app/f6-reg-" + stamp
	if out := fHandlerUnderToken(ctx, client, z1, slot); out != nil {
		return *out
	}
	defer func() { _ = unregisterHandler(ctx, client, string(client.RemotePeerID()), slot) }()

	qkp, qpat, err := pIdentity()
	if err != nil {
		return FailCheck("generate Q: " + err.Error())
	}
	params, err := types.CapabilityPolicyEntryData{PeerPattern: qpat, Grants: []types.GrantEntry{treeGetGrant("/*/" + qMarker + "/*")}, Notes: "validate-peer -F F-6"}.ToEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	env, _, err := z1.SendExecute(ctx, fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID()), "configure", params,
		&types.ResourceTarget{Targets: []string{"system/capability/policy/" + qpat}})
	if err != nil {
		return FailCheck("R's configure of Q's entry: " + err.Error())
	}
	if st, code, _, _ := extractStatusAndCode(env); st != 200 {
		return FailCheck(fmt.Sprintf("R's configure of Q's entry under T1 answered %d/%q, want 200", st, code))
	}
	qHas := func() (bool, error) {
		q, err := connectAsKeypair(ctx, client.addr, qkp)
		if err != nil {
			return false, err
		}
		defer q.Close()
		return grantsName(q, qMarker)
	}
	if has, err := qHas(); err != nil || !has {
		return FailCheck(fmt.Sprintf("positive control: Q's token does not carry the entry R configured under T1 (%v)", err))
	}

	// Re-mint, twice, each fresh.
	if err := pConfigure(ctx, client, rpat, fVariant(fRBase(marker), stamp, 1), nil); err != nil {
		return FailCheck("change R's entry before the renew: " + err.Error())
	}
	if err := z1.Renew(ctx); err != nil {
		return FailCheck("R's renew: " + err.Error())
	}
	t2 := z1.CapEntity().ContentHash
	if t2 == t1.cap.ContentHash {
		return FailCheck("R's renew after its entry changed handed back T1; §4.2 reuses a token only for the same scope")
	}
	if err := pConfigure(ctx, client, rpat, fVariant(fRBase(marker), stamp, 2), nil); err != nil {
		return FailCheck("change R's entry before the reconnect: " + err.Error())
	}
	z3, err := connectAsKeypair(ctx, client.addr, rkp)
	if err != nil {
		return FailCheck("R's reconnect: " + err.Error())
	}
	t3 := z3.CapEntity().ContentHash
	z3.Close()
	if t3 == t1.cap.ContentHash || t3 == t2 {
		return FailCheck("R's reconnect after its entry changed again handed back an earlier token; §4.2 reuses a token only for the same scope")
	}

	var bad []string
	if st, code, err := dispatchStatus(ctx, client, slot, "compute"); err != nil || !dispatchServed(st, code) {
		bad = append(bad, fmt.Sprintf("the handler registered under T1 answered %d/%q (%v) after R's re-mints, want it served (200, or 501 unsupported_operation with no evaluator)", st, code, err))
	}
	if has, err := qHas(); err != nil || !has {
		bad = append(bad, fmt.Sprintf("Q's token no longer carries the entry R configured under T1 (%v)", err))
	}
	if len(bad) > 0 {
		return FailCheck(strings.Join(bad, "; ") + " — a mint revokes nothing (-F F1), so what was built under T1 outlives R's re-mints (-F §1 C2)")
	}

	// Control: revoking T1 ends both.
	if ok, why := revokeAtPeer(client, t1.cap.ContentHash, t1.included); !ok {
		return SkipCheck(why)
	}
	if st, code, err := dispatchStatus(ctx, client, slot, "compute"); err != nil || st != 403 || code != "permission_denied" {
		return FailCheck(fmt.Sprintf("control: after revoking T1 the handler answered %d/%q (%v), want 403 permission_denied, so the row did not observe what T1 holds up", st, code, err))
	}
	if has, err := qHas(); err != nil || has {
		return FailCheck(fmt.Sprintf("control: after revoking T1, Q's token still carries the entry configured under it (%v)", err))
	}
	return PassCheck("after a renew and a reconnect each minted fresh, the handler registered under T1 is served and Q's entry still grants; revoking T1 ends both")
}

// RootNamer is a target's own naming of the roots it holds for grantee
// (core -F F3, as Amendment 1 §10.2 widened it).
type RootNamer func(ctx context.Context, grantee hash.Hash) (map[hash.Hash]bool, error)

// fBuiltUnder is F-7's and F-8's setup: under R's handshake token T1, a
// handler R registered and a policy entry R configured for Q, both shown to
// work, and then T1's issuance record dropped by the peer operator.
type fBuiltUnder struct {
	rid  hash.Hash
	rpat string
	t1   heldToken
	rkp  crypto.Keypair
	slot string
	qHas func() (bool, error)
}

func fBuildUnderT1ThenDrop(ctx context.Context, client *PeerClient, row string) (fBuiltUnder, func(), *CheckOutcome) {
	fail := func(o CheckOutcome) (fBuiltUnder, func(), *CheckOutcome) { return fBuiltUnder{}, func() {}, &o }
	stamp := fStamp()
	marker := "app/" + row + "-" + stamp + "-mark"
	qMarker := "app/" + row + "-" + stamp + "-q"
	rkp, rpat, err := pIdentity()
	if err != nil {
		return fail(FailCheck("generate R: " + err.Error()))
	}
	rid, _ := rkp.IdentityEntity()
	if err := pConfigure(ctx, client, rpat, fVariant(fRBase(marker), stamp, 0), nil); err != nil {
		return fail(FailCheck("configure R's entry: " + err.Error()))
	}
	z1, err := connectAsKeypair(ctx, client.addr, rkp)
	if err != nil {
		return fail(FailCheck("authenticate R: " + err.Error()))
	}
	t1 := holdToken(z1)
	t1.included[rid.ContentHash] = rid
	cleanup := []func(){func() { z1.Close() }}
	done := func() {
		for i := len(cleanup) - 1; i >= 0; i-- {
			cleanup[i]()
		}
	}
	failAfter := func(o CheckOutcome) (fBuiltUnder, func(), *CheckOutcome) { done(); return fBuiltUnder{}, func() {}, &o }

	slot := "app/" + row + "-reg-" + stamp
	if out := fHandlerUnderToken(ctx, client, z1, slot); out != nil {
		return failAfter(*out)
	}
	cleanup = append(cleanup, func() { _ = unregisterHandler(ctx, client, string(client.RemotePeerID()), slot) })

	qkp, qpat, err := pIdentity()
	if err != nil {
		return failAfter(FailCheck("generate Q: " + err.Error()))
	}
	params, err := types.CapabilityPolicyEntryData{PeerPattern: qpat, Grants: []types.GrantEntry{treeGetGrant("/*/" + qMarker + "/*")}, Notes: "validate-peer -F " + row}.ToEntity()
	if err != nil {
		return failAfter(FailCheck(err.Error()))
	}
	env, _, err := z1.SendExecute(ctx, fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID()), "configure", params,
		&types.ResourceTarget{Targets: []string{"system/capability/policy/" + qpat}})
	if err != nil {
		return failAfter(FailCheck("R's configure of Q's entry: " + err.Error()))
	}
	if st, code, _, _ := extractStatusAndCode(env); st != 200 {
		return failAfter(FailCheck(fmt.Sprintf("R's configure of Q's entry under T1 answered %d/%q, want 200", st, code)))
	}
	qHas := func() (bool, error) {
		q, err := connectAsKeypair(ctx, client.addr, qkp)
		if err != nil {
			return false, err
		}
		defer q.Close()
		return grantsName(q, qMarker)
	}
	if has, err := qHas(); err != nil || !has {
		return failAfter(FailCheck(fmt.Sprintf("positive control: Q's token does not carry the entry R configured under T1 (%v)", err)))
	}

	// The peer operator drops T1's record: housekeeping, not revocation (§5.1).
	recPath := fIssuedPrefix + hex.EncodeToString(t1.cap.ContentHash.Bytes())
	st, err := client.recordWriter().TreeRemove(ctx, recPath)
	switch {
	case err != nil:
		return failAfter(FailCheck("drop T1's issuance record: " + err.Error()))
	case st == 404:
		return failAfter(FailCheck(fmt.Sprintf("no issuance record at %s to drop (404): the peer did not record the handshake token it delivered (core -K K3)", recPath)))
	case st < 200 || st >= 300:
		return failAfter(FailCheck(fmt.Sprintf("dropping T1's issuance record at %s as the peer operator answered %d", recPath, st)))
	}
	return fBuiltUnder{rid: rid.ContentHash, rpat: rpat, t1: t1, rkp: rkp, slot: slot, qHas: qHas}, done, nil
}

func probeF7DroppedRecordKeeps(ctx context.Context, client *PeerClient) CheckOutcome {
	b, done, out := fBuildUnderT1ThenDrop(ctx, client, "f7")
	if out != nil {
		return *out
	}
	defer done()

	var bad []string
	if st, code, err := dispatchStatus(ctx, client, b.slot, "compute"); err != nil || !dispatchServed(st, code) {
		bad = append(bad, fmt.Sprintf("the handler registered under T1 answered %d/%q (%v) after T1's record was dropped, want it served (200, or 501 unsupported_operation with no evaluator)", st, code, err))
	}
	if has, err := b.qHas(); err != nil || !has {
		bad = append(bad, fmt.Sprintf("Q's token no longer carries the entry R configured under T1 (%v)", err))
	}
	// T1 itself, presented on a fresh session of R's, is refused for want of
	// its record. The session's own token is a fresh mint, not T1 reused.
	z, err := connectAsKeypair(ctx, client.addr, b.rkp)
	if err != nil {
		return FailCheck("fresh session to present T1: " + err.Error())
	}
	defer z.Close()
	if z.CapEntity().ContentHash == b.t1.cap.ContentHash {
		bad = append(bad, "R's fresh authenticate handed back T1, whose record is dropped: §5.2 step 4b refuses a root with no record, so it delivered a token it will not honor")
	} else if st, code, out := useUnder(ctx, z, serverTreeURI(z), pProbePath, b.t1.cap, entity.Entity{}, b.t1.included); out != nil {
		return *out
	} else if st != 403 || code != "capability_denied" {
		bad = append(bad, fmt.Sprintf("T1 presented after its record was dropped answered %d/%q, want 403 capability_denied (§5.2 step 4b)", st, code))
	}
	if len(bad) > 0 {
		return FailCheck(strings.Join(bad, "; ") + " — a stored entry carrying minted_under does not read its root's record (§5.1, -F F6): a drop ends the token, not what was built under it")
	}

	// Control: revoking T1 ends both, with the record gone.
	if ok, why := revokeAtPeer(client, b.t1.cap.ContentHash, b.t1.included); !ok {
		return SkipCheck(why)
	}
	if st, code, err := dispatchStatus(ctx, client, b.slot, "compute"); err != nil || st != 403 || code != "permission_denied" {
		return FailCheck(fmt.Sprintf("control: after revoking T1 (its record dropped) the handler answered %d/%q (%v), want 403 permission_denied, so the row did not observe what T1 holds up", st, code, err))
	}
	if has, err := b.qHas(); err != nil || has {
		return FailCheck(fmt.Sprintf("control: after revoking T1 (its record dropped), Q's token still carries the entry configured under it (%v)", err))
	}
	return PassCheck("with T1's record dropped, the handler registered under T1 is served, Q's entry still grants, and T1 presented is 403 capability_denied; revoking T1 ends both")
}

func probeF8WithdrawalReachesDropped(ctx context.Context, client *PeerClient) CheckOutcome {
	if client.rootNamer == nil {
		return WarnCheck("INCONCLUSIVE: the target exposes no naming of an identity's roots that this harness can call, and a listing of system/capability/issued/ cannot name a root whose record is gone (-F §10.3)")
	}
	b, done, out := fBuildUnderT1ThenDrop(ctx, client, "f8")
	if out != nil {
		return *out
	}
	defer done()

	// The withdrawal: the policy write, then revoke every root the target
	// names for R.
	if err := pConfigure(ctx, client, b.rpat, []types.GrantEntry{}, nil); err != nil {
		return FailCheck("write R's entry empty: " + err.Error())
	}
	named, err := client.rootNamer(ctx, b.rid)
	if err != nil {
		return FailCheck("the target's naming of R's roots: " + err.Error())
	}
	if !named[b.t1.cap.ContentHash] {
		return FailCheck(fmt.Sprintf("T1, whose record was dropped and on which R's handler and Q's entry rest, is not among the %d roots the target names for R: a withdrawal misses it and leaves both live (-F §10.2)", len(named)))
	}
	for h := range named {
		if ok, why := revokeAtPeer(client, h, nil); !ok {
			return SkipCheck("revoke a root named for R: " + why)
		}
	}
	var bad []string
	if st, code, err := dispatchStatus(ctx, client, b.slot, "compute"); err != nil || st != 403 || code != "permission_denied" {
		bad = append(bad, fmt.Sprintf("the handler registered under T1 answered %d/%q (%v), want 403 permission_denied", st, code, err))
	}
	if has, err := b.qHas(); err != nil || has {
		bad = append(bad, fmt.Sprintf("Q's token still carries the entry R configured under T1 (%v)", err))
	}
	if len(bad) > 0 {
		return FailCheck("after the policy write and a revoke of every root the target names for R: " + strings.Join(bad, "; ") + " (-F §10.2)")
	}
	return PassCheck(fmt.Sprintf("with T1's record dropped, the target named %d roots for R, T1 among them; after revoking each, the handler is 403 permission_denied and Q's entry grants nothing", len(named)))
}

// fLinkGrants is what a link delegated for a registration carries: register
// under system/handler, and the tree get the handler's own grant asks for
// (rule 1: within the caller's authority). Both are within fRBase.
func fLinkGrants() []types.GrantEntry {
	return []types.GrantEntry{
		{Handlers: types.CapabilityScope{Include: []string{"system/handler"}}, Resources: types.CapabilityScope{Include: []string{"/*/system/handler/*"}}, Operations: types.CapabilityScope{Include: []string{"register", "unregister"}}},
		treeGetGrant("/*/system/type/*"),
	}
}

// fLink is a link of parent, granted by the holder of parent (gkp, gid) to
// grantee, carrying fLinkGrants, with what presenting it needs.
type fLink struct {
	cap, sig entity.Entity
	inc      map[hash.Hash]entity.Entity
}

func fDelegateLink(parent heldToken, gkp crypto.Keypair, gid entity.Entity, grantee hash.Hash) (fLink, error) {
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60_000
	ph := parent.cap.ContentHash
	c, sig, err := createCapabilityToken(types.CapabilityTokenData{
		Grants:    fLinkGrants(),
		Granter:   types.SingleSigGranter(gid.ContentHash),
		Grantee:   grantee,
		Parent:    &ph,
		CreatedAt: now - 1000,
		ExpiresAt: &exp,
	}, gkp, gid)
	if err != nil {
		return fLink{}, err
	}
	inc := map[hash.Hash]entity.Entity{ph: parent.cap, gid.ContentHash: gid, c.ContentHash: c, sig.ContentHash: sig}
	for h, e := range parent.included {
		inc[h] = e
	}
	return fLink{cap: c, sig: sig, inc: inc}, nil
}

// fHandlerUnderLink is fHandlerUnderToken with cl presenting link instead of
// its handshake token: the handler's grant is minted under the link.
func fHandlerUnderLink(ctx context.Context, admin, cl *PeerClient, slot string, link fLink) *CheckOutcome {
	fail := func(o CheckOutcome) *CheckOutcome { return &o }
	lookup, _ := types.ComputeLookupTreeData{Path: fmt.Sprintf("/%s/system/type/%s", admin.RemotePeerID(), types.TypePeer)}.ToEntity()
	if _, err := admin.TreePut(ctx, slot+"/expr", lookup); err != nil {
		return fail(FailCheck("put the handler's expression: " + err.Error()))
	}
	reqEnt, err := types.RegisterRequestData{RequestedScope: []types.GrantEntry{treeGetGrant("/*/system/type/*")}, Manifest: types.HandlerManifestData{
		Pattern: slot, Name: slot,
		Operations:     map[string]types.HandlerOperationSpec{"compute": {InputType: "primitive/any", OutputType: "primitive/any"}},
		ExpressionPath: slot + "/expr",
	}}.ToEntity()
	if err != nil {
		return fail(FailCheck(err.Error()))
	}
	env, _, err := cl.SendExecuteWithCap(ctx, fmt.Sprintf("entity://%s/system/handler", cl.RemotePeerID()), "register", reqEnt,
		&types.ResourceTarget{Targets: []string{"system/handler/" + slot}}, link.cap, link.sig, link.inc)
	if err != nil {
		return fail(FailCheck("register under the delegated link: " + err.Error()))
	}
	if st, code, _, err := extractStatusAndCode(env); err != nil || st != 200 {
		return fail(FailCheck(fmt.Sprintf("register under the delegated link answered %d/%q (%v), want 200", st, code, err)))
	}
	if st, code, err := dispatchStatus(ctx, admin, slot, "compute"); err != nil || !dispatchServed(st, code) {
		return fail(FailCheck(fmt.Sprintf("positive control: the handler registered under the link answered %d/%q (%v), want it served", st, code, err)))
	}
	return nil
}

// fWithdraw is F-5's withdrawal of the identity pattern names: its entry
// written empty, then a revoke of every root the target names for it, from
// its issuance records and, where the target exposes one, its own naming.
// It returns the roots revoked.
func fWithdraw(ctx context.Context, client *PeerClient, pattern string, id hash.Hash) (map[hash.Hash]bool, *CheckOutcome) {
	if err := pConfigure(ctx, client, pattern, []types.GrantEntry{}, nil); err != nil {
		o := FailCheck("write the entry empty: " + err.Error())
		return nil, &o
	}
	named := map[hash.Hash]bool{}
	recs, err := fRootsNamedFor(ctx, client.recordWriter(), id)
	if err != nil {
		o := FailCheck("name the roots from the target's issuance records: " + err.Error())
		return nil, &o
	}
	for h := range recs {
		named[h] = true
	}
	if client.rootNamer != nil {
		more, err := client.rootNamer(ctx, id)
		if err != nil {
			o := FailCheck("the target's naming of the identity's roots: " + err.Error())
			return nil, &o
		}
		for h := range more {
			named[h] = true
		}
	}
	for h := range named {
		if ok, why := revokeAtPeer(client, h, nil); !ok {
			o := SkipCheck("revoke a root named in the withdrawal: " + why)
			return nil, &o
		}
	}
	return named, nil
}

func probeF9WithdrawalOfADelegate(ctx context.Context, client *PeerClient) CheckOutcome {
	stamp := fStamp()
	skp, spat, err := pIdentity()
	if err != nil {
		return FailCheck("generate S: " + err.Error())
	}
	sid, _ := skp.IdentityEntity()
	rkp, rpat, err := pIdentity()
	if err != nil {
		return FailCheck("generate R: " + err.Error())
	}
	rid, _ := rkp.IdentityEntity()
	if err := pConfigure(ctx, client, spat, fVariant(fRBase("app/f9-"+stamp+"-s"), stamp, 0), nil); err != nil {
		return FailCheck("configure S's entry: " + err.Error())
	}
	if err := pConfigure(ctx, client, rpat, fVariant(fRBase("app/f9-"+stamp+"-r"), stamp, 1), nil); err != nil {
		return FailCheck("configure R's entry: " + err.Error())
	}
	zs, err := connectAsKeypair(ctx, client.addr, skp)
	if err != nil {
		return FailCheck("authenticate S: " + err.Error())
	}
	defer zs.Close()
	ts := holdToken(zs)
	zr, err := connectAsKeypair(ctx, client.addr, rkp)
	if err != nil {
		return FailCheck("authenticate R: " + err.Error())
	}
	defer zr.Close()
	tr := zr.CapEntity().ContentHash

	// S delegates L1 and L2 to R from T_S; R registers H1 under L1, H2 under L2.
	var links [2]fLink
	var slots [2]string
	for i := range links {
		if links[i], err = fDelegateLink(ts, skp, sid, rid.ContentHash); err != nil {
			return FailCheck(fmt.Sprintf("S delegates L%d to R: %v", i+1, err))
		}
		slots[i] = fmt.Sprintf("app/f9-reg%d-%s", i+1, stamp)
		if out := fHandlerUnderLink(ctx, client, zr, slots[i], links[i]); out != nil {
			return *out
		}
		slot := slots[i]
		defer func() { _ = unregisterHandler(ctx, client, string(client.RemotePeerID()), slot) }()
	}

	// The withdrawal of R ends what this peer issued to R, not what S
	// delegated to it (-F F7).
	named, out := fWithdraw(ctx, client, rpat, rid.ContentHash)
	if out != nil {
		return *out
	}
	if !named[tr] {
		return FailCheck(fmt.Sprintf("R's handshake token is not among the %d roots named for R, so the withdrawal did not reach R and the row observes nothing (F-5)", len(named)))
	}
	if named[ts.cap.ContentHash] {
		return FailCheck("the withdrawal of R named T_S, a root issued to S: F3 names roots whose grantee is the identity withdrawn")
	}
	for i, slot := range slots {
		if st, code, err := dispatchStatus(ctx, client, slot, "compute"); err != nil || !dispatchServed(st, code) {
			return FailCheck(fmt.Sprintf("after the withdrawal of R, H%d (registered by R under L%d, which S delegated from T_S) answered %d/%q (%v), want served: authority S delegated rests on S's root (-F F7)", i+1, i+1, st, code, err))
		}
	}

	// Control 1: a revoke of L1 ends every chain through it.
	if ok, why := revokeAtPeer(client, links[0].cap.ContentHash, links[0].inc); !ok {
		return SkipCheck(why)
	}
	if st, code, err := dispatchStatus(ctx, client, slots[0], "compute"); err != nil || st != 403 || code != "permission_denied" {
		return FailCheck(fmt.Sprintf("control: after a revoke of L1, H1 answered %d/%q (%v), want 403 permission_denied, so the row did not observe what L1 holds up", st, code, err))
	}
	if st, code, err := dispatchStatus(ctx, client, slots[1], "compute"); err != nil || !dispatchServed(st, code) {
		return FailCheck(fmt.Sprintf("control: a revoke of L1 also ended H2 (under L2): %d/%q (%v)", st, code, err))
	}

	// Control 2: a withdrawal of S ends what S delegated.
	if _, out := fWithdraw(ctx, client, spat, sid.ContentHash); out != nil {
		return *out
	}
	if st, code, err := dispatchStatus(ctx, client, slots[1], "compute"); err != nil || st != 403 || code != "permission_denied" {
		return FailCheck(fmt.Sprintf("control: after a withdrawal of S, H2 (under L2, from T_S) answered %d/%q (%v), want 403 permission_denied", st, code, err))
	}
	return PassCheck("a withdrawal of R leaves both handlers R registered under links S delegated served; a revoke of L1 ends H1 alone; a withdrawal of S ends H2")
}

func probeF10NamingCountsARefusedEntry(ctx context.Context, client *PeerClient) CheckOutcome {
	if client.rootNamer == nil {
		return WarnCheck("INCONCLUSIVE: the target exposes no naming of an identity's roots that this harness can call; F-10 is in process (-F §11.4)")
	}
	stamp := fStamp()
	rkp, rpat, err := pIdentity()
	if err != nil {
		return FailCheck("generate R: " + err.Error())
	}
	rid, _ := rkp.IdentityEntity()
	if err := pConfigure(ctx, client, rpat, fVariant(fRBase("app/f10-"+stamp+"-mark"), stamp, 0), nil); err != nil {
		return FailCheck("configure R's entry: " + err.Error())
	}
	z1, err := connectAsKeypair(ctx, client.addr, rkp)
	if err != nil {
		return FailCheck("authenticate R: " + err.Error())
	}
	defer z1.Close()
	t1 := holdToken(z1)

	// The stored entry rests on entry -> L -> T1.
	link, err := fDelegateLink(t1, rkp, rid, rid.ContentHash)
	if err != nil {
		return FailCheck("R delegates L from T1: " + err.Error())
	}
	slot := "app/f10-reg-" + stamp
	if out := fHandlerUnderLink(ctx, client, z1, slot, link); out != nil {
		return *out
	}
	defer func() { _ = unregisterHandler(ctx, client, string(client.RemotePeerID()), slot) }()

	recPath := fIssuedPrefix + hex.EncodeToString(t1.cap.ContentHash.Bytes())
	if st, err := client.recordWriter().TreeRemove(ctx, recPath); err != nil || st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("drop T1's issuance record at %s answered %d (%v)", recPath, st, err))
	}
	// Control: with the record gone only the stored entry's walk names T1.
	named, err := client.rootNamer(ctx, rid.ContentHash)
	if err != nil {
		return FailCheck("the naming for R: " + err.Error())
	}
	if !named[t1.cap.ContentHash] {
		return FailCheck("control: with T1's record dropped and L live, the naming for R omits T1, so it does not walk the stored entry to its root (-F §10.2) and the row cannot discriminate")
	}

	// L revoked: the entry's readers now refuse it.
	if ok, why := revokeAtPeer(client, link.cap.ContentHash, link.inc); !ok {
		return SkipCheck(why)
	}
	if st, code, err := dispatchStatus(ctx, client, slot, "compute"); err != nil || st != 403 || code != "permission_denied" {
		return FailCheck(fmt.Sprintf("control: after a revoke of L the handler answered %d/%q (%v), want 403 permission_denied, so its readers do not yet refuse the entry", st, code, err))
	}
	named, err = client.rootNamer(ctx, rid.ContentHash)
	if err != nil {
		return FailCheck("the naming for R after the revoke of L: " + err.Error())
	}
	if !named[t1.cap.ContentHash] {
		return FailCheck("with L revoked, the naming for R omits T1: it applied a reader's verdict to the links between, which -F F9 strikes (the root's own state is the naming's filter)")
	}
	return PassCheck("with T1's record dropped, the naming for R names T1 through the stored entry, before and after a revoke of the link between them")
}

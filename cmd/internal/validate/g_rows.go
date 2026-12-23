package validate

// Core PROPOSAL-POST-0.8.4-G DRAFT 1 §6: a grant scoped away from this peer
// authorizes none of its paths (G1: check_path_permission matches peers
// against the local peer, in the same grant).
//
//	G-1  a listing omits an entry only a grant scoped away covers
//	G-2  a read that omits resource does not reach it
//	G-3  a write that omits resource does not reach it
//
// G-4 is row 2, in process (core/capability).
//
// The token is -G §1's, built as §6 says: by delegation from a root whose
// peers is "*". R's entry grants that root over a fresh prefix; R delegates
// to itself a child carrying A (the prefix except secret, peers absent) and
// B (secret alone, peers {include: [Q]}). Both are covered by the root, so
// the chain verifies and dispatch passes on A; the discrimination is at the
// path check alone. Every row runs the same request under a control child
// whose B has peers absent, which must reach secret: that is what proves
// the input reaches the path check (a delegation the target refuses at
// dispatch would otherwise pass every row).
//
// -G §6 states G-2 as a `get` of the path and G-3 as a `put`, each with
// resource omitted. Neither is expressible: EXTENSION-TREE's `get` with
// resource absent is the root listing, and `put` requires a resource (400
// path_required). The routes by which the path check is the sole
// enforcement for a named path are the params-path operations, so G-2 is an
// `extract` naming the path in params.paths and G-3 a `merge` whose binding
// lands on it, both with resource absent. Those are EXTENSION-TREE §9
// operations, so under --profile core they are skipped; G-1 is core.

import (
	"context"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowG1Listing = "path_check_peers_listing_omits_entry_scoped_away"
	rowG2Read    = "path_check_peers_extract_omits_path_scoped_away"
	rowG3Write   = "path_check_peers_merge_refuses_path_scoped_away"
	gRef         = "ENTITY-CORE-PROTOCOL §6.3 check_path_permission as core PROPOSAL-POST-0.8.4-G DRAFT 1 G1 amends it"
)

func runGRows(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Declare(rowG1Listing, gRef+" §6 G-1 — a child R delegated from a root (peers *) carries A (prefix P except P/secret, peers absent) and B (P/secret only, peers {include: [Q]}); a listing of P under it → secret absent and count excludes it. Controls: B's peers absent → secret listed; B's peers {include: [\"*\"]} → listed")
	r.Declare(rowG2Read, gRef+" §6 G-2, driven as an extract (a get with resource omitted is the root listing) — the same token; extract with resource absent, params.prefix P, params.paths [secret, public] → public's entity carried, secret's not. Control: B's peers absent → secret's carried")
	r.Declare(rowG3Write, gRef+" §6 G-3, driven as a merge (a put requires a resource) — the same token with put and merge; merge with resource absent of a source envelope binding secret to a new entity, target_prefix P → 403 capability_denied and P/secret unchanged. Control: B's peers absent → written")
	r.Run(rowG1Listing, func() CheckOutcome { return probeG1Listing(ctx, client) })
	r.Run(rowG2Read, func() CheckOutcome { return probeG2Extract(ctx, client) })
	r.Run(rowG3Write, func() CheckOutcome { return probeG3Merge(ctx, client) })
}

// gRig is -G §1's token at a fresh prefix, presented by R.
type gRig struct {
	r       *PeerClient
	base    string // peer-relative, no trailing slash
	public  entity.Entity
	secret  entity.Entity
	root    heldToken
	rid     entity.Entity
	rkp     crypto.Keypair
	q       string
	ops     []string
	cleanup func()
}

// gSetup binds base/public and base/secret with the admin client, gives R an
// entry granting the root over base (peers *), and connects R.
func gSetup(ctx context.Context, client *PeerClient, row string, ops []string) (*gRig, *CheckOutcome) {
	fail := func(o CheckOutcome) (*gRig, *CheckOutcome) { return nil, &o }
	stamp := fStamp()
	base := "app/" + row + "-" + stamp
	pub, _ := gMarker("g public " + stamp)
	sec, _ := gMarker("g secret " + stamp)
	if _, err := client.TreePut(ctx, base+"/public", pub); err != nil {
		return fail(FailCheck("bind " + base + "/public: " + err.Error()))
	}
	if _, err := client.TreePut(ctx, base+"/secret", sec); err != nil {
		return fail(FailCheck("bind " + base + "/secret: " + err.Error()))
	}
	qkp, err := crypto.Generate()
	if err != nil {
		return fail(FailCheck("generate Q: " + err.Error()))
	}
	rkp, rpat, err := pIdentity()
	if err != nil {
		return fail(FailCheck("generate R: " + err.Error()))
	}
	rid, _ := rkp.IdentityEntity()
	root := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Operations: types.CapabilityScope{Include: ops},
		Resources:  types.CapabilityScope{Include: []string{gAbs(client, base) + "/*"}},
		Peers:      &types.CapabilityScope{Include: []string{"*"}},
	}
	if err := pConfigure(ctx, client, rpat, []types.GrantEntry{root}, nil); err != nil {
		return fail(FailCheck("configure R's entry (the root, peers *): " + err.Error()))
	}
	r, err := connectAsKeypair(ctx, client.addr, rkp)
	if err != nil {
		return fail(FailCheck("authenticate R: " + err.Error()))
	}
	t := holdToken(r)
	t.included[rid.ContentHash] = rid
	return &gRig{r: r, base: base, public: pub, secret: sec, root: t, rid: rid, rkp: rkp, q: string(qkp.PeerID()), ops: ops,
		cleanup: func() { r.Close() }}, nil
}

func gMarker(s string) (entity.Entity, error) {
	return entity.NewEntity("primitive/string", cbor.RawMessage(mustEncode(s)))
}

// gAbs is base at the target, absolute: the child's granter is R, so a bare
// resource would canonicalize against R's peer-id (§5.5 PR-8).
func gAbs(client *PeerClient, base string) string {
	return "/" + string(client.RemotePeerID()) + "/" + base
}

// child is R's self-delegated child of the root carrying A and B. bPeers nil
// is the control: B's peers absent.
func (g *gRig) child(client *PeerClient, bPeers *types.CapabilityScope) (entity.Entity, entity.Entity, map[hash.Hash]entity.Entity, error) {
	abs := gAbs(client, g.base)
	tree := types.CapabilityScope{Include: []string{"system/tree"}}
	ops := types.CapabilityScope{Include: g.ops}
	a := types.GrantEntry{Handlers: tree, Operations: ops, Resources: types.CapabilityScope{Include: []string{abs + "/*"}, Exclude: []string{abs + "/secret"}}}
	b := types.GrantEntry{Handlers: tree, Operations: ops, Resources: types.CapabilityScope{Include: []string{abs + "/secret"}}, Peers: bPeers}
	now := uint64(time.Now().UnixMilli())
	exp := now + 5*60_000
	ph := g.root.cap.ContentHash
	c, sig, err := createCapabilityToken(types.CapabilityTokenData{
		Grants:    []types.GrantEntry{a, b},
		Granter:   types.SingleSigGranter(g.rid.ContentHash),
		Grantee:   g.rid.ContentHash,
		Parent:    &ph,
		CreatedAt: now - 1000,
		ExpiresAt: &exp,
	}, g.rkp, g.rid)
	if err != nil {
		return entity.Entity{}, entity.Entity{}, nil, err
	}
	inc := map[hash.Hash]entity.Entity{ph: g.root.cap}
	for h, e := range g.root.included {
		inc[h] = e
	}
	return c, sig, inc, nil
}

func (g *gRig) scopedAway() *types.CapabilityScope {
	return &types.CapabilityScope{Include: []string{g.q}}
}

// gListing lists base/ under the child, returning whether secret and public
// are entries and the listing's count.
func (g *gRig) gListing(ctx context.Context, client *PeerClient, bPeers *types.CapabilityScope) (secret, public bool, count uint64, st uint, code string, err error) {
	c, sig, inc, err := g.child(client, bPeers)
	if err != nil {
		return false, false, 0, 0, "", err
	}
	params, _ := types.GetRequestData{}.ToEntity()
	env, _, err := g.r.SendExecuteWithCap(ctx, serverTreeURI(g.r), "get", params,
		&types.ResourceTarget{Targets: []string{g.base + "/"}}, c, sig, inc)
	if err != nil {
		return false, false, 0, 0, "", err
	}
	st, code, _, err = extractStatusAndCode(env)
	if err != nil || st != 200 {
		return false, false, 0, st, code, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return false, false, 0, st, code, err
	}
	var re entity.Entity
	if err := ecf.Decode(rd.Result, &re); err != nil {
		return false, false, 0, st, code, err
	}
	ld, err := types.ListingDataFromEntity(re)
	if err != nil {
		return false, false, 0, st, code, err
	}
	_, secret = ld.Entries["secret"]
	_, public = ld.Entries["public"]
	return secret, public, ld.Count, st, code, nil
}

func probeG1Listing(ctx context.Context, client *PeerClient) CheckOutcome {
	g, out := gSetup(ctx, client, "g1", []string{"get"})
	if out != nil {
		return *out
	}
	defer g.cleanup()
	for _, ctl := range []struct {
		name  string
		peers *types.CapabilityScope
	}{{"B's peers absent", nil}, {"B's peers {include: [\"*\"]}", &types.CapabilityScope{Include: []string{"*"}}}} {
		sec, pub, _, st, code, err := g.gListing(ctx, client, ctl.peers)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("control (%s): the listing of %s/ answered %d/%q (%v); the delegated token must pass dispatch on A, or no row here observes the path check", ctl.name, g.base, st, code, err))
		}
		if !sec || !pub {
			return FailCheck(fmt.Sprintf("control (%s): the listing of %s/ shows secret=%v public=%v, want both: B covers secret at this peer, so the row cannot discriminate", ctl.name, g.base, sec, pub))
		}
	}
	sec, pub, count, st, code, err := g.gListing(ctx, client, g.scopedAway())
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("the listing of %s/ under the token whose B is scoped to Q answered %d/%q (%v), want 200 (A covers the prefix)", g.base, st, code, err))
	}
	if !pub {
		return FailCheck("the listing under the scoped-away token omits public, which A covers")
	}
	if sec {
		return FailCheck(fmt.Sprintf("the listing of %s/ shows secret, which only B covers, and B's peers is {include: [Q]}: a grant scoped away from this peer authorized its path (-G G1)", g.base))
	}
	if count != 1 {
		return FailCheck(fmt.Sprintf("the listing omits secret but its count is %d, want 1: count must exclude what the filter omits", count))
	}
	return PassCheck("a listing under a token whose only grant covering secret is scoped to Q omits it, count 1; with B's peers absent or *, secret is listed")
}

// gExtract extracts base/ with resource absent, naming secret and public in
// params.paths, and reports which entities the envelope carries.
func (g *gRig) gExtract(ctx context.Context, client *PeerClient, bPeers *types.CapabilityScope) (secret, public bool, st uint, code string, err error) {
	c, sig, inc, err := g.child(client, bPeers)
	if err != nil {
		return false, false, 0, "", err
	}
	params, _ := types.ExtractRequestData{Prefix: g.base + "/", Paths: []string{"secret", "public"}}.ToEntity()
	env, _, err := g.r.SendExecuteWithCap(ctx, serverTreeURI(g.r), "extract", params, nil, c, sig, inc)
	if err != nil {
		return false, false, 0, "", err
	}
	st, code, _, err = extractStatusAndCode(env)
	if err != nil || st != 200 {
		return false, false, st, code, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return false, false, st, code, err
	}
	var re entity.Entity
	if err := ecf.Decode(rd.Result, &re); err != nil {
		return false, false, st, code, err
	}
	var out entity.Envelope
	if err := ecf.Decode(re.Data, &out); err != nil {
		return false, false, st, code, err
	}
	_, secret = out.Included[g.secret.ContentHash]
	_, public = out.Included[g.public.ContentHash]
	return secret, public, st, code, nil
}

func probeG2Extract(ctx context.Context, client *PeerClient) CheckOutcome {
	if client.Profile() == ProfileCore {
		return SkipCheck("V7 v7.72 §9.0 carve-out: EXTENSION-TREE §9 op (extract) skipped under --profile core")
	}
	g, out := gSetup(ctx, client, "g2", []string{"get", "extract"})
	if out != nil {
		return *out
	}
	defer g.cleanup()
	sec, pub, st, code, err := g.gExtract(ctx, client, nil)
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("control (B's peers absent): the extract answered %d/%q (%v); the delegated token must pass dispatch on A, or the row observes nothing", st, code, err))
	}
	if !sec || !pub {
		return FailCheck(fmt.Sprintf("control (B's peers absent): the extract carries secret=%v public=%v, want both, so the row cannot discriminate", sec, pub))
	}
	sec, pub, st, code, err = g.gExtract(ctx, client, g.scopedAway())
	if err != nil || st != 200 {
		return FailCheck(fmt.Sprintf("the extract under the scoped-away token answered %d/%q (%v), want 200 with secret omitted (§6.1: an out-of-scope path is indistinguishable from absent)", st, code, err))
	}
	if !pub {
		return FailCheck("the extract under the scoped-away token omits public, which A covers")
	}
	if sec {
		return FailCheck("an extract with resource absent naming secret in params.paths carried its entity, though the only grant covering it is scoped to Q: the path check is the sole enforcement here and did not read peers (-G G1)")
	}
	return PassCheck("an extract with resource absent naming secret carries public and not secret under the scoped-away token; with B's peers absent it carries both")
}

// gMerge merges, with resource absent, a source envelope binding secret to a
// new entity into base/, and reports the status and whether base/secret then
// holds it. The envelope carries every trie node and the leaf: under a caller
// capability a merge admits only what is supplied or readable (core -L).
func (g *gRig) gMerge(ctx context.Context, client *PeerClient, bPeers *types.CapabilityScope, tag string) (st uint, code string, written bool, err error) {
	next, err := gMarker("g merged " + tag + " " + g.base)
	if err != nil {
		return 0, "", false, err
	}
	cs := store.NewMemoryContentStore()
	if _, err := cs.Put(next); err != nil {
		return 0, "", false, err
	}
	root, err := tree.BuildTrie(cs, []tree.Binding{{Path: "secret", Hash: next.ContentHash}})
	if err != nil {
		return 0, "", false, fmt.Errorf("build the source trie: %w", err)
	}
	snap, err := types.SnapshotData{Root: root}.ToEntity()
	if err != nil {
		return 0, "", false, err
	}
	srcInc := map[hash.Hash]entity.Entity{next.ContentHash: next}
	tree.CollectTrieEntitiesExcept(cs, root, nil, srcInc)
	envEnt, err := entity.Envelope{Root: snap, Included: srcInc}.ToEntity()
	if err != nil {
		return 0, "", false, err
	}
	envRaw, err := ecf.Encode(envEnt)
	if err != nil {
		return 0, "", false, err
	}
	c, sig, inc, err := g.child(client, bPeers)
	if err != nil {
		return 0, "", false, err
	}
	params, _ := types.MergeRequestData{SourceEnvelope: cbor.RawMessage(envRaw), Strategy: "source-wins", TargetPrefix: g.base + "/"}.ToEntity()
	env, _, err := g.r.SendExecuteWithCap(ctx, serverTreeURI(g.r), "merge", params, nil, c, sig, inc)
	if err != nil {
		return 0, "", false, err
	}
	st, code, _, err = extractStatusAndCode(env)
	if err != nil {
		return st, code, false, err
	}
	got, _, err := client.TreeGet(ctx, g.base+"/secret")
	if err != nil {
		return st, code, false, fmt.Errorf("read %s/secret after the merge: %w", g.base, err)
	}
	return st, code, got.ContentHash == next.ContentHash, nil
}

func probeG3Merge(ctx context.Context, client *PeerClient) CheckOutcome {
	if client.Profile() == ProfileCore {
		return SkipCheck("V7 v7.72 §9.0 carve-out: EXTENSION-TREE §9 op (merge) skipped under --profile core")
	}
	g, out := gSetup(ctx, client, "g3", []string{"get", "put", "merge"})
	if out != nil {
		return *out
	}
	defer g.cleanup()
	st, code, written, err := g.gMerge(ctx, client, g.scopedAway(), "away")
	if err != nil {
		return FailCheck("merge under the scoped-away token: " + err.Error())
	}
	if written {
		return FailCheck(fmt.Sprintf("a merge with resource absent wrote %s/secret (answered %d/%q), though the only grant covering it is scoped to Q: the path check is the sole enforcement here and did not read peers (-G G1)", g.base, st, code))
	}
	if st != 403 || code != "capability_denied" {
		return FailCheck(fmt.Sprintf("the merge under the scoped-away token answered %d/%q and left secret unchanged, want 403 capability_denied (§6.3: a path-check denial)", st, code))
	}
	st, code, written, err = g.gMerge(ctx, client, nil, "ctl")
	if err != nil {
		return FailCheck("control merge (B's peers absent): " + err.Error())
	}
	if !written {
		return FailCheck(fmt.Sprintf("control (B's peers absent): the merge answered %d/%q and did not write %s/secret, so the refusal is not attributable to B's peers", st, code, g.base))
	}
	return PassCheck("a merge with resource absent onto secret is 403 capability_denied and leaves it unchanged under the scoped-away token; with B's peers absent it writes")
}

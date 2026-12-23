// Package follow keeps a prefix on this peer current from another peer's
// versions: the standing follow of EXTENSION-REVISION §6.3, which
// SDK-EXTENSION-OPERATIONS lists as an SDK convenience composed from handler
// operations. It adds no operation and no wire form.
//
// # The composition
//
// Peer B follows peer A's prefix P:
//
//  1. B installs a STANDING continuation at an inbox path of its own. Its one
//     step is B's own `system/revision` `pull` of P from A. It carries no
//     `remaining_executions`, so it is never consumed.
//  2. B subscribes on A to `system/revision/{H}/head`, where H is the prefix
//     hash of A's absolute P. The deliver token is rooted at B and granted
//     to A (deliver-token DRAFT 2), so A delivers into B's inbox under B's
//     own authority.
//  3. Every head advance on A lands in that inbox, and the inbox advances
//     the continuation. The notification is a trigger only: the step has
//     params and no result_field, so the payload is ignored and the pull
//     reads A's head itself.
//  4. B pulls once at start, because a subscription reports only advances
//     after it exists. [Follow.Sync] is the same pull on demand, for a
//     catch-up after B or A was unreachable: a delivery that fails while B
//     is offline binds a lost marker at A and is not retried.
//
// The pull is one dispatched operation, never fetch, fetch-entities and
// merge driven from here: a continuation step dispatches one operation, and
// `pull` is where the trie walk lives (APP-CONVENTION-FILES F-11).
//
// # What it does not do
//
//   - Bytes. A pull converges a prefix's records; the files' bytes are a
//     second leg (F-14), and which bytes a device keeps is the device's.
//   - Rule agreement. F-13 has the host compare the two folder records'
//     merge rules before each pull. A standing step's params are fixed at
//     install, so the rule passed is the one in [Spec] when Start ran. A
//     host restarts the follow when either side's rule changes. The
//     race-free form, the merge comparing the rules its two heads carry, is
//     F-13's Q9.
//   - Reconnects. Nothing here watches the link. A host that knows when a
//     counterpart comes back calls Sync.
//
// # Authority
//
// Both credentials are roots B signs, recorded as issued (-K) with their
// signatures bound at B's invariant pointer:
//
//   - the follow capability: B to B. `system/continuation` `install` on the
//     inbox path; `system/revision` `pull` on P; `system/tree` `get` and
//     `put` on P. It authorizes the install and is the
//     continuation's dispatch_capability, so every write the step causes is
//     the pull's, under it. `get` on P is what lets the merge read P's
//     history: without it a version B already holds is refused as not held
//     (core -L Amendment 5 item 2), and a mesh peer is notified of versions
//     it already merged from another peer all the time. `put` on P is what
//     the merge's bindings are written under (EXTENSION-REVISION §9.5).
//   - the deliver token: B to A, `system/inbox` `receive` on the inbox path.
//
// The subscribe and the pull's reads at A ride B's connection capability
// from A, so A must grant B `system/subscription` `subscribe` on the head
// path and `system/revision` `fetch` and `fetch-entities` on P.
//
// Start and Stop are the host's code, not REVISION's: this package is an SDK
// convenience a host calls, and no handler's operation makes the subscribe or
// the unsubscribe (core -C Am. 8 §14; binding-admits §23.1, *the executing
// handler*). So both are the peer's own act, dispatched as one
// (LocalExecuteRequest.PeerOwnAct), never sent around the dispatcher
// (cmd/internal/hygiene TestExtNeverSendsAroundTheOutboundGate).
package follow

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/peer"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// InboxPrefix is where every follow's inbox lives on the follower.
const InboxPrefix = "system/inbox/revision-follow/"

// Spec names one standing follow.
type Spec struct {
	// Name labels the follow and names its inbox, InboxPrefix+Name. One
	// segment; unique on this peer.
	Name string
	// Prefix is the prefix on this peer, peer-relative, ending in "/".
	Prefix string
	// Remote is the peer followed.
	Remote crypto.PeerID
	// RemotePrefix is the prefix on Remote when it differs (two people's
	// copies of one folder). Empty means Prefix.
	RemotePrefix string
	// Strategy and DeletionResolution are passed on every pull (REVISION
	// 3.17 H-7). Empty leaves the peer's merge config in force; a folder
	// passes both, always (F-13).
	Strategy           string
	DeletionResolution string
}

// Follow is a running standing follow.
type Follow struct {
	Spec
	// SubscriptionID is the subscription on Remote.
	SubscriptionID string
	// InboxPath is the follower's inbox path the continuation is bound at.
	InboxPath string
	// HeadPattern is the path subscribed to on Remote.
	HeadPattern string

	p       *peer.Peer
	cap     entity.Entity
	capSig  entity.Entity
	pullRaw cbor.RawMessage
}

// Start installs the standing follow on p, subscribes on the remote, and
// pulls once.
func Start(ctx context.Context, p *peer.Peer, s Spec) (*Follow, error) {
	if s.Name == "" || strings.Contains(s.Name, "/") {
		return nil, fmt.Errorf("follow: name %q must be one non-empty segment", s.Name)
	}
	if !strings.HasSuffix(s.Prefix, "/") || strings.HasPrefix(s.Prefix, "/") {
		return nil, fmt.Errorf("follow: prefix %q must be peer-relative and end in /", s.Prefix)
	}
	if s.Remote == "" || s.Remote == p.PeerID() {
		return nil, fmt.Errorf("follow: remote must be another peer")
	}
	remotePrefix := s.RemotePrefix
	if remotePrefix == "" {
		remotePrefix = s.Prefix
	}
	local := string(p.PeerID())
	f := &Follow{
		Spec:        s,
		InboxPath:   InboxPrefix + s.Name,
		HeadPattern: "/" + string(s.Remote) + "/system/revision/" + revision.PrefixHash("/"+string(s.Remote)+"/"+remotePrefix) + "/head",
		p:           p,
	}

	// Under per-file a per-call value makes a pull a merge a person asks for
	// (§5), which never runs on a follow: a follow goes in by the sync merge
	// alone (FOLLOWING R-1), and the folder's rule is its .merge-rule.
	strategy, deletion := s.Strategy, s.DeletionResolution
	if revision.PerFileOn() {
		strategy, deletion = "", ""
	}
	pullRaw, err := ecf.Encode(types.RevisionPullParamsData{
		Prefix:             s.Prefix,
		Remote:             string(s.Remote),
		RemotePrefix:       s.RemotePrefix,
		Strategy:           strategy,
		DeletionResolution: deletion,
	})
	if err != nil {
		return nil, fmt.Errorf("follow: encode pull params: %w", err)
	}
	f.pullRaw = pullRaw

	// The follow capability: install on the inbox, pull on the prefix.
	inboxAbs := "/" + local + "/" + f.InboxPath
	prefixAbs := "/" + local + "/" + s.Prefix
	f.cap, f.capSig, err = mintRoot(p, p.Identity().ContentHash, []types.GrantEntry{
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/continuation"}},
			Resources:  types.CapabilityScope{Include: []string{inboxAbs}},
			Operations: types.CapabilityScope{Include: []string{"install"}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/revision"}},
			Resources:  types.CapabilityScope{Include: []string{prefixAbs, prefixAbs + "*"}},
			Operations: types.CapabilityScope{Include: []string{"pull"}},
		},
		{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{prefixAbs, prefixAbs + "*"}},
			Operations: types.CapabilityScope{Include: []string{"get", "put"}},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("follow: mint follow capability: %w", err)
	}

	cont, err := types.ContinuationData{
		Target:             "system/revision",
		Operation:          "pull",
		Resource:           &types.ResourceTarget{Targets: []string{s.Prefix}},
		Params:             pullRaw,
		DispatchCapability: f.cap.ContentHash,
	}.ToEntity()
	if err != nil {
		return nil, fmt.Errorf("follow: build continuation: %w", err)
	}
	st, res, err := f.local(ctx, "system/continuation", "install", cont, f.InboxPath)
	if err != nil {
		return nil, fmt.Errorf("follow: install: %w", err)
	}
	if st != 200 {
		return nil, fmt.Errorf("follow: install answered %d %s", st, errorCode(res))
	}

	// The deliver token: rooted here, granted to the remote.
	remoteIdentity, err := types.ComputePeerIdentityHashFromPeerID(s.Remote)
	if err != nil {
		return nil, fmt.Errorf("follow: remote identity: %w", err)
	}
	tok, tokSig, err := mintRoot(p, remoteIdentity, []types.GrantEntry{{
		Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
		Resources:  types.CapabilityScope{Include: []string{inboxAbs}},
		Operations: types.CapabilityScope{Include: []string{"receive"}},
	}})
	if err != nil {
		return nil, fmt.Errorf("follow: mint deliver token: %w", err)
	}
	sub, err := types.SubscriptionRequestData{
		Events:       []string{"created", "updated"},
		DeliverTo:    types.DeliverySpec{URI: "entity://" + local + "/" + f.InboxPath, Operation: "receive"},
		DeliverToken: tok.ContentHash,
	}.ToEntity()
	if err != nil {
		return nil, fmt.Errorf("follow: build subscribe: %w", err)
	}
	resp, err := p.Dispatcher().DispatchLocalExecute(ctx, protocol.LocalExecuteRequest{
		URI:        "entity://" + string(s.Remote) + "/system/subscription",
		Operation:  "subscribe",
		Params:     sub,
		Resource:   &types.ResourceTarget{Targets: []string{f.HeadPattern}},
		Included:   map[hash.Hash]entity.Entity{tok.ContentHash: tok, tokSig.ContentHash: tokSig, p.Identity().ContentHash: p.Identity()},
		PeerOwnAct: true, // the host's own act: see Authority above
	})
	if err != nil {
		return nil, fmt.Errorf("follow: subscribe on %s: %w", s.Remote, err)
	}
	if resp.Status != 200 {
		return nil, fmt.Errorf("follow: subscribe on %s answered %d %s", s.Remote, resp.Status, responseCode(resp))
	}
	var sd types.SubscriptionData
	if err := ecf.Decode(resp.Result.Data, &sd); err != nil || sd.SubscriptionID == "" {
		return nil, fmt.Errorf("follow: subscribe result carried no subscription_id")
	}
	f.SubscriptionID = sd.SubscriptionID

	if _, err := f.Sync(ctx); err != nil {
		return f, fmt.Errorf("follow: first pull: %w", err)
	}
	return f, nil
}

// Sync runs the follow's pull once, now: the catch-up a host runs when the
// counterpart is reachable again. It is the same pull the continuation
// runs, under the same capability.
func (f *Follow) Sync(ctx context.Context) (types.RevisionMergeResultData, error) {
	params, err := entity.NewEntity(types.TypeRevisionPullParams, f.pullRaw)
	if err != nil {
		return types.RevisionMergeResultData{}, err
	}
	st, res, err := f.local(ctx, "system/revision", "pull", params, f.Prefix)
	if err != nil {
		return types.RevisionMergeResultData{}, err
	}
	if st != 200 {
		return types.RevisionMergeResultData{}, fmt.Errorf("pull answered %d %s", st, errorCode(res))
	}
	var mr types.RevisionMergeResultData
	if err := ecf.Decode(res, &mr); err != nil {
		return types.RevisionMergeResultData{}, fmt.Errorf("decode merge result: %w", err)
	}
	return mr, nil
}

// Stop unsubscribes on the remote and unbinds the continuation. It does not
// revoke the two roots; they authorize nothing once the subscription and
// the continuation are gone, and they expire with nothing.
func (f *Follow) Stop(ctx context.Context) error {
	cancel, err := types.SubscriptionCancelData{SubscriptionID: f.SubscriptionID}.ToEntity()
	if err != nil {
		return err
	}
	var errs []error
	resp, err := f.p.Dispatcher().DispatchLocalExecute(ctx, protocol.LocalExecuteRequest{
		URI:        "entity://" + string(f.Remote) + "/system/subscription",
		Operation:  "unsubscribe",
		Params:     cancel,
		PeerOwnAct: true, // the host's own act: see Authority above
	})
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("unsubscribe on %s: %w", f.Remote, err))
	case resp.Status != 200:
		errs = append(errs, fmt.Errorf("unsubscribe on %s answered %d %s", f.Remote, resp.Status, responseCode(resp)))
	}
	if _, _, err := f.p.LocationIndex().Remove(f.InboxPath); err != nil {
		errs = append(errs, fmt.Errorf("unbind the continuation: %w", err))
	}
	return errors.Join(errs...)
}

// local dispatches one self-authored EXECUTE on this peer under the follow
// capability.
func (f *Follow) local(ctx context.Context, uri, op string, params entity.Entity, resource string) (uint, cbor.RawMessage, error) {
	env, err := protocol.CreateAuthenticatedExecute(f.p.Keypair(), f.p.Identity(), f.cap,
		fmt.Sprintf("follow-%s-%d", op, time.Now().UnixNano()), uri, op, params,
		&types.ResourceTarget{Targets: []string{resource}})
	if err != nil {
		return 0, nil, err
	}
	env.Include(f.capSig)
	respEnv, err := f.p.Dispatcher().DispatchLocalEnvelope(ctx, env)
	if err != nil {
		return 0, nil, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(respEnv.Root)
	if err != nil {
		return 0, nil, err
	}
	if len(rd.Result) == 0 {
		return rd.Status, nil, nil
	}
	var res entity.Entity
	if err := ecf.Decode(rd.Result, &res); err != nil {
		return rd.Status, nil, err
	}
	return rd.Status, res.Data, nil
}

// mintRoot signs a root of p's granting grants to grantee, records it as
// issued (-K K3), and keeps its signature at p's invariant pointer (core
// §3.5). It is the peer's own act: an embedder holding the peer configures a
// follow of its own prefix, and no caller's request is answered by it.
func mintRoot(p *peer.Peer, grantee hash.Hash, grants []types.GrantEntry) (entity.Entity, entity.Entity, error) {
	identity := p.Identity()
	tok, err := types.CapabilityTokenData{
		Grants:    grants,
		Granter:   types.SingleSigGranter(identity.ContentHash),
		Grantee:   grantee,
		CreatedAt: uint64(time.Now().UnixMilli()),
		Nonce:     capability.NewNonce(),
	}.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	sig, err := types.SignatureData{
		Target:    tok.ContentHash,
		Signer:    identity.ContentHash,
		Signature: p.Keypair().Sign(tok.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	cs, li := p.Store(), p.LocationIndex()
	if err := capability.RecordIssuance(cs, li.Set, tok); err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	// The recorded root is held, so its signature is kept at this peer's
	// invariant pointer through system/signature:keep's own road (core §3.5).
	if _, err := handler.Keep(cs, li, li.Set, sig, identity); err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	return tok, sig, nil
}

func errorCode(raw cbor.RawMessage) string {
	var ed types.ErrorData
	if len(raw) == 0 || ecf.Decode(raw, &ed) != nil {
		return ""
	}
	return ed.Code
}

func responseCode(r *handler.Response) string {
	if r == nil {
		return ""
	}
	return errorCode(r.Result.Data)
}

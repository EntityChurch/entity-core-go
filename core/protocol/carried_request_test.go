package protocol

import (
	"strings"
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestCarriedRequestExpiryGate drives carried-request DRAFT 2 §3 at the
// dispatcher, on an established session: which requests must carry
// expires_at, and that an expired one is refused whatever carried it. The gate
// runs after the address gate and before the signature, so a request that
// passes it is answered by a later step (here the capability, which the
// fixture does not satisfy) — never by the gate's own two codes.
//
// Mutations: make IsCarried ignore SessionSecure → the "own author over plain"
// and "zero-value binding" rows pass the gate; drop the author comparison →
// the "another author" row passes it; remove the expiry arm → the "expired"
// rows reach the capability step.
func TestCarriedRequestExpiryGate(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	strangerKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)
	callerID, _ := callerKP.IdentityEntity()
	strangerID, _ := strangerKP.IdentityEntity()
	uri := entity.PathToURI("/" + string(localKP.PeerID()) + "/system/tree")
	now := capability.FreshnessNow()
	future := now + 60_000
	past := now - 2*capability.MaxSkewMs

	type row struct {
		name      string
		author    crypto.Keypair
		authorID  entity.Entity
		secure    bool
		channel   string
		expiresAt *uint64
		want      string // "gate-400", "gate-403", or "passes"
	}
	rows := []row{
		{"own author, secure binding, no expires_at", callerKP, callerID, true, "ecs", nil, "passes"},
		{"own author, plain, no expires_at", callerKP, callerID, false, "plain", nil, "gate-400"},
		{"own author, plain, expires_at ahead", callerKP, callerID, false, "plain", &future, "passes"},
		{"own author, zero-value binding security, no expires_at", callerKP, callerID, false, "", nil, "gate-400"},
		{"another author, secure binding, no expires_at", strangerKP, strangerID, true, "ecs", nil, "gate-400"},
		{"another author, secure binding, expires_at ahead", strangerKP, strangerID, true, "tls13", &future, "passes"},
		{"own author, secure binding, expired", callerKP, callerID, true, "ecs", &past, "gate-403"},
		{"another author, plain, expired", strangerKP, strangerID, false, "plain", &past, "gate-403"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			env, err := CreateAuthenticatedExecute(r.author, r.authorID, r.authorID, "car-1", uri, "get", r.authorID, nil,
				&AsyncDelivery{ExpiresAt: r.expiresAt})
			if err != nil {
				t.Fatal(err)
			}
			cs := NewConnectionState()
			cs.Completed = true
			cs.SessionBinding = make([]byte, 32)
			cs.SessionChannel = r.channel
			cs.SessionSecure = r.secure
			cs.RemoteIdentityHash = callerID.ContentHash
			cs.RemotePeerID = callerKP.PeerID()
			st, code := dispatchStatusCode(t, d, env, cs)
			gate400 := st == 400 && code == "invalid_request"
			gate403 := st == 403 && code == "request_expired"
			switch r.want {
			case "gate-400":
				if !gate400 {
					t.Fatalf("got (%d, %q), want (400, invalid_request)", st, code)
				}
			case "gate-403":
				if !gate403 {
					t.Fatalf("got (%d, %q), want (403, request_expired)", st, code)
				}
			default:
				if gate400 || gate403 {
					t.Fatalf("refused by the carried-request gate: (%d, %q)", st, code)
				}
			}
		})
	}
}

// TestRequestExpiryBoundary pins the deadline to §5.5's predicate: valid
// strictly before expires_at + S, expired at it.
func TestRequestExpiryBoundary(t *testing.T) {
	exp := uint64(1_000_000)
	s := uint64(30_000)
	var author hash.Hash
	author.Digest[0] = 1
	ed := carriedFixture(author, &exp)
	if st, _, _ := RequestDeadlineRefusal(ed, exp+s-1, s); st != 0 {
		t.Fatalf("one ms before expires_at + S: refused %d", st)
	}
	st, code, msg := RequestDeadlineRefusal(ed, exp+s, s)
	if st != 403 || code != "request_expired" || !strings.Contains(msg, "expires_at") {
		t.Fatalf("at expires_at + S: got (%d, %q)", st, code)
	}
}

// TestRefusalOrderF110 drives carried-request DRAFT 3 §9's three order rows
// at the dispatcher (§3's order, F110): the deadline after the signature and
// before the chain; once_unsupported in the once step, after check_permission.
// The fixture's capability is not one, so a request that reaches the chain is
// refused 403 there.
//
// Mutations (both run by hand 2026-10-15): judge the deadline after the chain
// → the broken-chain expired row reads 403 capability_denied; put 501
// once_unsupported back with the structural refusals → the once row reads
// 501. Judging it before the signature makes the forged row read 403.
func TestRefusalOrderF110(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	forgerKP, _ := crypto.Generate()
	// d.Once is nil: this peer does not offer once.
	h := &grant813OKHandler{}
	d := newF12Dispatcher(t, localKP)
	d.Registry.Register("app/ord", h)
	if err := SeedHandlersFromRegistry(d.Store, d.LocationIndex, d.Registry); err != nil {
		t.Fatal(err)
	}
	callerID, _ := callerKP.IdentityEntity()
	uri := entity.PathToURI("/" + string(localKP.PeerID()) + "/app/ord")
	now := capability.FreshnessNow()
	ahead := now + 5_000
	past := now - 2*capability.MaxSkewMs
	yes := true
	capEnts := narrowCapFromLocal(t, localKP, callerID)

	for _, r := range []struct {
		name     string
		signer   crypto.Keypair
		exp      *uint64
		once     *bool
		noCapSig bool // the cap's signature withheld: the chain step refuses it
		wantSt   uint
		wantCode string
	}{
		{"expired, bad signature → 401", forgerKP, &past, nil, false, 401, "authentication_failed"},
		{"expired, signed, outside its capability's scope → 403 request_expired", callerKP, &past, nil, false, 403, "request_expired"},
		{"expired, signed, its chain broken → 403 request_expired (the deadline precedes the chain)", callerKP, &past, nil, true, 403, "request_expired"},
		{"not expired, signed, its chain broken → 403 capability_denied (the fixture's chain does fail)", callerKP, &ahead, nil, true, 403, "capability_denied"},
		{"once, outside its capability, at a peer without once → 403, never 501", callerKP, &ahead, &yes, false, 403, ""},
	} {
		t.Run(r.name, func(t *testing.T) {
			ed := types.ExecuteData{
				RequestID: "ord-1", URI: uri, Operation: "get",
				Author: callerID.ContentHash, Capability: capEnts[0].ContentHash,
				Audience: string(localKP.PeerID()), ExpiresAt: r.exp, Once: r.once,
			}
			env := signExecuteAs(t, r.signer, callerID, ed)
			for i, e := range capEnts {
				if r.noCapSig && i == 2 {
					continue
				}
				env.Included[e.ContentHash] = e
			}
			cs := NewConnectionState()
			cs.Completed = true
			cs.SessionBinding = make([]byte, 32)
			cs.SessionChannel = "ecs"
			cs.SessionSecure = true
			cs.RemoteIdentityHash = callerID.ContentHash
			cs.RemotePeerID = callerKP.PeerID()
			st, code := dispatchStatusCode(t, d, env, cs)
			if st != r.wantSt || (r.wantCode != "" && code != r.wantCode) || code == "once_unsupported" || (r.wantCode == "" && code == "request_expired") {
				t.Fatalf("got (%d, %q), want (%d, %q)", st, code, r.wantSt, r.wantCode)
			}
			if h.ran {
				t.Fatal("the handler ran")
			}
		})
	}
}

// narrowCapFromLocal mints a capability from the local peer to grantee,
// signed and valid, covering only a handler no request here names: a request
// presenting it passes the chain and is refused by scope. It returns the cap
// first, then the local identity and the cap's signature.
func narrowCapFromLocal(t *testing.T, localKP crypto.Keypair, grantee entity.Entity) []entity.Entity {
	t.Helper()
	localID, err := localKP.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	capEnt, err := types.CapabilityTokenData{
		Grants: []types.GrantEntry{{
			Handlers:   types.CapabilityScope{Include: []string{"app/elsewhere"}},
			Resources:  types.CapabilityScope{Include: []string{"*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}},
		Granter:   types.SingleSigGranter(localID.ContentHash),
		Grantee:   grantee.ContentHash,
		CreatedAt: 1,
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := types.SignatureData{
		Target: capEnt.ContentHash, Signer: localID.ContentHash,
		Algorithm: crypto.KeyTypeString(localKP.KeyType), Signature: localKP.Sign(capEnt.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return []entity.Entity{capEnt, localID, sig}
}

// signExecuteAs builds an EXECUTE envelope from ed whose signature is made by
// signer and filed under authorID's hash, so a signer that is not the author
// yields a request whose signature does not verify.
func signExecuteAs(t *testing.T, signer crypto.Keypair, authorID entity.Entity, ed types.ExecuteData) entity.Envelope {
	t.Helper()
	raw, err := ecf.Encode(authorID)
	if err != nil {
		t.Fatal(err)
	}
	ed.Params = raw
	ent, err := ed.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := types.SignatureData{
		Target: ent.ContentHash, Signer: authorID.ContentHash,
		Algorithm: crypto.KeyTypeString(signer.KeyType), Signature: signer.Sign(ent.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return entity.Envelope{Root: ent, Included: map[hash.Hash]entity.Entity{
		authorID.ContentHash: authorID, sig.ContentHash: sig,
	}}
}

func carriedFixture(author hash.Hash, exp *uint64) (ed types.ExecuteData) {
	ed.Author = author
	ed.ExpiresAt = exp
	return ed
}

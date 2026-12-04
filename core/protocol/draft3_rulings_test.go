package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestStatedMinimumsAreMemberTypes is the amendment's D-11 (F152,
// PROPOSAL-POST-0.8.3.28 DRAFT 3) and keystone's G-K32-2: the two minimums
// §3.2 states — resource.targets has at least one entry, request_id is
// non-empty — are member types, so a resource with no targets key, targets:
// [], and request_id: "" are each 400 invalid_request ahead of the
// signature: a forged one reads 400, never 401 or 403. The self-excluded
// resource (targets: [P], exclude: [P]) is well-typed and passes member
// types (its control reads 401 at the forged signature; the handler's
// path_required is beyond it). Mutation: drop statedMinimums → the three rows
// read 401.
func TestStatedMinimumsAreMemberTypes(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	forgerKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)
	callerID, _ := callerKP.IdentityEntity()
	local := string(localKP.PeerID())
	exp := capability.FreshnessNow() + 5_000
	cs := NewConnectionState()
	cs.Completed = true
	cs.SessionBinding = make([]byte, 32)
	cs.SessionChannel = "ecs"
	cs.SessionSecure = true
	cs.RemoteIdentityHash = callerID.ContentHash
	cs.RemotePeerID = callerKP.PeerID()
	P := "/" + local + "/a/b"
	send := func(rid string, res *types.ResourceTarget) (uint, string) {
		ed := types.ExecuteData{
			RequestID: rid, URI: entity.PathToURI("/" + local + "/system/tree"), Operation: "get",
			Author: callerID.ContentHash, Audience: local, ExpiresAt: &exp, Resource: res,
			Params: emptyParamsRaw(t),
		}
		root, err := ed.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		sig, _ := types.SignatureData{Target: root.ContentHash, Signer: callerID.ContentHash,
			Algorithm: crypto.KeyTypeString(forgerKP.KeyType), Signature: forgerKP.Sign(root.ContentHash.Bytes())}.ToEntity()
		env := entity.NewEnvelope(root, nil)
		env.Include(callerID)
		env.Include(sig)
		return dispatchStatusCode(t, d, env, cs)
	}
	if st, code := send("m-0", &types.ResourceTarget{Targets: []string{P}, Exclude: []string{P}}); st != 401 {
		t.Fatalf("control, targets: [P], exclude: [P], forged: got (%d, %q), want 401 — well-typed, so it reaches the signature", st, code)
	}
	for _, r := range []struct {
		name string
		rid  string
		res  *types.ResourceTarget
	}{
		{"resource with no targets key", "m-1", &types.ResourceTarget{Exclude: []string{P}}},
		{"targets: []", "m-2", &types.ResourceTarget{Targets: []string{}}},
		{"request_id: \"\"", "", nil},
	} {
		if st, code := send(r.rid, r.res); st != 400 || code != "invalid_request" {
			t.Errorf("%s, forged: got (%d, %q), want 400 invalid_request at member types", r.name, st, code)
		}
	}
}

// TestResourceAdmissionCoversExclude is the amendment's D-14 (F155 b): every
// path the caller writes in resource is admitted, exclude as well as targets,
// so an exclude entry that canonicalizes to NEVER_MATCH is 400 invalid_path —
// not an exclude that empties the set (path_required), and ahead of 404 and
// 403 as F128 orders a bad target. Mutation: admit Targets only → the rows
// read 200 (no handler 404, out of scope 403).
func TestResourceAdmissionCoversExclude(t *testing.T) {
	localKP, _ := crypto.Generate()
	callerKP, _ := crypto.Generate()
	d := newF12Dispatcher(t, localKP)
	d.Registry.Register("app/ord", &grant813OKHandler{})
	if err := SeedHandlersFromRegistry(d.Store, d.LocationIndex, d.Registry); err != nil {
		t.Fatal(err)
	}
	callerID, _ := callerKP.IdentityEntity()
	local := string(localKP.PeerID())
	exp := capability.FreshnessNow() + 5_000
	wide := capFromLocal(t, localKP, callerID, "app/ord")
	narrow := narrowCapFromLocal(t, localKP, callerID)
	send := func(path string, caps []entity.Entity, res *types.ResourceTarget, rid string) (uint, string) {
		ed := types.ExecuteData{
			RequestID: rid, URI: entity.PathToURI("/" + local + "/" + path), Operation: "get",
			Author: callerID.ContentHash, Capability: caps[0].ContentHash, Resource: res,
			Audience: local, ExpiresAt: &exp,
		}
		env := signExecuteAs(t, callerKP, callerID, ed)
		for _, e := range caps {
			env.Included[e.ContentHash] = e
		}
		cs := NewConnectionState()
		cs.Completed = true
		cs.SessionBinding = make([]byte, 32)
		cs.SessionChannel = "ecs"
		cs.SessionSecure = true
		cs.RemoteIdentityHash = callerID.ContentHash
		cs.RemotePeerID = callerKP.PeerID()
		return dispatchStatusCode(t, d, env, cs)
	}
	good := "/" + local + "/a/b"
	if st, code := send("app/ord", wide, &types.ResourceTarget{Targets: []string{good}, Exclude: []string{good + "/c"}}, "x-0"); st != 200 {
		t.Fatalf("control, an admissible exclude: got (%d, %q), want 200", st, code)
	}
	for _, bad := range []string{"../x", "./x", "*/x", "/" + local + "/a//b"} {
		res := &types.ResourceTarget{Targets: []string{good}, Exclude: []string{bad}}
		for _, c := range []struct {
			what string
			path string
			caps []entity.Entity
		}{{"in scope", "app/ord", wide}, {"out of scope", "app/ord", narrow}, {"no handler", "app/none", wide}} {
			if st, code := send(c.path, c.caps, res, "x-"+bad+c.what); st != 400 || code != "invalid_path" {
				t.Errorf("exclude %q, %s: got (%d, %q), want 400 invalid_path at admission", bad, c.what, st, code)
			}
		}
	}
}

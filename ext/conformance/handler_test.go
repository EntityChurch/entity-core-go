package conformance

import (
	"context"
	"testing"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"

	"github.com/fxamacker/cbor/v2"
)

// TestDispatchOutboundManifestGrantIsNarrow pins the GUIDE-CONFORMANCE §7a.1 ⛔
// scaffold-contract requirement: the dispatch-outbound handler declares a NARROW
// InternalScope (echo only), NOT the wide default self-grant. This is the F63
// enabler — a wide grant makes the compose-vs-bypass wire discriminator vacuous
// (both readings return the same answer for every input). A regression that
// drops InternalScope silently restores the omnipotent default, so this guards
// it deterministically.
//
// Mutation witness: removing the InternalScope field falls back to the §6.9
// default self-grant (Handlers/Operations = "*"), and this reddens.
func TestDispatchOutboundManifestGrantIsNarrow(t *testing.T) {
	m := NewDispatchOutboundHandler().Manifest()
	if len(m.InternalScope) == 0 {
		t.Fatal("dispatch-outbound MUST declare a narrow InternalScope (§7a.1 ⛔) — an absent scope falls back to the wide default self-grant, which makes the F63 discriminator vacuous")
	}
	// Every declared grant must be operation-narrow: no "*" in Operations, and
	// the only operation is echo. A wildcard operation is exactly the wide grant
	// the requirement forbids.
	for i, g := range m.InternalScope {
		for _, op := range g.Operations.Include {
			if op == "*" {
				t.Fatalf("InternalScope[%d] includes operation \"*\" — the grant must be a fixed op set (§7a.1 ⛔), not a wildcard", i)
			}
			if op != "echo" {
				t.Fatalf("InternalScope[%d] includes unexpected operation %q — the declared minimum is echo only", i, op)
			}
		}
		for _, h := range g.Handlers.Include {
			if h == "*" {
				t.Fatalf("InternalScope[%d] includes handler \"*\" — the grant must be scoped to system/validate/echo, not a wildcard", i)
			}
			if h != PatternEcho {
				t.Fatalf("InternalScope[%d] includes unexpected handler %q — the declared minimum is %s only", i, h, PatternEcho)
			}
		}
	}
}

// recordingExecute returns a HandlerContext whose Execute records whether it was
// called and answers 200 with a zero result entity, so an ambient dispatch can
// proceed and a refused/rejected one can be observed as "never reached Execute".
func recordingExecute(called *bool) *handler.HandlerContext {
	return &handler.HandlerContext{
		Execute: func(ctx context.Context, uri, operation string, params entity.Entity, opts ...handler.ExecuteOption) (*handler.Response, error) {
			*called = true
			return &handler.Response{Status: 200, Result: entity.Entity{}}, nil
		},
	}
}

func mustDispatchParams(t *testing.T, m map[string]interface{}) entity.Entity {
	t.Helper()
	raw, err := ecf.Encode(m)
	if err != nil {
		t.Fatalf("encode params map: %v", err)
	}
	ent, err := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
	if err != nil {
		t.Fatalf("build params entity: %v", err)
	}
	return ent
}

// TestDispatchOutboundPartialTripleRejected pins the §7a.1 all-or-none rule: a
// PARTIAL reentry authority set (credential present, granters/signatures absent)
// is malformed — 400 invalid_params — not silently treated as ambient. A partial
// credential that degraded to ambient would run the ambient authority arm with a
// caller who thinks they presented authority; the refusal must be explicit.
func TestDispatchOutboundPartialTripleRejected(t *testing.T) {
	h := NewDispatchOutboundHandler()
	dummy, err := ecf.Encode(map[string]interface{}{"placeholder": true})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	req := &handler.Request{
		Operation: "dispatch",
		Params: mustDispatchParams(t, map[string]interface{}{
			"target":             "entity://peer/system/validate/echo",
			"operation":          "echo",
			"reentry_capability": cbor.RawMessage(dummy),
			// reentry_granters / reentry_cap_signatures deliberately omitted.
		}),
		Context: recordingExecute(&called),
	}
	resp, err := h.Handle(context.Background(), req)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
	if resp.Status != 400 {
		t.Fatalf("partial reentry triple: status %d, want 400 invalid_params (§7a.1 all-or-none)", resp.Status)
	}
	if called {
		t.Fatal("partial reentry triple reached Execute — a malformed credential must be refused at param validation, not dispatched")
	}
}

// TestDispatchOutboundAmbientProceeds is the control: with NO reentry authority
// at all (the ambient arm), the handler proceeds to the outbound sub-dispatch
// (which the peer's own §5.2/§6.8 gate then evaluates). Without this control the
// partial-rejection test would pass on a handler that refuses everything.
func TestDispatchOutboundAmbientProceeds(t *testing.T) {
	h := NewDispatchOutboundHandler()
	valueRaw, err := ecf.Encode(map[string]interface{}{"value": "x"})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	req := &handler.Request{
		Operation: "dispatch",
		Params: mustDispatchParams(t, map[string]interface{}{
			"target":    "entity://peer/system/validate/echo",
			"operation": "echo",
			"value":     cbor.RawMessage(valueRaw),
			// no reentry_* fields → ambient arm.
		}),
		Context: recordingExecute(&called),
	}
	resp, err := h.Handle(context.Background(), req)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
	if !called {
		t.Fatalf("ambient dispatch did not reach Execute (status %d) — the ambient arm must proceed to the sub-dispatch so the outbound gate can evaluate it", resp.Status)
	}
}

// capturingExecute is recordingExecute that also keeps the options the
// sub-dispatch was given, so a row can read the capability and chain it carried.
func capturingExecute(called *bool, got *handler.ExecuteOpts) *handler.HandlerContext {
	return &handler.HandlerContext{
		Execute: func(ctx context.Context, uri, operation string, params entity.Entity, opts ...handler.ExecuteOption) (*handler.Response, error) {
			*called = true
			for _, o := range opts {
				o(got)
			}
			return &handler.Response{Status: 200, Result: entity.Entity{}}, nil
		},
	}
}

// presentedTriple encodes a reentry capability, granter and signature at the
// floor, plus an edit applied to the capability before it is encoded.
func presentedTriple(t *testing.T, editCap func(*entity.Entity)) (capEnt, sigEnt entity.Entity, params entity.Entity) {
	t.Helper()
	mk := func(typ string, v interface{}) entity.Entity {
		raw, err := ecf.Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		e, err := entity.NewEntityFormat(hash.AlgorithmSHA256, typ, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	capEnt = mk("system/capability/token", map[string]interface{}{"grants": []interface{}{"echo"}})
	granter := mk("system/peer", map[string]interface{}{"public_key": []byte{1, 2, 3}})
	sigEnt = mk("system/signature", map[string]interface{}{"target": capEnt.ContentHash})
	if editCap != nil {
		editCap(&capEnt)
	}
	enc := func(e entity.Entity) cbor.RawMessage {
		raw, err := ecf.Encode(e)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	valueRaw, err := ecf.Encode(map[string]interface{}{"value": "x"})
	if err != nil {
		t.Fatal(err)
	}
	params = mustDispatchParams(t, map[string]interface{}{
		"target":                 "entity://peer/system/validate/echo",
		"operation":              "echo",
		"value":                  cbor.RawMessage(valueRaw),
		"reentry_capability":     enc(capEnt),
		"reentry_granters":       []cbor.RawMessage{enc(granter)},
		"reentry_cap_signatures": []cbor.RawMessage{enc(sigEnt)},
	})
	return capEnt, sigEnt, params
}

// atHome runs the row on a peer whose home is SHA-384, the only configuration in
// which a home rebuild and the carried hash differ.
func atHome(t *testing.T) {
	t.Helper()
	prev := entity.DefaultHashAlgorithm()
	entity.SetDefaultHashAlgorithm(hash.AlgorithmSHA384)
	t.Cleanup(func() { entity.SetDefaultHashAlgorithm(prev) })
}

// TestDispatchOutboundAPresentedFloorCapabilityKeepsItsHash: on a SHA-384-home
// peer, a capability and signature presented at the floor are sent on under the
// content_hash they carried. The signature targets that hash, so a rebuild under
// the home sends a capability no signature in the chain targets.
//
// Mutation witness: rebuilding either with entity.NewEntity (the home) reddens.
func TestDispatchOutboundAPresentedFloorCapabilityKeepsItsHash(t *testing.T) {
	atHome(t)
	capEnt, sigEnt, params := presentedTriple(t, nil)
	var called bool
	var got handler.ExecuteOpts
	resp, err := NewDispatchOutboundHandler().Handle(context.Background(), &handler.Request{
		Operation: "dispatch", Params: params, Context: capturingExecute(&called, &got),
	})
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
	if !called {
		t.Fatalf("a valid presented triple did not reach Execute (status %d)", resp.Status)
	}
	if got.Capability.ContentHash != capEnt.ContentHash {
		t.Fatalf("the capability was sent under %s, want the carried %s: its signature targets the carried hash", got.Capability.ContentHash, capEnt.ContentHash)
	}
	var sent bool
	for _, e := range got.IncludedChain {
		if e.ContentHash == sigEnt.ContentHash {
			sent = true
		}
	}
	if !sent {
		t.Fatal("the signature was not sent under the hash it carried")
	}
}

// TestDispatchOutboundRefusesAPresentedCapabilityThatDoesNotBind: a carried
// content_hash that does not verify under the format it declares, or none at
// all, is refused before the sub-dispatch. Without this row the keep above
// could be met by forwarding any claimed hash.
func TestDispatchOutboundRefusesAPresentedCapabilityThatDoesNotBind(t *testing.T) {
	atHome(t)
	for name, edit := range map[string]func(*entity.Entity){
		"a hash that does not bind": func(e *entity.Entity) { e.ContentHash.Digest[0] ^= 0xff },
		"no hash":                   func(e *entity.Entity) { e.ContentHash = hash.Hash{} },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, params := presentedTriple(t, edit)
			var called bool
			var got handler.ExecuteOpts
			resp, err := NewDispatchOutboundHandler().Handle(context.Background(), &handler.Request{
				Operation: "dispatch", Params: params, Context: capturingExecute(&called, &got),
			})
			if err != nil {
				t.Fatalf("handle: %v", err)
			}
			if called || resp.Status != 400 {
				t.Fatalf("status %d, reached Execute %v: want 400 and no sub-dispatch", resp.Status, called)
			}
		})
	}
}

// reentry_ancestors (§7a.1): the credential's parent links, in-band. With the
// triple, each ancestor is sent on in the included chain under the hash it
// carried (the leaf's parent names it); without the triple, it is
// 400 invalid_params; an ancestor that is not a capability is refused.
//
// Mutation witness: dropping the ancestors from the chain reddens "sent on";
// dropping the presented-arm guard reddens "without the triple".
func TestDispatchOutboundReentryAncestors(t *testing.T) {
	mk := func(typ string, v interface{}) entity.Entity {
		raw, err := ecf.Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		e, err := entity.NewEntityFormat(hash.AlgorithmSHA256, typ, cbor.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	enc := func(e entity.Entity) cbor.RawMessage {
		raw, err := ecf.Encode(e)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	root := mk("system/capability/token", map[string]interface{}{"grants": []interface{}{"root"}})
	leaf := mk("system/capability/token", map[string]interface{}{"grants": []interface{}{"echo"}, "parent": root.ContentHash})
	granter := mk("system/peer", map[string]interface{}{"public_key": []byte{1, 2, 3}})
	sig := mk("system/signature", map[string]interface{}{"target": leaf.ContentHash})
	notACap := mk("system/peer", map[string]interface{}{"public_key": []byte{4, 5, 6}})
	valueRaw, err := ecf.Encode(map[string]interface{}{"value": "x"})
	if err != nil {
		t.Fatal(err)
	}
	params := func(triple bool, ancestors ...entity.Entity) entity.Entity {
		m := map[string]interface{}{
			"target":    "entity://peer/system/validate/echo",
			"operation": "echo",
			"value":     cbor.RawMessage(valueRaw),
		}
		if triple {
			m["reentry_capability"] = enc(leaf)
			m["reentry_granters"] = []cbor.RawMessage{enc(granter), enc(granter)}
			m["reentry_cap_signatures"] = []cbor.RawMessage{enc(sig)}
		}
		var anc []cbor.RawMessage
		for _, a := range ancestors {
			anc = append(anc, enc(a))
		}
		if anc != nil {
			m["reentry_ancestors"] = anc
		}
		return mustDispatchParams(t, m)
	}
	run := func(p entity.Entity) (*handler.Response, bool, handler.ExecuteOpts) {
		var called bool
		var got handler.ExecuteOpts
		resp, err := NewDispatchOutboundHandler().Handle(context.Background(), &handler.Request{
			Operation: "dispatch", Params: p, Context: capturingExecute(&called, &got),
		})
		if err != nil {
			t.Fatalf("handle: %v", err)
		}
		return resp, called, got
	}

	t.Run("sent on", func(t *testing.T) {
		resp, called, got := run(params(true, root))
		if !called {
			t.Fatalf("a presented chain with its ancestor did not reach Execute (status %d)", resp.Status)
		}
		var sent bool
		for _, e := range got.IncludedChain {
			if e.ContentHash == root.ContentHash {
				sent = true
			}
		}
		if !sent {
			t.Fatal("the ancestor was not sent on in the included chain under the hash it carried")
		}
	})
	t.Run("without the triple", func(t *testing.T) {
		resp, called, _ := run(params(false, root))
		if called || resp.Status != 400 {
			t.Fatalf("status %d, reached Execute %v: want 400 invalid_params and no sub-dispatch", resp.Status, called)
		}
	})
	t.Run("not a capability", func(t *testing.T) {
		resp, called, _ := run(params(true, notACap))
		if called || resp.Status != 400 {
			t.Fatalf("status %d, reached Execute %v: want 400 and no sub-dispatch", resp.Status, called)
		}
	})
}

// TestRecordReportsTheBoundsAsReceived — -D Am. 5 §10.3: record answers the
// bounds the EXECUTE carried, each member present only if it arrived, and {}
// for an EXECUTE with none.
func TestRecordReportsTheBoundsAsReceived(t *testing.T) {
	seven := uint64(7)
	h := NewRecordHandler()
	resp, err := h.Handle(context.Background(), &handler.Request{Operation: "record", Context: &handler.HandlerContext{Bounds: &types.BoundsData{Budget: &seven}}})
	if err != nil || resp.Status != 200 {
		t.Fatalf("record: %v %+v", err, resp)
	}
	want, _ := ecf.Encode(map[string]interface{}{"bounds": map[string]interface{}{"budget": uint64(7)}})
	if string(resp.Result.Data) != string(want) {
		t.Fatalf("record answered %x, want %x: only the member that arrived", resp.Result.Data, want)
	}
	resp, _ = h.Handle(context.Background(), &handler.Request{Operation: "record", Context: &handler.HandlerContext{}})
	if empty, _ := ecf.Encode(map[string]interface{}{}); string(resp.Result.Data) != string(empty) {
		t.Fatalf("record with no bounds answered %x, want {}", resp.Result.Data)
	}
}

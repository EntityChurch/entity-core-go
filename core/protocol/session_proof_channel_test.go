package protocol

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestSessionProofNamesItsChannel is K-1 (core channel proposal §3, DRAFT 2):
// the proof signs the name of the binding its value came from. A responder's
// hello proof names the session's binding; an initiator refuses one naming
// another, or none (§3.8, 0.8.3.27). Mutation: make proofChannelHolds return
// true → the mismatch row passes the hello and this test fails.
func TestSessionProofNamesItsChannel(t *testing.T) {
	kp, _ := crypto.Generate()
	h, err := NewConnectHandler(kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	binding := make([]byte, 32)
	binding[0] = 7

	hello, err := h.SessionHelloEnvelope("ecs", binding)
	if err != nil {
		t.Fatal(err)
	}
	_, pd, ok := findProof(hello.Included)
	if !ok || pd.Channel != "ecs" {
		t.Fatalf("the responder's proof names channel %q, want \"ecs\"", pd.Channel)
	}
	if _, err := VerifySessionHello(hello, kp.PeerID(), "ecs", binding); err != nil {
		t.Fatalf("a proof naming this session's binding: %v", err)
	}
	if _, err := VerifySessionHello(hello, kp.PeerID(), "tls13", binding); err == nil {
		t.Fatal("an initiator on a tls13 session accepted a proof naming ecs (K-1)")
	}

	bare, err := h.SessionHelloEnvelope("", binding)
	if err != nil {
		t.Fatal(err)
	}
	if _, pd, _ := findProof(bare.Included); pd.Channel != "" {
		t.Fatalf("fixture: a proof built with no channel names %q", pd.Channel)
	}
	if _, err := VerifySessionHello(bare, kp.PeerID(), "ecs", binding); err == nil {
		t.Fatal("a proof naming no channel is accepted (K-1, §3.8: required since 0.8.3.27)")
	}

	// The field is in the signed bytes: the proof with a channel and the one
	// without are different entities.
	p1, _, _ := findProof(hello.Included)
	p0, _, _ := findProof(bare.Included)
	if p1.ContentHash == p0.ContentHash {
		t.Fatal("channel did not change the proof's content hash")
	}
	var raw map[string]any
	if err := ecf.Decode(p1.Data, &raw); err != nil || raw["channel"] != "ecs" {
		t.Fatalf("the encoded proof carries channel %v, want \"ecs\" (%v)", raw["channel"], err)
	}
}

// TestSessionProofCoversItsDeclarations is K-2 (channel DRAFT 3): the proof
// carries the hello's content hash, so a hello whose declarations were
// altered on the way — here, a different protocols list under the same proof
// — is refused by the initiator. Mutation: make proofDeclarationsHold return
// true → the altered hello is accepted and this test fails.
func TestSessionProofCoversItsDeclarations(t *testing.T) {
	kp, _ := crypto.Generate()
	h, err := NewConnectHandler(kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	binding := make([]byte, 32)
	hello, err := h.SessionHelloEnvelope("ecs", binding)
	if err != nil {
		t.Fatal(err)
	}
	_, pd, _ := findProof(hello.Included)
	if pd.Declarations != hello.Root.ContentHash {
		t.Fatalf("the responder's proof covers %v, want the hello's hash %s", pd.Declarations, hello.Root.ContentHash)
	}
	sh, err := sessionHelloData(hello.Root)
	if err != nil {
		t.Fatal(err)
	}
	sh.Protocols = append(sh.Protocols, "entity-core/9.9")
	altered, err := sh.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	hello.Root = altered
	if _, err := VerifySessionHello(hello, kp.PeerID(), "ecs", binding); err == nil {
		t.Fatal("an initiator accepted a hello whose declarations differ from the ones its proof covers (K-2)")
	}
}

// TestSessionProofAbsenceIsRefusedOnEveryBinding is K-1 and K-2 after the
// fold (core §3.8, §4.6 step 1, 0.8.3.27): a proof naming no channel, or no
// declarations, is refused on every binding — the switch is flipped and there
// is no off arm. A proof decoded from a map that omits both members is the
// wire shape. Mutation: return true for absence in either predicate → a row
// passes and this fails.
func TestSessionProofAbsenceIsRefusedOnEveryBinding(t *testing.T) {
	kp, _ := crypto.Generate()
	h, err := NewConnectHandler(kp, nil)
	if err != nil {
		t.Fatal(err)
	}
	binding := make([]byte, 32)
	bare, err := h.SessionHelloEnvelope("", binding)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range []string{"ecs", "tls13", "plain"} {
		if _, err := VerifySessionHello(bare, kp.PeerID(), ch, binding); err == nil {
			t.Errorf("an initiator over %s accepted a proof naming no channel", ch)
		}
	}

	raw, err := ecf.Encode(map[string]any{"role": types.SessionRoleResponder, "peer_id": string(kp.PeerID()), "binding": binding})
	if err != nil {
		t.Fatal(err)
	}
	var absent types.SessionProofData
	if err := ecf.Decode(raw, &absent); err != nil {
		t.Fatal(err)
	}
	declared := entity.Entity{}
	for _, ch := range []string{"plain", "", "ecs", "tls13"} {
		if proofDeclarationsHold(absent, declared) {
			t.Errorf("no declarations over %q holds", ch)
		}
		if proofChannelHolds(absent, ch) {
			t.Errorf("no channel over %q holds", ch)
		}
	}
}

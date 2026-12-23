package validate

import (
	"bytes"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/session"
	"go.entitychurch.org/entity-core-go/core/types"
)

func renewParams(t *testing.T, env entity.Envelope) (types.ExecuteData, entity.Entity) {
	t.Helper()
	ed, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		t.Fatal(err)
	}
	var p entity.Entity
	if err := ecf.Decode(ed.Params, &p); err != nil {
		t.Fatal(err)
	}
	return ed, p
}

// TestBuildRenewAgreesWithTheKernel: the oracle's honest renew and the
// kernel's are one encoding — the same params, proof, signature and identity —
// so a refusal row's single change is the only difference from what a go
// sender sends. Under both formats the active session may run.
func TestBuildRenewAgreesWithTheKernel(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	binding := bytes.Repeat([]byte{7}, 32)
	replaces, err := hash.Compute("app/x", []byte{0xa0})
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []byte{hash.AlgorithmSHA256, hash.AlgorithmSHA384} {
		for _, rep := range []hash.Hash{replaces, {}} {
			want, err := protocol.CreateSessionRenew(kp, session.ChannelECS, binding, rep, format)
			if err != nil {
				t.Fatal(err)
			}
			got, err := buildRenew(renewParts{signer: kp, channel: session.ChannelECS, binding: binding, replaces: rep, format: format})
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Included) != len(want.Included) {
				t.Fatalf("format %#x: included has %d entries, the kernel's %d", format, len(got.Included), len(want.Included))
			}
			for h, e := range want.Included {
				g, ok := got.Included[h]
				if !ok || g.Type != e.Type || !bytes.Equal(g.Data, e.Data) {
					t.Errorf("format %#x: the kernel's %s %s is not in the oracle's renew", format, e.Type, h)
				}
			}
			wed, wp := renewParams(t, want)
			ged, gp := renewParams(t, got)
			if gp.ContentHash != wp.ContentHash || ged.Operation != "renew" || ged.URI != wed.URI || got.Root.ContentHash.Algorithm != format {
				t.Errorf("format %#x: params %s / %s, op %q, uri %q / %q, root format %#x", format, gp.ContentHash, wp.ContentHash, ged.Operation, ged.URI, wed.URI, got.Root.ContentHash.Algorithm)
			}
		}
	}
}

// TestBuildRenewKnobsChangeOneMember: each refusal knob changes the member it
// names, and the proof stays signed by the signer over what it carries.
func TestBuildRenewKnobsChangeOneMember(t *testing.T) {
	kp, _ := crypto.Generate()
	base := renewParts{signer: kp, channel: session.ChannelECS, binding: bytes.Repeat([]byte{1}, 32)}
	proofOf := func(env entity.Envelope) types.SessionProofData {
		t.Helper()
		var n int
		var pd types.SessionProofData
		for _, e := range env.Included {
			if e.Type == types.TypeSessionProof {
				n++
				if err := ecf.Decode(e.Data, &pd); err != nil {
					t.Fatal(err)
				}
			}
		}
		if n != 1 {
			t.Fatalf("%d session-proofs, want 1", n)
		}
		return pd
	}
	honest, err := buildRenew(base)
	if err != nil {
		t.Fatal(err)
	}
	_, params := renewParams(t, honest)
	pd := proofOf(honest)
	if pd.Role != types.SessionRoleRenew || pd.PeerID != string(kp.PeerID()) || pd.Declarations != params.ContentHash || !bytes.Equal(pd.Binding, base.binding) {
		t.Fatalf("honest proof %+v", pd)
	}
	if params.Type != types.TypeRenew {
		t.Fatalf("params type %q", params.Type)
	}

	p := base
	p.role = types.SessionRoleInitiator
	env, _ := buildRenew(p)
	if got := proofOf(env); got.Role != types.SessionRoleInitiator || got.Declarations != params.ContentHash {
		t.Errorf("role knob: %+v", got)
	}
	p = base
	p.binding = bytes.Repeat([]byte{2}, 32)
	env, _ = buildRenew(p)
	if got := proofOf(env); !bytes.Equal(got.Binding, p.binding) || got.Role != types.SessionRoleRenew {
		t.Errorf("binding knob: %+v", got)
	}
	p = base
	p.proofless = true
	env, _ = buildRenew(p)
	if len(env.Included) != 0 {
		t.Errorf("proofless renew carries %d included entries", len(env.Included))
	}
	if _, pp := renewParams(t, env); pp.ContentHash != params.ContentHash {
		t.Error("proofless renew's params differ from the honest one's")
	}
	legacy, err := unsignedRenewEnvelope()
	if err != nil {
		t.Fatal(err)
	}
	if _, lp := renewParams(t, legacy); lp.Type == types.TypeRenew || len(legacy.Included) != 0 {
		t.Errorf("the pre-E1 renew is %q with %d included", lp.Type, len(legacy.Included))
	}
}

// TestLastDeliveredIsPerGranterAndIdentity: the harness's record of the last
// token delivered is keyed by both, and ignores what names nothing.
func TestLastDeliveredIsPerGranterAndIdentity(t *testing.T) {
	a, _ := hash.Compute("app/a", []byte{0xa0})
	b, _ := hash.Compute("app/b", []byte{0xa0})
	id, _ := hash.Compute("app/id", []byte{0xa0})
	noteDelivered("granter-test-1", id, a)
	noteDelivered("granter-test-2", id, b)
	noteDelivered("granter-test-1", id, hash.Hash{})
	if got, ok := lastDeliveredTo("granter-test-1", id); !ok || got != a {
		t.Errorf("granter 1: %s %v", got, ok)
	}
	if got, ok := lastDeliveredTo("granter-test-2", id); !ok || got != b {
		t.Errorf("granter 2: %s %v", got, ok)
	}
	if _, ok := lastDeliveredTo("granter-test-3", id); ok {
		t.Error("a granter never noted has a record")
	}
}

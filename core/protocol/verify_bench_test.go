package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

// The cost model behind the "can a session relax per-request signatures?"
// question (core rev 2 S-1/S-5). What a request pays today on the receive
// side is VerifyRequest: the request signature plus one signature per chain
// link. What a session adds per frame is one AEAD seal/open. These benchmarks
// put the two on the same machine, at chain depth 0 (a root grant) and 2.
//
//	go test ./core/protocol -run '^$' -bench 'Request|AEAD|Envelope' -benchmem

type benchReq struct {
	env      entity.Envelope
	localPID crypto.PeerID
	frame    []byte
}

func signedFor(t testing.TB, kp crypto.Keypair, id entity.Entity, target entity.Entity) entity.Entity {
	sd := types.SignatureData{Target: target.ContentHash, Signer: id.ContentHash, Algorithm: "ed25519",
		Signature: kp.Sign(target.ContentHash.Bytes())}
	e, err := sd.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// buildBenchRequest: local grants remote a root cap; remote delegates it to
// itself `depth` times and signs a tree:get with the leaf.
func buildBenchRequest(t testing.TB, depth int) benchReq {
	localKP, _ := crypto.Generate()
	remoteKP, _ := crypto.Generate()
	localID, _ := localKP.IdentityEntity()
	remoteID, _ := remoteKP.IdentityEntity()
	// Absolute resource pattern: a delegated link's relative patterns resolve
	// in ITS granter's namespace (§5.5a), so a relative pattern would not be a
	// subset of the local root's.
	grant := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + string(localKP.PeerID()) + "/system/tree/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}
	included := map[hash.Hash]entity.Entity{localID.ContentHash: localID, remoteID.ContentHash: remoteID}

	root, _ := types.CapabilityTokenData{Grants: []types.GrantEntry{grant},
		Granter: types.SingleSigGranter(localID.ContentHash), Grantee: remoteID.ContentHash, CreatedAt: 1000}.ToEntity()
	included[root.ContentHash] = root
	rs := signedFor(t, localKP, localID, root)
	included[rs.ContentHash] = rs
	leaf := root
	for i := 0; i < depth; i++ {
		parent := leaf.ContentHash
		c, err := types.CapabilityTokenData{Grants: []types.GrantEntry{grant},
			Granter: types.SingleSigGranter(remoteID.ContentHash), Grantee: remoteID.ContentHash,
			Parent: &parent, CreatedAt: 1000 + uint64(i) + 1}.ToEntity()
		if err != nil {
			t.Fatal(err)
		}
		included[c.ContentHash] = c
		cs := signedFor(t, remoteKP, remoteID, c)
		included[cs.ContentHash] = cs
		leaf = c
	}

	paramsRaw, _ := ecf.Encode(map[string]string{"path": "system/tree/test"})
	params, _ := entity.NewEntity("system/tree/get-request", cbor.RawMessage(paramsRaw))
	encParams, _ := ecf.Encode(params)
	exec, _ := types.ExecuteData{RequestID: "req-1", URI: "entity://" + string(localKP.PeerID()) + "/system/tree",
		Operation: "get", Params: cbor.RawMessage(encParams), Author: remoteID.ContentHash, Capability: leaf.ContentHash}.ToEntity()
	es := signedFor(t, remoteKP, remoteID, exec)
	included[es.ContentHash] = es

	env := entity.NewEnvelope(exec, included)
	if err := VerifyRequest(env, localKP.PeerID()); err != nil {
		t.Fatalf("depth %d: bench request does not verify: %v", depth, err)
	}
	frame, err := ecf.Encode(env)
	if err != nil {
		t.Fatal(err)
	}
	return benchReq{env: env, localPID: localKP.PeerID(), frame: frame}
}

func BenchmarkVerifyRequest(b *testing.B) {
	for _, depth := range []int{0, 2} {
		r := buildBenchRequest(b, depth)
		b.Run(fmt.Sprintf("chain_depth=%d", depth), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if err := VerifyRequest(r.env, r.localPID); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSignRequest(b *testing.B) {
	kp, _ := crypto.Generate()
	h := hash.Hash{Digest: [64]byte{1}}
	for i := 0; i < b.N; i++ {
		_ = kp.Sign(h.Bytes())
	}
}

func BenchmarkEnvelopeDecode(b *testing.B) {
	for _, depth := range []int{0, 2} {
		r := buildBenchRequest(b, depth)
		b.Run(fmt.Sprintf("chain_depth=%d/%dB", depth, len(r.frame)), func(b *testing.B) {
			b.SetBytes(int64(len(r.frame)))
			for i := 0; i < b.N; i++ {
				if _, err := wire.DecodeFrame(r.frame); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkAEADSealFrame seals the same request frame under AES-256-GCM, the
// stdlib AEAD — a stand-in for the suite's ChaCha20-Poly1305, which lives in
// golang.org/x/crypto (not yet a dependency) and is within ~2× on x86.
func BenchmarkAEADSealFrame(b *testing.B) {
	for _, depth := range []int{0, 2} {
		r := buildBenchRequest(b, depth)
		blk, _ := aes.NewCipher(make([]byte, 32))
		aead, _ := cipher.NewGCM(blk)
		nonce := make([]byte, aead.NonceSize())
		dst := make([]byte, 0, len(r.frame)+aead.Overhead())
		b.Run(fmt.Sprintf("chain_depth=%d/%dB", depth, len(r.frame)), func(b *testing.B) {
			b.SetBytes(int64(len(r.frame)))
			for i := 0; i < b.N; i++ {
				dst = aead.Seal(dst[:0], nonce, r.frame, nil)
			}
		})
	}
}

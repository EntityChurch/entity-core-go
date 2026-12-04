package validate

import (
	"context"
	"fmt"
	"math/big"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

const rowSlotTakesOnlyTheSignersOwn = "signature_slot_takes_only_the_signers_own_entity"

const f173Ref = "V7 §3.5, §6.5, §7.3 as amended by PROPOSAL-POST-0.8.3.30-A DRAFT 2 (F173, F174, F175, and a further member on the signature entity)"

// probeSlotTakesOnlyTheSignersOwn drives signature_verifies_at_slot. Every
// field the signature does not cover is fixed by the slot, and the signature
// is the canonical encoding, so a relabel of the client's own signature bytes
// never occupies the client's slot. Four relabels, each on a fresh target,
// each put first and each beside the admitted S1:
//
//   - F173: signer rewritten to a same-key system/peer with a further member.
//     Carried in an operation's included → 200, nothing bound at the slot;
//     named at the slot → 400 signature_path_conflict, nothing bound.
//   - F174: algorithm rewritten to a string that is not the key_type → 400,
//     nothing bound.
//   - the signature entity itself with a further data member (§2.10 ignores
//     it, so it decodes to S1's four fields under another hash). Carried →
//     200, nothing bound; named at the slot → 400, nothing bound.
//   - F175: S + L, the second encoding RFC 8032 §5.1.7 refuses → 400, nothing
//     bound.
//
// Then S1 at the slot → 200 and the slot holds S1. A peer that admits the
// relabel binds it first and refuses S1 with 400 signature_path_conflict:
// the third-party denial F173 names.
func probeSlotTakesOnlyTheSignersOwn(client *PeerClient) CheckOutcome {
	ctx := context.Background()
	kp := client.Keypair()
	if kp.KeyType != crypto.KeyTypeEd25519 {
		return SkipCheck("the client key is not Ed25519; F175's S + L arm is Ed25519's")
	}
	stamp := uint64(time.Now().UnixNano())
	uri := fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
	put := func(path string, e entity.Entity, included map[hash.Hash]entity.Entity) (uint, string, error) {
		params, resource, err := tree.CreatePutRequest(path, &e)
		if err != nil {
			return 0, "", err
		}
		env, _, err := client.SendExecuteWithIncluded(ctx, uri, "put", params, resource, included)
		if err != nil {
			return 0, "", err
		}
		st, code, _, err := extractStatusAndCode(env)
		return st, code, err
	}
	uncovered := func(st uint, code string) bool { return st == 401 || (st == 403 && code == "capability_denied") }

	type relabel struct {
		finding string
		build   func(t hash.Hash, s1 entity.Entity, id entity.Entity) (sig entity.Entity, carry map[hash.Hash]entity.Entity, err error)
		carried bool // also drive the carried (ingestion) arm
	}
	signed := func(t hash.Hash, signer hash.Hash, alg string, sig []byte) (entity.Entity, error) {
		return types.SignatureData{Target: t, Signer: signer, Algorithm: alg, Signature: sig}.ToEntity()
	}
	alg := crypto.KeyTypeString(kp.KeyType)
	cases := []relabel{
		{"F173 (signer under a same-key system/peer with a further member)", func(t hash.Hash, _ entity.Entity, id entity.Entity) (entity.Entity, map[hash.Hash]entity.Entity, error) {
			second, err := decoyIdentity(id, true)
			if err != nil {
				return entity.Entity{}, nil, err
			}
			s, err := signed(t, second.ContentHash, alg, kp.Sign(t.Bytes()))
			return s, map[hash.Hash]entity.Entity{second.ContentHash: second}, err
		}, true},
		{"F174 (algorithm rewritten)", func(t hash.Hash, _ entity.Entity, id entity.Entity) (entity.Entity, map[hash.Hash]entity.Entity, error) {
			s, err := signed(t, id.ContentHash, "x", kp.Sign(t.Bytes()))
			return s, map[hash.Hash]entity.Entity{id.ContentHash: id}, err
		}, false},
		{"signature entity with a further member", func(t hash.Hash, _ entity.Entity, id entity.Entity) (entity.Entity, map[hash.Hash]entity.Entity, error) {
			raw, err := ecf.Encode(map[string]any{"target": t, "signer": id.ContentHash, "algorithm": alg, "signature": kp.Sign(t.Bytes()), "x": uint64(1)})
			if err != nil {
				return entity.Entity{}, nil, err
			}
			s, err := entity.NewEntity(types.TypeSignature, raw)
			return s, map[hash.Hash]entity.Entity{id.ContentHash: id}, err
		}, true},
		{"F175 (Ed25519 S + L)", func(t hash.Hash, _ entity.Entity, id entity.Entity) (entity.Entity, map[hash.Hash]entity.Entity, error) {
			s, err := signed(t, id.ContentHash, alg, ed25519AddL(kp.Sign(t.Bytes())))
			return s, map[hash.Hash]entity.Entity{id.ContentHash: id}, err
		}, false},
	}
	for i, c := range cases {
		t, err := entity.NewEntity("test/f173-target", mustEncode(map[string]any{"at": stamp, "case": uint64(i)}))
		if err != nil {
			return FailCheck("build target: " + err.Error())
		}
		s1, id, err := signFor(kp, t.ContentHash)
		if err != nil {
			return FailCheck("sign S1: " + err.Error())
		}
		bad, carry, err := c.build(t.ContentHash, s1, id)
		if err != nil {
			return FailCheck(c.finding + ": build: " + err.Error())
		}
		slot := signerSlot(client.LocalPeerID(), t.ContentHash)
		empty := func(after string) *CheckOutcome {
			if h, ok, err := treeGetHashClient(ctx, client, slot); err != nil || ok {
				o := FailCheck(fmt.Sprintf("%s: %s: after %s the slot holds %s (err %v), want nothing — a relabel never occupies the signer's slot (%s)", rowSlotTakesOnlyTheSignersOwn, c.finding, after, h, err, f173Ref))
				return &o
			}
			return nil
		}

		if c.carried {
			inc := map[hash.Hash]entity.Entity{bad.ContentHash: bad}
			for k, v := range carry {
				inc[k] = v
			}
			path := fmt.Sprintf("system/validate/f173-%d-%d/t", stamp, i)
			st, code, err := put(path, t, inc)
			if err != nil {
				return FailCheck(c.finding + ": put t carrying the relabel: " + err.Error())
			}
			if uncovered(st, code) {
				return SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — unmeasured", path, st, code))
			}
			if st != 200 {
				return FailCheck(fmt.Sprintf("%s: %s: a tree:put of t carrying the relabel answered %d/%q, want 200 — ingestion refuses nothing (%s)", rowSlotTakesOnlyTheSignersOwn, c.finding, st, code, f173Ref))
			}
			if o := empty("the put carrying it"); o != nil {
				return *o
			}
		}

		st, code, err := put(slot, bad, carry)
		if err != nil {
			return FailCheck(c.finding + ": put the relabel at the slot: " + err.Error())
		}
		if uncovered(st, code) {
			return SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — unmeasured", slot, st, code))
		}
		if st != 400 || code != "signature_path_conflict" {
			return FailCheck(fmt.Sprintf("%s: %s: a tree:put of the relabel at the signer's slot answered %d/%q, want 400 signature_path_conflict (%s)", rowSlotTakesOnlyTheSignersOwn, c.finding, st, code, f173Ref))
		}
		if o := empty("naming the slot with it"); o != nil {
			return *o
		}

		st, code, err = put(slot, s1, map[hash.Hash]entity.Entity{id.ContentHash: id})
		if err != nil {
			return FailCheck(c.finding + ": put S1: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("%s: %s: after the relabel, the signer's own S1 at its slot answered %d/%q, want 200 — the relabel denies the signer's statement (%s)", rowSlotTakesOnlyTheSignersOwn, c.finding, st, code, f173Ref))
		}
		if h, ok, err := treeGetHashClient(ctx, client, slot); err != nil || !ok || h != s1.ContentHash {
			return FailCheck(fmt.Sprintf("%s: %s: the slot holds %s (bound %v, err %v), want S1 %s (%s)", rowSlotTakesOnlyTheSignersOwn, c.finding, h, ok, err, s1.ContentHash, f173Ref))
		}
	}
	return PassCheck("signer relabel, algorithm relabel, a further member on the signature, and S + L: each refused 400 signature_path_conflict at the slot (the two member relabels also carried: 200, unbound), nothing bound; the signer's own S1 then binds")
}

// ed25519L is the order of the Ed25519 base point (RFC 8032 §5.1).
var ed25519L, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

// ed25519AddL returns sig with S replaced by S + L: the same scalar, the
// encoding RFC 8032 §5.1.7 refuses. S + L < 2^256 for every reduced S.
func ed25519AddL(sig []byte) []byte {
	if len(sig) != 64 {
		return sig
	}
	rev := func(b []byte) []byte {
		r := make([]byte, len(b))
		for i := range b {
			r[i] = b[len(b)-1-i]
		}
		return r
	}
	s := new(big.Int).SetBytes(rev(sig[32:]))
	s.Add(s, ed25519L)
	return append(append([]byte(nil), sig[:32]...), rev(s.FillBytes(make([]byte, 32)))...)
}

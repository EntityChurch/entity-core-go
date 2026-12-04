package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// K-28 — core post-0.8.3.25 rev 3 S-10: a signature is bound at its invariant
// pointer only after it verifies; a slot holding one that does not is
// reclaimed by one that does; a verified binding is never displaced.
//
// The attack it closes: anyone who learns a target hash plants a junk
// signature in a signer's slot first, the genuine one then collides, and every
// later read of that signer's signature on that target fails — suppression,
// and once statements count only when signed, the revival of whatever a
// suppressed signed revocation revoked.
const k28Ref = "V7 §3.5 Signature storage as amended by core post-0.8.3.25 rev 3 S-10 (K-28)"

// probeJunkSignatureDoesNotSuppress puts, at OUR OWN signature slot for a
// fresh target, first a junk signature (right signer, zero bytes) and then the
// genuine one, then the junk again. PASS: junk refused, genuine accepted, junk
// refused again. FAIL: the genuine signature is refused after the junk (the
// suppression), or the junk displaces it. WARN: the junk was bound but the
// genuine one still reclaimed the slot (verify-after-bind — the property
// holds, the store took unverified content).
func probeJunkSignatureDoesNotSuppress(client *PeerClient) CheckOutcome {
	const name = "signature_junk_does_not_suppress_genuine"
	kp := client.Keypair()
	identity := client.IdentityEntity()
	target, err := entity.NewEntity("test/k28-target", mustEncode(map[string]any{"at": uint64(time.Now().UnixNano())}))
	if err != nil {
		return FailCheck("build target: " + err.Error())
	}
	mkSig := func(sig []byte) (entity.Entity, error) {
		return types.SignatureData{Target: target.ContentHash, Signer: identity.ContentHash,
			Algorithm: crypto.KeyTypeString(kp.KeyType), Signature: sig}.ToEntity()
	}
	junk, err := mkSig(make([]byte, len(kp.Sign(target.ContentHash.Bytes()))))
	if err != nil {
		return FailCheck("build junk: " + err.Error())
	}
	genuine, err := mkSig(kp.Sign(target.ContentHash.Bytes()))
	if err != nil {
		return FailCheck("build genuine: " + err.Error())
	}
	slot := types.InvariantSignaturePath(string(client.LocalPeerID()), target.ContentHash)
	uri := fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
	put := func(e entity.Entity) (uint, string, error) {
		params, resource, err := tree.CreatePutRequest(slot, &e)
		if err != nil {
			return 0, "", err
		}
		respEnv, _, err := client.SendExecute(context.Background(), uri, "put", params, resource)
		if err != nil {
			return 0, "", err
		}
		status, code, _, err := extractStatusAndCode(respEnv)
		return uint(status), code, err
	}
	junkStatus, junkCode, err := put(junk)
	if err != nil {
		return FailCheck("put junk: " + err.Error())
	}
	if junkStatus == 401 || (junkStatus == 403 && junkCode == "capability_denied") {
		return SkipCheck(fmt.Sprintf("the connection cap does not cover tree:put at %s (%d/%q) — unmeasured", slot, junkStatus, junkCode))
	}
	genStatus, genCode, err := put(genuine)
	if err != nil {
		return FailCheck("put genuine: " + err.Error())
	}
	if genStatus < 200 || genStatus >= 300 {
		return FailCheck(fmt.Sprintf("%s: after a junk signature was put at %s (answered %d/%q), the GENUINE signature was refused %d/%q — the junk suppresses it (%s)",
			name, slot, junkStatus, junkCode, genStatus, genCode, k28Ref))
	}
	againStatus, againCode, err := put(junk)
	if err != nil {
		return FailCheck("put junk again: " + err.Error())
	}
	if againStatus >= 200 && againStatus < 300 {
		return FailCheck(fmt.Sprintf("%s: the junk signature displaced the verified one at %s (%d) — a verified binding is never displaced (%s)", name, slot, againStatus, k28Ref))
	}
	if junkStatus >= 200 && junkStatus < 300 {
		return WarnCheck(fmt.Sprintf("the genuine signature reclaimed the slot and was not displaced, but the junk was bound first (%d) — S-10 binds only after verification", junkStatus))
	}
	_ = againCode
	return PassCheck(fmt.Sprintf("junk refused %d/%q, genuine bound, junk refused again — no suppression", junkStatus, junkCode))
}

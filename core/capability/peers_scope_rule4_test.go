package capability

import (
	"crypto/sha256"
	"testing"

	"github.com/mr-tron/base58"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/types"
)

// sha256FormOf builds the NON-canonical SHA-256-form (hash_type=0x01) peer-id for
// an Ed25519 keypair, whose canonical form is identity-form (hash_type=0x00).
// 0.8.3.21 removed this second spelling of an identity: it is no longer a peer-id
// and is refused wherever a peer-id is expected. The helper is retained to
// construct the refused input for the gates below.
//
// Wire format (§1.5 / v7.66 §2.2): Base58(varint(key_type) || varint(hash_type)
// || digest). key_type 0x01 and hash_type 0x01 are both single-byte varints.
func sha256FormOf(t *testing.T, kp crypto.Keypair) string {
	t.Helper()
	sum := sha256.Sum256(kp.PublicKey)
	buf := append([]byte{crypto.KeyTypeEd25519, crypto.HashTypeSHA256}, sum[:]...)
	s := base58.Encode(buf)
	// Guard the construction: it must be a decodable but NON-canonical peer-id.
	if crypto.IsCanonicalPeerID(crypto.PeerID(s)) {
		t.Fatalf("constructed SHA-256-form peer-id unexpectedly reports canonical: %s", s)
	}
	return s
}

// TestPeersScope_0_8_3_21_OneFormPerKeyType pins ENTITY-CORE-PROTOCOL §3.6 / §1.5
// (0.8.3.21): there is one peer-id form per key_type, every comparison is byte
// equality, and a peers scope that holds a value which is neither "*" nor a
// canonical peer-id satisfies no dispatch — WHICHEVER position it sits in.
//
// This REPLACES the 0.8.2.29 tri-state (comparison-time canonicalization): the
// second spelling the old test fed as an "unresolvable" input is no longer a
// peer-id, so the whole grant is now void (PeersScopeReadable == false) rather
// than one entry failing closed inside a resolvable scope. The exclude fail-open
// the old test guarded is now closed structurally — an unreadable scope matches
// nothing.
//
// Mutation witnesses: drop the Exclude loop in PeersScopeReadable and the first
// assertion flips (a non-canonical exclude is wrongly treated as readable);
// change matchesPeerScope's `p == comparand` to a canonicalizing comparison and
// the byte-equality assertions below no longer discriminate.
func TestPeersScope_0_8_3_21_OneFormPerKeyType(t *testing.T) {
	kp, err := crypto.Generate()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	target := string(kp.PeerID()) // canonical identity-form (0x00) — the peer under test
	pid := kp.PeerID()
	sha256Form := sha256FormOf(t, kp)

	other, err := crypto.Generate()
	if err != nil {
		t.Fatalf("generate other: %v", err)
	}
	otherCanonical := string(other.PeerID())

	// --- PeersScopeReadable: a non-canonical value in EITHER position makes the
	// scope unreadable, so the grant satisfies no dispatch (fail closed both ways).
	if PeersScopeReadable(types.CapabilityScope{Include: []string{"*"}, Exclude: []string{sha256Form}}) {
		t.Fatal("a non-canonical EXCLUDE value must make the peers scope unreadable (0.8.3.21 §3.6)")
	}
	if PeersScopeReadable(types.CapabilityScope{Include: []string{sha256Form}}) {
		t.Fatal("a non-canonical INCLUDE value must make the peers scope unreadable (0.8.3.21 §3.6)")
	}
	if !PeersScopeReadable(types.CapabilityScope{Include: []string{"*"}, Exclude: []string{otherCanonical}}) {
		t.Fatal("a scope of canonical peer-ids and * must be readable")
	}
	if !PeersScopeReadable(types.CapabilityScope{Include: []string{target}}) {
		t.Fatal("a scope with a canonical include must be readable")
	}

	// --- matchesPeerScope is pure byte equality (readability is the caller's gate).
	if !MatchesPeerScope(target, types.CapabilityScope{Include: []string{"*"}}, pid) {
		t.Fatal("wildcard include must admit")
	}
	if !MatchesPeerScope(target, types.CapabilityScope{Include: []string{target}}, pid) {
		t.Fatal("exact-literal include must admit")
	}
	if MatchesPeerScope(target, types.CapabilityScope{Include: []string{target}, Exclude: []string{target}}, pid) {
		t.Fatal("exact-literal exclude must deny")
	}
	if MatchesPeerScope(target, types.CapabilityScope{Include: []string{otherCanonical}}, pid) {
		t.Fatal("include of a different peer must not admit the target")
	}

	// --- IsCanonicalPeerID: the predicate both dispatch gates key on.
	if !crypto.IsCanonicalPeerID(pid) {
		t.Fatal("a freshly minted Ed25519 peer-id must be canonical")
	}
	if crypto.IsCanonicalPeerID(crypto.PeerID(sha256Form)) {
		t.Fatal("the SHA-256 form of an Ed25519 key must NOT be canonical (0.8.3.21)")
	}
}

// TestFindMatchingGrant_0_8_3_21 drives the §3.6 conformance cases through the
// real authority path (findMatchingGrant, the body check_permission runs). Each
// case is one row of the proposal §4 check set.
func TestFindMatchingGrant_0_8_3_21(t *testing.T) {
	local, _ := crypto.Generate()
	y, _ := crypto.Generate()
	z, _ := crypto.Generate()
	localID := local.PeerID()

	yCanon := string(y.PeerID())
	ySha := sha256FormOf(t, y)
	zCanon := string(z.PeerID())

	// A grant that passes operations + handlers so dimension 4 (peers) decides.
	grant := func(peers types.CapabilityScope) types.CapabilityTokenData {
		p := peers
		return types.CapabilityTokenData{
			Grants: []types.GrantEntry{{
				Operations: types.CapabilityScope{Include: []string{"*"}},
				Handlers:   types.CapabilityScope{Include: []string{"*"}},
				Peers:      &p,
			}},
		}
	}
	// A dispatch whose target peer is `peerSeg` (the first path segment); no
	// resource, so the resource dimension is skipped and peers is the decider.
	exec := func(peerSeg string) types.ExecuteData {
		return types.ExecuteData{URI: "/" + peerSeg + "/x", Operation: "read"}
	}
	allow := func(e types.ExecuteData, c types.CapabilityTokenData) bool {
		_, ok := findMatchingGrant(e, c, "system/tree", localID, localID, false, nil)
		return ok
	}

	// Case 5 (positive control): {include:[X]}, target X, both canonical → ALLOW.
	if !allow(exec(yCanon), grant(types.CapabilityScope{Include: []string{yCanon}})) {
		t.Fatal("case 5: canonical include of the canonical target must ALLOW")
	}
	// Case 2: {include:[*], exclude:[Y]}, dispatch to Y's SHA-256 form → DENY
	// (the target is not a canonical peer-id → satisfies no grant).
	if allow(exec(ySha), grant(types.CapabilityScope{Include: []string{"*"}, Exclude: []string{yCanon}})) {
		t.Fatal("case 2: a non-canonical dispatch target must satisfy no grant → DENY")
	}
	// Case 3: received grant {include:[*], exclude:[Y in SHA-256 form]}, target
	// Z ≠ Y canonical → DENY (the exclude is unreadable → the grant is void).
	if allow(exec(zCanon), grant(types.CapabilityScope{Include: []string{"*"}, Exclude: []string{ySha}})) {
		t.Fatal("case 3: a non-canonical exclude value voids the grant → DENY")
	}
	// Case 4: {include:[X in SHA-256 form]}, target X canonical → DENY (⚠ this
	// reverses 0.8.3.20's case 6: the include is unreadable → the grant is void).
	if allow(exec(yCanon), grant(types.CapabilityScope{Include: []string{ySha}})) {
		t.Fatal("case 4: a non-canonical include value voids the grant → DENY")
	}
	// Exclude fail-closed, the live security case: {include:[*], exclude:[Y]},
	// target Y canonical → DENY (readable exclude, byte-equal match).
	if allow(exec(yCanon), grant(types.CapabilityScope{Include: []string{"*"}, Exclude: []string{yCanon}})) {
		t.Fatal("canonical exclude of the canonical target must DENY")
	}
	// Positive control for the exclude: a canonical exclude of a DIFFERENT peer
	// must not deny the target (no over-denial).
	if !allow(exec(yCanon), grant(types.CapabilityScope{Include: []string{"*"}, Exclude: []string{zCanon}})) {
		t.Fatal("a canonical exclude of a different peer must not deny the target")
	}
}

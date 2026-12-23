package repos

import (
	"encoding/hex"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// The record vector, run by go against core-rust's own entity-sdk-repos
// (records, mint_commit, versioned_prefix) and entity-revision's prefix_hash
// at core-rust dev 1a1a043a, in a scratch crate outside its tree. Every
// value below is what rust printed. Two implementations writing one
// repository must agree on these bytes, or a reader of one cannot find the
// other's records (the keys are derived from the hashes).
//
// The fixture: an Ed25519 peer from the seed [7; 32]; the repository record
// with every optional field but upstream; a commit record for the version
// whose SHA-256 digest is 32 bytes of 0x11, message "first" at
// 1700000000000, with its detached signature; the catalog listing it; a log
// head (oldest 0, so absent) and a two-version page; a listing record.
func TestRepos_TheRecordVectorMatchesCoreRust(t *testing.T) {
	var seed [32]byte
	for i := range seed {
		seed[i] = 7
	}
	kp := crypto.FromSeed(seed)
	id, err := kp.IdentityEntity()
	if err != nil {
		t.Fatal(err)
	}
	s := PeerSigner{ID: crypto.PeerIDFromKeypair(kp), Key: kp, Ident: id}
	me := s.PeerID()
	h := func(b byte) hash.Hash {
		raw := append([]byte{0x00}, make([]byte, 32)...)
		for i := 1; i < len(raw); i++ {
			raw[i] = b
		}
		v, err := hash.FromBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	hx := func(v hash.Hash) string { return hex.EncodeToString(v.Bytes()) }
	want := func(what, got, rust string) {
		t.Helper()
		if got != rust {
			t.Errorf("%s: go %s, rust %s", what, got, rust)
		}
	}

	want("peer", me, "2KKYf6vmFkSC9oBXnRHbVXGEGu6afij1QWq5gGc14PN5Go")
	repo := Repo{ID: "demo", Name: "Demo", Description: str("d"), Prefix: "wt/", DefaultBranch: "main",
		Readme: str("README.md"), License: str("Apache-2.0")}
	re, err := repo.Entity()
	if err != nil {
		t.Fatal(err)
	}
	want("repo", hx(re.ContentHash), "00b84c04e5f24e020c4aaef9596ee223daa253ad116fe40a5d1da594ddaaae48da")
	vp := VersionedPrefix(me, repo)
	want("versioned prefix", vp, "/2KKYf6vmFkSC9oBXnRHbVXGEGu6afij1QWq5gGc14PN5Go/wt/")
	want("prefix hash", revision.PrefixHash(vp), "00afa2723eca3d9a6db096a719a27f3e22fdbeefe54dfd0701354d6b545f9e1680")

	v := h(0x11)
	at := uint64(1_700_000_000_000)
	m, err := MintCommit(s, Commit{Version: v, Author: me, Message: str("first"), AuthoredAt: &at})
	if err != nil {
		t.Fatal(err)
	}
	want("commit", hx(m.Hash), "00b22f3a91908310290cc0692ddd3ee415d386c83522040f1797c67fb27c7342b0")
	want("commit key", m.Key, "app/repos/commits/001111111111111111111111111111111111111111111111111111111111111111")
	want("signature", hx(m.Signature.ContentHash), "008c2e42b6f187594f58002df459bada7d1b64540b41230a3ebdc0ac8452881dea")
	want("signature key", SignatureKey(me, m.Hash), "system/signature/00b22f3a91908310290cc0692ddd3ee415d386c83522040f1797c67fb27c7342b0")
	if r := ReadCommit(me, v, m.Record, &m.Signature); !r.MayNameTheAuthor() {
		t.Errorf("go does not attribute its own vector commit: %+v", r)
	}

	cat := Catalog{ContentNamespace: "repos"}.WithEntry(CatalogEntry{ID: "demo", Repo: re.ContentHash, Name: str("Demo"), Description: str("d")})
	ce, err := cat.Entity()
	if err != nil {
		t.Fatal(err)
	}
	want("catalog", hx(ce.ContentHash), "00910905cfbbc25bb96168ebde1fed9f278c4a1566872989bfe6aa7af20fe200f0")
	lh, _ := LogHead{Repo: "demo", Current: 0, UpdatedAt: 5}.Entity()
	want("log head", hx(lh.ContentHash), "00dc92a6eda618daa83bb425fda3137b431bcdd35b02e06c5355d93165da62e141")
	lp, _ := LogPage{Page: 0, Versions: []hash.Hash{v, h(0x22)}, UpdatedAt: 5}.Entity()
	want("log page", hx(lp.ContentHash), "0050f955065cf728beaf413ac3bd928b64395b386714ff742a73b473986cd0f7dc")
	le, _ := Listing{Version: v, Bundle: h(0x33), Listing: h(0x44)}.Entity()
	want("listing", hx(le.ContentHash), "003b965ada77c630cca5ba8e5592b9a7b56c67ac7c4fea7f358b12236838f0b049")
}

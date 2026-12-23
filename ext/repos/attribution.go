package repos

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Signer is who signs a record: a peer's id, its system/peer identity, and
// its signature over a hash. A *peer.Peer is one (PeerSigner), so a host
// signs as the peer it holds and never hands a raw key to a verb.
type Signer interface {
	PeerID() string
	Identity() entity.Entity
	Sign(message []byte) []byte
}

// Minted is a record minted and signed: its hash, the record, and its
// detached signature. Nothing is bound yet; the peer that holds the tree
// binds the record first and then keeps the signature (a signature over
// bytes not held is a dangling record).
type Minted struct {
	Hash      hash.Hash
	Key       string // peer-relative, under the signer
	Record    entity.Entity
	Signature entity.Entity
}

// MintCommit mints a commit record for c.Version, signed by s.
//
// ⛔ §3.3.1: `author` must equal the signer, so a commit naming anyone else
// is refused here, where whoever can fix it is standing. And §3.3: a peer
// that IMPORTED a version is not its author and writes no commit record for
// it; that is the caller's to know, and this cannot tell.
func MintCommit(s Signer, c Commit) (Minted, error) {
	if c.Author != s.PeerID() {
		return Minted{}, fmt.Errorf("%w: the record names %s and %s would sign it", ErrAuthorIsNotTheSigner, c.Author, s.PeerID())
	}
	e, err := c.Entity()
	if err != nil {
		return Minted{}, err
	}
	return mint(s, CommitKey(c.Version), e)
}

// MintListing mints a listing record for l.Version, signed by s: whoever
// computed it (§13a.1).
func MintListing(s Signer, l Listing) (Minted, error) {
	e, err := l.Entity()
	if err != nil {
		return Minted{}, err
	}
	return mint(s, ListingKey(l.Version), e)
}

func mint(s Signer, key string, e entity.Entity) (Minted, error) {
	sig, err := types.SignatureData{
		Target:    e.ContentHash,
		Signer:    s.Identity().ContentHash,
		Signature: s.Sign(e.ContentHash.Bytes()),
	}.ToEntity()
	if err != nil {
		return Minted{}, fmt.Errorf("repos: encode signature: %w", err)
	}
	return Minted{Hash: e.ContentHash, Key: key, Record: e, Signature: sig}, nil
}

// Unattributed says why a record cannot be attributed to the identity it is
// by. Two of the reasons are not defects at all.
type Unattributed string

// The reasons, rust's `Unattributed` one for one (entity-sdk-records).
const (
	// NoSignature: nothing at the invariant pointer. Not an error: a record
	// may arrive without one, and the rule is about what is then said.
	NoSignature Unattributed = "no signature was published for this record"
	// KeyNotInPeerID: ours, not a judgement: the author's peer id carries no
	// key to verify against. "We could not check" never reads as "not theirs".
	KeyNotInPeerID Unattributed = "the author's peer id does not carry its own key, so we cannot check"
	// SignatureUnreadable: the entity at the pointer is not a system/signature.
	SignatureUnreadable Unattributed = "the signature does not decode"
	// WrongTarget: a well-formed signature over another entity.
	WrongTarget Unattributed = "the signature covers another entity"
	// SignerIsNotTheAuthor: the signature names another identity. Not a
	// forgery to test; a different claim.
	SignerIsNotTheAuthor Unattributed = "the signature names a signer who is not the author"
	// BadSignature: everything lines up and the bytes do not verify.
	BadSignature Unattributed = "the signature does not verify"
)

// Attribute is SYSTEM-DATA-EXCHANGE §2.2–§2.3 over one record: "" when a
// system/signature at the invariant pointer covers entryHash, names author's
// identity and verifies under the key author's peer id derives; otherwise
// the reason it is presented as by nobody. sig is nil when nothing was found
// at the pointer.
func Attribute(author string, entryHash hash.Hash, sig *entity.Entity) Unattributed {
	if sig == nil {
		return NoSignature
	}
	sd, err := types.SignatureDataFromEntity(*sig)
	if err != nil || sig.Type != types.TypeSignature {
		return SignatureUnreadable
	}
	if sd.Target != entryHash {
		return WrongTarget
	}
	pub, kt, ok := crypto.DerivePeerFromPeerID(crypto.PeerID(author))
	if !ok {
		return KeyNotInPeerID
	}
	want, err := types.ComputePeerIdentityHashFromPeerID(crypto.PeerID(author))
	if err != nil {
		return KeyNotInPeerID
	}
	// Before the cryptography: a signature lifted from another record by
	// another author verifies against ITS OWN key.
	if sd.Signer != want {
		return SignerIsNotTheAuthor
	}
	if !crypto.Verify(kt, pub, entryHash.Bytes(), sd.Signature) {
		return BadSignature
	}
	return ""
}

// CommitRead is what a reader may say about a commit record (§3.3.1, C5,
// C6). Exactly one of the cases holds:
//
//   - Refused != nil: a record whose author is not its signer (C6), or not
//     the peer it was found under, or that describes another version than
//     its key. Shown as nothing.
//   - Unattributed != "": present as by nobody, never as by the publisher,
//     the repository's owner or whoever served it. Its message may still be
//     shown, as an unattributed claim.
//   - otherwise: attributed, signed by its author.
type CommitRead struct {
	Commit       Commit
	Unattributed Unattributed
	Refused      error
}

// MayNameTheAuthor is spelled positively, so a new reason cannot start
// rendering as attributed.
func (r CommitRead) MayNameTheAuthor() bool { return r.Refused == nil && r.Unattributed == "" }

// ReadCommit reads the commit record e found under namespace at
// CommitKey(version), with the signature found at its invariant pointer (nil
// when there is none or it could not be fetched: both mean we hold none).
func ReadCommit(namespace string, version hash.Hash, e entity.Entity, sig *entity.Entity) CommitRead {
	c, err := CommitFromEntity(e, namespace, version)
	if err != nil {
		return CommitRead{Refused: err}
	}
	switch why := Attribute(c.Author, e.ContentHash, sig); why {
	case "":
		return CommitRead{Commit: c}
	case SignerIsNotTheAuthor:
		// C6: a signature by someone other than the author is a different
		// claim, and the record that carries it is refused.
		return CommitRead{Refused: fmt.Errorf("%w: %s", ErrSignedBySomeoneElse, c.Author)}
	default:
		return CommitRead{Commit: c, Unattributed: why}
	}
}

// ListingRead is what a reader may take from a listing record (§13a.1). An
// unattributed one is still usable, but every file shown from it as the
// version's is checked against the version.
type ListingRead struct {
	Listing      Listing
	Unattributed Unattributed
	Refused      error
}

// ReadListing reads the listing record found under namespace (who computed
// it) at ListingKey(version).
func ReadListing(namespace string, version hash.Hash, e entity.Entity, sig *entity.Entity) ListingRead {
	l, err := ListingFromEntity(e, version)
	if err != nil {
		return ListingRead{Refused: err}
	}
	return ListingRead{Listing: l, Unattributed: Attribute(namespace, e.ContentHash, sig)}
}

// PeerSigner signs as the peer whose keypair and identity it holds: what a
// host that holds the peer passes, so a verb never holds a raw key.
type PeerSigner struct {
	ID    crypto.PeerID
	Key   crypto.Keypair
	Ident entity.Entity
}

func (s PeerSigner) PeerID() string             { return string(s.ID) }
func (s PeerSigner) Identity() entity.Entity    { return s.Ident }
func (s PeerSigner) Sign(message []byte) []byte { return s.Key.Sign(message) }

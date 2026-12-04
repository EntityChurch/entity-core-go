package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// requestNameVector is the fixed envelope of the known-answer vector
// (carried-request DRAFT 6 §9, "the name"): a root and two included entities,
// every one under ecfv1-sha256, built from literal bytes so another seat can
// rebuild it without this code.
//
//	root     {type: "test/request-name", data: {"n": 1}}
//	included {type: "test/a",            data: {"n": 2}}
//	         {type: "test/b",            data: {"n": 3}}
func requestNameVector(t *testing.T) entity.Envelope {
	t.Helper()
	mk := func(typ string, data []byte) entity.Entity {
		e, err := entity.NewEntityFormat(hash.AlgorithmSHA256, typ, cbor.RawMessage(data))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	env := entity.NewEnvelope(mk("test/request-name", []byte{0xa1, 0x61, 'n', 0x01}), nil)
	env.Include(mk("test/a", []byte{0xa1, 0x61, 'n', 0x02}))
	env.Include(mk("test/b", []byte{0xa1, 0x61, 'n', 0x03}))
	return env
}

// The pinned halves of the vector. The preimage is the ECF array the name
// hashes; the name is its system/hash, format byte included. Reproduced at
// go's pin by a hand-built rebuild that shares no code with this package
// (raw CBOR heads and hashlib). DRAFT 6 §9: two seats exchange it before it
// is relied on. Exchanged 2026-10-16: keystone reproduced the preimage and the
// name byte for byte with three rebuilds of its own (keystone
// ROUTING-2026-10-16-b-entity-core-go-entity-system-architecture-the-name-reproduces-draft-7-holds-at-both-spike-peers-and-included-empty-rests-on-a-false-premise
// §1). Pinned.
const (
	requestNameVectorPreimage = "83582100b573043411fc6130c34e369cae222202acb705e55a6ece4dac5ede2befc6caf9" +
		"582100223f069cbbea516891fe5e87bbf16e4d7a579dffbc02f3339cfda371e224972e" +
		"58210084f9038104a97b80e10a600e6d4fb2c25182aa0f3f1800b5ae67a860f1345e38"
	requestNameVectorName = "0012fb05aeb4893c06681dea29017f57ee73399fea71c36342e419e1b20132fc2d"
)

// TestRequestNameKnownAnswer pins the name of a fixed envelope, and checks
// the construction against an independent rebuild of the preimage from the
// envelope's own canonical encoding: the included keys in the order the
// envelope's ECF bytes carry them, not an order this code chose.
func TestRequestNameKnownAnswer(t *testing.T) {
	env := requestNameVector(t)
	got := RequestName(env)

	// Independent rebuild: encode the whole envelope as ECF, decode its
	// included map's keys IN WIRE ORDER, and hash [root_hash, keys...].
	raw, err := ecf.Encode(env)
	if err != nil {
		t.Fatal(err)
	}
	var wireOrder struct {
		Root struct {
			ContentHash cbor.RawMessage `cbor:"content_hash"`
		} `cbor:"root"`
		Included cbor.RawMessage `cbor:"included"`
	}
	if err := ecf.Decode(raw, &wireOrder); err != nil {
		t.Fatal(err)
	}
	keys := includedKeysInWireOrder(t, wireOrder.Included)
	if len(keys) != 2 {
		t.Fatalf("the vector has %d included keys, want 2", len(keys))
	}
	pre, err := ecf.Encode(append([]cbor.RawMessage{wireOrder.Root.ContentHash}, keys...))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pre)
	if want := hash.NewSHA256(sum); got != want {
		t.Fatalf("RequestName %s, the rebuild from the envelope's own bytes %s", got, want)
	}
	if got.Algorithm != hash.AlgorithmSHA256 || len(got.Bytes()) != 33 {
		t.Fatalf("the name is not a system/hash under 0x00: %x", got.Bytes())
	}
	t.Logf("preimage %x", pre)
	t.Logf("name     %x", got.Bytes())
	if hex.EncodeToString(pre) != requestNameVectorPreimage {
		t.Errorf("preimage %x, pinned %s", pre, requestNameVectorPreimage)
	}
	if hex.EncodeToString(got.Bytes()) != requestNameVectorName {
		t.Errorf("name %x, pinned %s", got.Bytes(), requestNameVectorName)
	}
}

// includedKeysInWireOrder walks an encoded included map and returns each key's
// encoding in the order the bytes carry it.
func includedKeysInWireOrder(t *testing.T, m cbor.RawMessage) []cbor.RawMessage {
	t.Helper()
	if len(m) == 0 || m[0]>>5 != 5 || m[0]&0x1f >= 24 {
		t.Fatalf("included is not a short definite map: %x", m)
	}
	n := int(m[0] & 0x1f)
	rest := []byte(m[1:])
	var keys []cbor.RawMessage
	for i := 0; i < n; i++ {
		var k, v cbor.RawMessage
		r, err := ecf.DecMode.UnmarshalFirst(rest, &k)
		if err != nil {
			t.Fatal(err)
		}
		r, err = ecf.DecMode.UnmarshalFirst(r, &v)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
		rest = r
	}
	return keys
}

// TestRequestNameSeparatesEnvelopes is F120's property: two envelopes that
// share a root and differ in included have different names, and the name is
// not the root's hash. Mutation: hash only the root's content_hash in
// RequestName → every row but the first fails.
func TestRequestNameSeparatesEnvelopes(t *testing.T) {
	env := requestNameVector(t)
	name := RequestName(env)
	if name == env.Root.ContentHash {
		t.Fatal("the name is the root's hash")
	}
	if again := RequestName(requestNameVector(t)); again != name {
		t.Fatalf("one envelope, two names: %s, %s", name, again)
	}

	var a, b entity.Entity
	for _, e := range env.Included {
		if e.Type == "test/a" {
			a = e
		} else {
			b = e
		}
	}
	extra, _ := entity.NewEntity("test/c", cbor.RawMessage{0xa0})
	dropped := entity.NewEnvelope(env.Root, nil)
	dropped.Include(a)
	added := requestNameVector(t)
	added.Include(extra)
	swapped := entity.NewEnvelope(env.Root, nil)
	swapped.Include(a)
	swapped.Include(extra)
	_ = b
	for _, r := range []struct {
		name string
		env  entity.Envelope
	}{
		{"an entry removed (a chain signature stripped)", dropped},
		{"an entry added", added},
		{"an entry replaced (a signature altered: a new entity, a new key)", swapped},
		{"no included at all", entity.NewEnvelope(env.Root, nil)},
	} {
		if got := RequestName(r.env); got == name || got.IsZero() {
			t.Errorf("%s: name %s, the original's %s", r.name, got, name)
		}
	}
	if !RequestName(entity.Envelope{}).IsZero() {
		t.Error("an envelope with no root hash was named")
	}
}

// TestRequestNameOrdersKeysLengthFirst: a 0x01 (sha384, 49-byte) key sorts
// after every 0x00 (33-byte) key, whatever their bytes — ECF §1.3 is
// length-first. Mutation: sort keys bytewise without the length rule → this
// still passes for bstr keys (their heads encode the length), so it also
// checks the order against the envelope's own encoding.
func TestRequestNameOrdersKeysLengthFirst(t *testing.T) {
	root, _ := entity.NewEntityFormat(hash.AlgorithmSHA256, "test/r", cbor.RawMessage{0xa0})
	long, err := entity.NewEntityFormat(hash.AlgorithmSHA384, "test/long", cbor.RawMessage{0xa0})
	if err != nil {
		t.Skipf("sha384 not available: %v", err)
	}
	short, _ := entity.NewEntityFormat(hash.AlgorithmSHA256, "test/short", cbor.RawMessage{0xa0})
	env := entity.NewEnvelope(root, nil)
	env.Include(long)
	env.Include(short)
	raw, err := ecf.Encode(env)
	if err != nil {
		t.Fatal(err)
	}
	var w struct {
		Included cbor.RawMessage `cbor:"included"`
	}
	if err := ecf.Decode(raw, &w); err != nil {
		t.Fatal(err)
	}
	keys := includedKeysInWireOrder(t, w.Included)
	sk, _ := ecf.Encode(short.ContentHash)
	if !bytes.Equal(keys[0], sk) {
		t.Fatalf("the envelope's own encoding puts %x first, want the 33-byte key", keys[0])
	}
	rk, _ := ecf.Encode(root.ContentHash)
	pre, _ := ecf.Encode([]cbor.RawMessage{rk, keys[0], keys[1]})
	if got, want := RequestName(env), hash.NewSHA256(sha256.Sum256(pre)); got != want {
		t.Fatalf("RequestName %s, from the wire order %s", got, want)
	}
}

// TestSortKeyEncodingsIsLengthFirstNotContentBytewise drives the order at a
// pair the two orders disagree on (keystone K-29 §1): a 33-byte key whose
// content starts 0x00 0xff and a 49-byte key whose content starts 0x00 0x00.
// Sorting the key contents bytewise puts the 49-byte key first; ECF §1.3 puts
// the shorter encoding first. TestRequestNameOrdersKeysLengthFirst cannot tell
// them apart, since its 0x00/0x01 pair sorts the same either way.
// Mutation: sort on the contents (each key without its CBOR head) → red.
func TestSortKeyEncodingsIsLengthFirstNotContentBytewise(t *testing.T) {
	short := append([]byte{0x00, 0xff}, make([]byte, 31)...)
	long := append([]byte{0x00, 0x00}, make([]byte, 47)...)
	se, _ := ecf.Encode(short)
	le, _ := ecf.Encode(long)
	keys := [][]byte{le, se}
	sortKeyEncodings(keys)
	if !bytes.Equal(keys[0], se) {
		t.Fatalf("the 49-byte key sorts first: the order is bytewise on content, not length-first (ECF §1.3)")
	}
}

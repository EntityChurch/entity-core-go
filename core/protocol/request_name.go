package protocol

import (
	"bytes"
	"crypto/sha256"
	"sort"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
)

// RequestName is the name a response gives the request it answers
// (carried-request DRAFT 6 §3a, F120): SHA-256 over the ECF encoding of one
// array — the root's content_hash, then every key of included in the
// envelope's canonical order (ECF §1.3: encoded length, then bytewise) — as a
// system/hash under format code 0x00.
//
// It reads the hashes the envelope carries and recomputes none of them, so it
// costs one SHA-256 over a few dozen bytes per entity, whatever the envelope's
// size. That is also why it proves nothing on its own: a sender names the
// envelope it wrote, and a responder names an envelope only once it has
// established that every hash listed binds and the encoding is canonical
// (the receive boundary: wire.DecodeFrame, then Envelope.ValidateAll). Short
// of that a responder names nothing (§3a), and a call site that cannot say it
// has established the envelope passes the zero hash instead of calling this.
//
// Zero when the envelope has no root content_hash to list.
func RequestName(env entity.Envelope) hash.Hash {
	if env.Root.ContentHash.IsZero() {
		return hash.Hash{}
	}
	items := make([]cbor.RawMessage, 0, 1+len(env.Included))
	root, err := ecf.Encode(env.Root.ContentHash)
	if err != nil {
		return hash.Hash{}
	}
	items = append(items, root)
	keys := make([][]byte, 0, len(env.Included))
	for k := range env.Included {
		kb, err := ecf.Encode(k)
		if err != nil {
			return hash.Hash{}
		}
		keys = append(keys, kb)
	}
	sortKeyEncodings(keys)
	for _, k := range keys {
		items = append(items, k)
	}
	arr, err := ecf.Encode(items)
	if err != nil {
		return hash.Hash{}
	}
	return hash.NewSHA256(sha256.Sum256(arr))
}

// sortKeyEncodings puts encoded included keys in ECF §1.3 order: shorter
// encoding first, then bytewise. It is a function of its own so the order can
// be driven at keys go's Hash cannot hold: under 0x00 at 33 bytes and 0x01 at
// 49 the length-first order and a bytewise order of the key contents always
// agree, and they part only once a higher code has a shorter digest
// (keystone K-29 §1).
func sortKeyEncodings(keys [][]byte) {
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) < len(keys[j])
		}
		return bytes.Compare(keys[i], keys[j]) < 0
	})
}

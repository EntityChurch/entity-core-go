package validate

import (
	"bytes"

	"github.com/mr-tron/base58"
)

// rawPeerID builds Base58(prefix ‖ fill×digestLen): a peer-id-shaped value
// whose (key_type, hash_type) varint prefix and digest length are chosen by
// the caller. It exists for the PROPOSAL-POST-0.8.3.24 fixtures that need a
// value in a form §1.5 does or does not admit (X-5, X-6, X-7), where the
// discriminating property is the form, not a real key. prefix is the varint
// bytes as they go on the wire: 0xFE is {0xFE, 0x01}.
func rawPeerID(prefix []byte, digestLen int, fill byte) string {
	return base58.Encode(append(append([]byte(nil), prefix...), bytes.Repeat([]byte{fill}, digestLen)...))
}

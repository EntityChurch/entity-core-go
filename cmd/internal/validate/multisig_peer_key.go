package validate

// The peer's identity key, held by the harness.
//
// Seven multisig rows — valid_2of3_peer_signed_accepted,
// off_protocol_root_unrecorded_denied_then_recorded_accepted,
// below_threshold_rejected, below_threshold_denied_write,
// local_listed_not_signed_rejected, root_never_at_threshold_denied and
// multisig_root_forged_local_signature_binds_nothing — need a root the peer's
// own key signed: M6 admits a multi-granter root only when the local peer is
// in signers AND signed. No operation of the peer signs a multi-signature
// root, so core -E E5 (folded at ENTITY-CORE-PROTOCOL 0.8.4.11;
// ENTITY-CORE-CONFORMANCE-SUITE 1.3 §8) names the satisfaction mode: the
// row is "driven by a harness holding the peer's identity key: it co-signs
// the root outside any operation of the peer, writes its record (§5.1), and
// presents it". The rows do exactly that; they skip only where this harness
// does not hold the key.
//
// Where the key comes from, in order:
//   - ENTITY_VALIDATE_PEER_KEY, a keypair file in the format peer-manager
//     writes (a peer this host did not start: another seat's, a container
//     whose ~/.entity is not this host's), checked to be the peer's;
//   - the peer-manager stores on this host (~/.entity/peers/*/keypair and
//     ~/.entity/identities/*), which is where validate-complete.sh's peers
//     keep theirs: every peer it starts is named, and the go, rust and
//     python runners all write the key under the bind-mounted ~/.entity.

import (
	"fmt"
	"os"

	"go.entitychurch.org/entity-core-go/core/crypto"
)

// peerKeyEnv names a keypair file holding the peer's identity key.
const peerKeyEnv = "ENTITY_VALIDATE_PEER_KEY"

// peerKeySkipNote is what a key-dependent row says when the key is absent.
const peerKeySkipNote = "ENTITY-CORE-CONFORMANCE-SUITE 1.3 §8 (core -E E5, folded at ENTITY-CORE-PROTOCOL 0.8.4.11): this row is driven by a harness holding the peer's identity key, and this harness holds none for the peer — start the peer with peer-manager --name on this host, or set " + peerKeyEnv + " to its keypair file"

// harnessPeerKey is the peer's identity keypair as this harness holds it, or
// an error naming every place it looked. A file named by the environment that
// holds another peer's key is an error, never a fallback.
func harnessPeerKey(client *PeerClient) (crypto.Keypair, string, error) {
	want := string(client.RemotePeerID())
	if path := os.Getenv(peerKeyEnv); path != "" {
		kp, err := crypto.LoadIdentityFromFile(path)
		if err != nil {
			return crypto.Keypair{}, "", fmt.Errorf("%s=%s: %w", peerKeyEnv, path, err)
		}
		if got := string(kp.PeerID()); got != want {
			return crypto.Keypair{}, "", fmt.Errorf("%s=%s holds %s, not the peer under test %s", peerKeyEnv, path, got, want)
		}
		return kp, path, nil
	}
	kp, name, err := crypto.LookupKeypairByPeerID(want)
	if err != nil {
		return crypto.Keypair{}, "", fmt.Errorf("%s (%s unset): %w", peerKeySkipNote, peerKeyEnv, err)
	}
	return kp, name, nil
}

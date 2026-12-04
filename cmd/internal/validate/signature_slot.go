package validate

import (
	"context"
	"encoding/hex"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// signerSlot is the §3.5 invariant pointer a signature by signer over target
// is bound at: /{signer_peer_id}/system/signature/{hex(target)}. A peer binds
// a signature only at its signer's slot (S-10), so a fixture that publishes
// someone else's signature on a peer puts it here, never at the peer's own
// system/signature/{hex}.
func signerSlot(signer crypto.PeerID, target hash.Hash) string {
	return "/" + string(signer) + "/system/signature/" + hex.EncodeToString(target.Bytes())
}

// signFor returns signer's system/signature over target and signer's
// identity entity, which a binding peer resolves the signer from.
func signFor(signer crypto.Keypair, target hash.Hash) (sig, identity entity.Entity, err error) {
	identity, err = signer.IdentityEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	sig, err = types.SignatureData{
		Target:    target,
		Signer:    identity.ContentHash,
		Algorithm: crypto.KeyTypeString(signer.KeyType),
		Signature: signer.Sign(target.Bytes()),
	}.ToEntity()
	return sig, identity, err
}

// putSignatureAt binds sig at path on client's peer, carrying the signer's
// identity entity so the peer can verify it before binding (S-10). It
// returns the status, so a caller can require a refusal as well as a bind.
func putSignatureAt(ctx context.Context, client *PeerClient, path string, sig, identity entity.Entity) (uint, error) {
	st, _, err := putSignatureAtCode(ctx, client, path, sig, identity)
	return st, err
}

// putSignatureAtCode is putSignatureAt that also returns the error code, so a
// refusal can be required to be the right one, not merely a non-200.
func putSignatureAtCode(ctx context.Context, client *PeerClient, path string, sig, identity entity.Entity) (uint, string, error) {
	params, resource, err := tree.CreatePutRequest(path, &sig)
	if err != nil {
		return 0, "", fmt.Errorf("create put request: %w", err)
	}
	uri := fmt.Sprintf("entity://%s/system/tree", client.RemotePeerID())
	env, _, err := client.SendExecuteWithIncluded(ctx, uri, "put", params, resource,
		map[hash.Hash]entity.Entity{identity.ContentHash: identity})
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := extractStatusAndCode(env)
	return st, code, err
}

// bindSignature signs target as signer and binds it at signer's slot on
// client's peer; anything but 200 is an error.
func bindSignature(ctx context.Context, client *PeerClient, signer crypto.Keypair, target hash.Hash) (string, error) {
	sig, id, err := signFor(signer, target)
	if err != nil {
		return "", err
	}
	path := signerSlot(signer.PeerID(), target)
	st, err := putSignatureAt(ctx, client, path, sig, id)
	if err != nil {
		return path, err
	}
	if st != 200 {
		return path, fmt.Errorf("tree put status %d", st)
	}
	return path, nil
}

// plantForgedSignature is the forgery S-10 leaves an attacker: a valid
// signature over target by a stranger. It must be refused at the
// destination's slot, and it binds only at the stranger's own, where a
// resolver reading the destination's slot never finds it. Returns an error
// naming which half did not hold.
func plantForgedSignature(ctx context.Context, client *PeerClient, dest crypto.PeerID, target hash.Hash) error {
	stranger, err := crypto.Generate()
	if err != nil {
		return err
	}
	sig, id, err := signFor(stranger, target)
	if err != nil {
		return err
	}
	destSlot := signerSlot(dest, target)
	if st, code, err := putSignatureAtCode(ctx, client, destSlot, sig, id); err != nil {
		return fmt.Errorf("plant the stranger's signature at the destination's slot: %w", err)
	} else if st == 200 {
		return fmt.Errorf("the peer BOUND a stranger's signature at the destination's slot %s: a signature binds only at its signer's slot (S-10)", destSlot)
	} else if st != 400 || code != "signature_path_conflict" {
		return fmt.Errorf("the stranger's signature at the destination's slot %s was refused %d/%q, want 400/signature_path_conflict (post-0.8.3.29 DRAFT 2 D-17)", destSlot, st, code)
	}
	if exists, err := treeGetExistsClient(ctx, client, destSlot); err != nil || exists {
		return fmt.Errorf("the refused stranger's signature: a get of %s then found a binding (err %v) — the write lands nowhere (D-17)", destSlot, err)
	}
	if st, err := putSignatureAt(ctx, client, signerSlot(stranger.PeerID(), target), sig, id); err != nil || st != 200 {
		return fmt.Errorf("bind the stranger's signature at its own slot: status %d, %v", st, err)
	}
	return nil
}

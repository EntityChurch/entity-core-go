package validate

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ENTITY-CORE-PROTOCOL §1.2 ZERO_HASH: "No other byte string is the zero
// hash: an empty byte string, a shorter or longer run of zero bytes ... is
// judged as any other system/hash is at that site." At revoke.token every
// such spelling is a system/hash that does not decode (0x00 is SHA-256, run
// by every peer, at the wrong width), so revoke-request does not have its
// type, and §5.2 makes params.data the handler's to judge: 400
// invalid_params. A peer that calls any all-zero run the zero hash refuses
// it with whatever its zero refusal says (keystone -08-e G-K08e-9; keystone
// reads one of its peers answering 400 unexpected_params there).
//
// ZERO_HASH itself is its own row, rowRevokeZeroHash (-C Am. 5 row 59, ruled
// 2026-12-09: 400 invalid_params). delegate.parent is not driven:
// delegate is same-peer only, so a remote caller is answered 501 before its
// params are read (delegate_remote_caller_returns_501).
const (
	rowRevokeZeroSpellings = "revoke_token_other_zero_spellings_400_invalid_params"
	rowRevokeZeroHash      = "revoke_token_zero_hash_400_invalid_params"
	revokeZeroHashRef      = "ENTITY-CORE-PROTOCOL §6.2, §1.2 as amended by core PROPOSAL-POST-0.8.4-C DRAFT 1 row 59 (ruled 2026-12-09) — revoke-request.token = ZERO_HASH is 400 invalid_params: ZERO_HASH is never a content hash, so it names no token revoke acts on. Control: a well-formed token naming no capability → 200"
	revokeZeroSpellingsRef = "ENTITY-CORE-PROTOCOL §1.2 ZERO_HASH (no other byte string is the zero hash; judged as any other system/hash at that site), §5.2 (params.data is the handler's to judge, 400 invalid_params), §6.2 revoke — revoke-request.token as h'', h'00', 0x00 followed by 31 zero bytes, and 0x00 followed by 33 zero bytes: each 400 invalid_params, a token that does not decode; control: a well-formed token naming no capability → 200"
)

func runRevokeZeroSpellingsRow(ctx context.Context, r *CheckRunner, client *PeerClient, uri string) {
	revoke := func(token []byte) (uint, string, error) {
		raw, err := ecf.Encode(map[string]any{"token": token, "reason": "validate-zero-spellings"})
		if err != nil {
			return 0, "", err
		}
		params, err := entity.NewEntity(types.TypeCapRevokeRequest, cbor.RawMessage(raw))
		if err != nil {
			return 0, "", err
		}
		env, _, err := client.SendExecute(ctx, uri, "revoke", params, nil)
		if err != nil {
			return 0, "", err
		}
		st, code, _, err := extractStatusAndCode(env)
		return st, code, err
	}
	runRevokeZeroHashRow(r, client, revoke)
	r.Declare(rowRevokeZeroSpellings, revokeZeroSpellingsRef)
	r.Run(rowRevokeZeroSpellings, func() CheckOutcome {
		// The control: a well-formed SHA-256 token that names no capability
		// this peer holds. Revoking it is a marker nothing reads.
		control := make([]byte, 33)
		if _, err := rand.Read(control[1:]); err != nil {
			return FailCheck(err.Error())
		}
		st, code, err := revoke(control)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if st == 403 {
			return SkipCheck(fmt.Sprintf("control: revoke of a well-formed token answered 403/%q — the validator's grant does not cover system/capability:revoke, so a token's own judgment is not reached", code))
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("control: revoke of a well-formed token naming no capability answered %d/%q, want 200 — the row is not driven", st, code))
		}
		var seen []string
		for _, c := range []struct {
			name  string
			token []byte
		}{
			{"h''", []byte{}},
			{"h'00'", []byte{0x00}},
			{"0x00 ‖ 31 zero bytes", make([]byte, 32)},
			{"0x00 ‖ 33 zero bytes", make([]byte, 34)},
		} {
			if bytes.Equal(c.token, make([]byte, 33)) {
				return FailCheck("fixture: ZERO_HASH is not one of the other spellings")
			}
			st, code, err := revoke(c.token)
			if err != nil {
				return FailCheck(c.name + ": " + err.Error())
			}
			if st != 400 || code != "invalid_params" {
				return FailCheck(fmt.Sprintf("revoke-request.token %s answered %d/%q, want 400 invalid_params — it is not the zero hash, and a system/hash that does not decode fails the operation's input type (%s)", c.name, st, code, revokeZeroSpellingsRef))
			}
			seen = append(seen, c.name)
		}
		return PassCheck(fmt.Sprintf("%v: each 400 invalid_params; control 200", seen))
	})
}

// runRevokeZeroHashRow is -C Am. 5 row 59: a revoke of ZERO_HASH names no
// token: 400 invalid_params.
func runRevokeZeroHashRow(r *CheckRunner, client *PeerClient, revoke func([]byte) (uint, string, error)) {
	r.Declare(rowRevokeZeroHash, revokeZeroHashRef)
	r.Run(rowRevokeZeroHash, func() CheckOutcome {
		control := make([]byte, 33)
		if _, err := rand.Read(control[1:]); err != nil {
			return FailCheck(err.Error())
		}
		st, code, err := revoke(control)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if st == 403 {
			return SkipCheck(fmt.Sprintf("control: revoke of a well-formed token answered 403/%q — the validator's grant does not cover system/capability:revoke, so a token's own judgment is not reached", code))
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("control: revoke of a well-formed token naming no capability answered %d/%q, want 200 — the row is not driven", st, code))
		}
		zero := make([]byte, 33) // ZERO_HASH: format 0x00 and 32 zero bytes
		st, code, err = revoke(zero)
		if err != nil {
			return FailCheck("ZERO_HASH: " + err.Error())
		}
		if st != 400 || code != "invalid_params" {
			return FailCheck(fmt.Sprintf("revoke-request.token = ZERO_HASH answered %d/%q, want 400 invalid_params (%s)", st, code, revokeZeroHashRef))
		}
		return PassCheck("ZERO_HASH at revoke.token → 400 invalid_params; control 200")
	})
}

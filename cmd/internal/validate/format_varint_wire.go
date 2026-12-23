package validate

import (
	"bytes"
	"context"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ENTITY-CORE-PROTOCOL §7.3 *One encoding*: "A varint of more than one byte
// whose final byte is 0x00, or of more than nine bytes, is malformed: at a
// peer_id field or as a content_hash, 400 invalid_request". A minimal varint
// of nine bytes is well-formed and names a code no peer runs, so a hash under
// it is unsupported (§1.2, ENTITY-CBOR-ENCODING §4.6). The only varint rows
// were [self] checks of this validator's own decoder (varint_multibyte_1,
// varint_reserved_ff_1), and nothing sent a peer a nine- or ten-byte code
// (keystone -08-e G-K08e-6). A decoder that shifts a 64-bit value reads
// 80×9 02 as code 0, a malformed hash as SHA-256; that vector is driven at the
// 33-byte total width too, the width a peer checking only the total accepts.
const (
	rowVarintOneEncodingWire = "varint_format_code_one_encoding_at_three_sites"
	varintOneEncodingRef     = "ENTITY-CORE-PROTOCOL §7.3 One encoding, §1.2, §4.11 (hash format at the receive boundary; malformed wins), §5.2 (member types judges a system/hash by whether it decodes; the chain: a parent under a format the peer does not run is 400 unsupported_content_hash_format, one that does not decode 403 capability_denied); ENTITY-CBOR-ENCODING §4.5, §4.6 — format codes 80×8 01 (nine bytes, minimal), 80×9 01 and 80×9 02 (ten bytes; the latter also at a 33-byte total) and 80 00 (not minimal), each followed by a digest: as an included key → 400 unsupported_content_hash_format for the nine-byte code, 400 invalid_request for the rest; as the EXECUTE's capability → 400 unsupported_content_hash_format / 400 invalid_request, named; as a carried link's parent → 400 unsupported_content_hash_format / 403 capability_denied"
)

type varintVector struct {
	name      string
	bytes     []byte
	malformed bool
}

func varintVectors() []varintVector {
	digest := bytes.Repeat([]byte{0x5a}, 32)
	prefixed := func(prefix []byte, d []byte) []byte { return append(append([]byte(nil), prefix...), d...) }
	nine := append(bytes.Repeat([]byte{0x80}, 8), 0x01)
	tenOne := append(bytes.Repeat([]byte{0x80}, 9), 0x01)
	tenTwo := append(bytes.Repeat([]byte{0x80}, 9), 0x02)
	return []varintVector{
		{"80×8 01 (nine bytes, minimal) ‖ 32", prefixed(nine, digest), false},
		{"80×9 01 (ten bytes) ‖ 32", prefixed(tenOne, digest), true},
		{"80×9 02 (ten bytes) ‖ 32", prefixed(tenTwo, digest), true},
		{"80×9 02 (ten bytes) ‖ 23, 33 bytes in all", prefixed(tenTwo, digest[:23]), true},
		{"80 00 (not minimal) ‖ 32", prefixed([]byte{0x80, 0x00}, digest), true},
	}
}

func runVarintWireRow(ctx context.Context, r *CheckRunner, client *PeerClient) {
	r.Declare(rowVarintOneEncodingWire, varintOneEncodingRef)
	r.Run(rowVarintOneEncodingWire, func() CheckOutcome {
		if !client.Connected() {
			return SkipCheck("client not connected/handshaked")
		}
		var seen []string
		for _, v := range varintVectors() {
			// The receive boundary: an included key under v.
			want := "unsupported_content_hash_format"
			if v.malformed {
				want = "invalid_request"
			}
			st, code, err := sendWithIncludedKey(ctx, client, v.bytes)
			if err != nil {
				return FailCheck(fmt.Sprintf("an included key %s: %v", v.name, err))
			}
			if st != 400 || code != want {
				return FailCheck(fmt.Sprintf("an included key %s: answered %d/%q, want 400 %s (%s)", v.name, st, code, want, varintOneEncodingRef))
			}
			// Member types: the EXECUTE's capability member.
			ch, err := mintEditedChain(client, 1, nil)
			if err != nil {
				return FailCheck("mint: " + err.Error())
			}
			honest, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
			if err != nil {
				return FailCheck("build: " + err.Error())
			}
			env, err := reRootEdited(client, honest, func(m map[string]any) { m["capability"] = v.bytes })
			if err != nil {
				return FailCheck("edit the capability: " + err.Error())
			}
			if o := scoreNamedRaw(ctx, client, env, 400, want, varintOneEncodingRef); o.Severity() != Pass {
				return FailCheck(fmt.Sprintf("the EXECUTE's capability %s: %s", v.name, o.message))
			}
			// The chain: a carried link's parent.
			ch, err = mintEditedChain(client, 1, func(_ int, m map[string]any) { m["parent"] = v.bytes })
			if err != nil {
				return FailCheck("mint: " + err.Error())
			}
			env, err = executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
			if err != nil {
				return FailCheck("build: " + err.Error())
			}
			pst, pcode := uint(400), "unsupported_content_hash_format"
			if v.malformed {
				pst, pcode = 403, "capability_denied"
			}
			if o := scoreNamed(client, env, pst, pcode, false, varintOneEncodingRef); o.Severity() != Pass {
				return FailCheck(fmt.Sprintf("a carried link's parent %s: %s", v.name, o.message))
			}
			seen = append(seen, fmt.Sprintf("%s → key 400 %s, capability 400 %s, parent %d %s", v.name, want, want, pst, pcode))
		}
		return PassCheck(fmt.Sprint(seen))
	})
}

// sendWithIncludedKey sends an honest tree:get whose included map also files
// the request's own root under key: the frame's only fault is that key's
// format code. It returns the refusal's status and code.
func sendWithIncludedKey(ctx context.Context, client *PeerClient, key []byte) (uint, string, error) {
	params, resource, err := buildSimpleGetParams()
	if err != nil {
		return 0, "", err
	}
	reqID := client.NextRequestID()
	env, err := client.BuildAuthenticatedExecute(reqID, serverTreeURI(client), "get", params, resource)
	if err != nil {
		return 0, "", err
	}
	inc := map[any]any{cbor.ByteString(key): entityWireMap(env.Root)}
	for h, e := range env.Included {
		inc[cbor.ByteString(h.Bytes())] = entityWireMap(e)
	}
	payload, err := ecf.Encode(map[string]any{"root": entityWireMap(env.Root), "included": inc})
	if err != nil {
		return 0, "", err
	}
	raw, err := client.SendRawBytesAwaitID(ctx, reqID, preadmissionFrame(payload))
	if err != nil {
		return 0, "", fmt.Errorf("no coded refusal (§4.11): %w", err)
	}
	st, code := decodeRawStatusCode(raw)
	return st, code, nil
}

// entityWireMap is e as its wire map, data carried verbatim.
func entityWireMap(e entity.Entity) map[string]any {
	return map[string]any{"type": e.Type, "data": e.Data, "content_hash": e.ContentHash}
}

// reRootEdited is env with edit applied to its root's data map, a fresh
// request_id, the root signed again by the check identity; the old root's
// signature is dropped and every other included entity kept.
func reRootEdited(client *PeerClient, env entity.Envelope, edit func(map[string]any)) (entity.Envelope, error) {
	var m map[string]any
	if err := cbor.Unmarshal(env.Root.Data, &m); err != nil {
		return entity.Envelope{}, err
	}
	m["request_id"] = client.NextRequestID()
	edit(m)
	raw, err := ecf.Encode(m)
	if err != nil {
		return entity.Envelope{}, err
	}
	root, err := entity.NewEntity(env.Root.Type, cbor.RawMessage(raw))
	if err != nil {
		return entity.Envelope{}, err
	}
	sig, err := signEntity(root.ContentHash, client.Keypair(), client.IdentityEntity())
	if err != nil {
		return entity.Envelope{}, err
	}
	inc := map[hash.Hash]entity.Entity{sig.ContentHash: sig}
	for h, e := range env.Included {
		if e.Type == types.TypeSignature {
			if sd, derr := types.SignatureDataFromEntity(e); derr == nil && sd.Target == env.Root.ContentHash {
				continue
			}
		}
		inc[h] = e
	}
	return entity.NewEnvelope(root, inc), nil
}

// scoreNamedRaw is scoreNamed for an envelope whose root this validator's own
// decoder may refuse (a member that does not decode): it awaits the answer by
// the request_id written in the root's data, which the root carries whether
// or not the rest of it decodes, and requires the answer to name the
// envelope.
func scoreNamedRaw(ctx context.Context, client *PeerClient, env entity.Envelope, wantStatus uint, wantCode, ref string) CheckOutcome {
	var m map[string]any
	if err := cbor.Unmarshal(env.Root.Data, &m); err != nil {
		return FailCheck("read the root's request_id: " + err.Error())
	}
	id, _ := m["request_id"].(string)
	payload, err := ecf.Encode(env)
	if err != nil {
		return FailCheck("encode: " + err.Error())
	}
	raw, err := client.SendRawBytesAwaitID(ctx, id, preadmissionFrame(payload))
	if err != nil {
		return FailCheck(fmt.Sprintf("no answer (a request that passed the boundary is answered): %v", err))
	}
	var respEnv entity.Envelope
	if err := ecf.Decode(raw, &respEnv); err != nil {
		return FailCheck("decode the answer: " + err.Error())
	}
	st, code, resp, err := extractStatusAndCode(respEnv)
	if err != nil {
		return FailCheck("decode the answer: " + err.Error())
	}
	if st != wantStatus || code != wantCode {
		return FailCheck(fmt.Sprintf("got %d/%q, want %d/%q (%s)", st, code, wantStatus, wantCode, ref))
	}
	if want := protocol.RequestName(env); resp.Request != want {
		return FailCheck(fmt.Sprintf("%d/%q but not named: request=%s, want %s (§3.3's name of the envelope sent; %s)", st, code, resp.Request, want, ref))
	}
	return PassCheck(fmt.Sprintf("%d/%q, named", st, code))
}

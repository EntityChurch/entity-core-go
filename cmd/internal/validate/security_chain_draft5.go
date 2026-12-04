package validate

import (
	"bytes"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The rows of PROPOSAL-POST-0.8.3.41-B DRAFT 5 (G4-a) and -41-C DRAFT 3
// (G10-a, G11-a) that a self-minted chain can drive. Each presents a chain
// the check identity minted under its connection cap, with one member written
// into the raw token map, so a value no typed encoder emits reaches the wire.

const (
	g4aRef  = "PROPOSAL-POST-0.8.3.41-B G4 (DRAFT 5), §1.2 Reserved — an address under a format the peer does not run (0x02, Reserved, every peer refuses it, at its 65-byte width) is refused 400 unsupported_content_hash_format, named by `request`, at the step that resolves it; never looked up and read as a miss (401/403), never refused at member types (400 invalid_request)"
	g10aRef = "PROPOSAL-POST-0.8.3.41-C G10 (DRAFT 4), §5.2 (\"a well-formed `grantee` (the zero hash is not one)\") — a leaf grantee that is absent, h'00', h'02' or ZERO_HASH is 401 unresolvable_grantee; a hash that does not decode is not well-formed whatever its code (-41-B G4 DRAFT 6)"
	g4aeRef = "PROPOSAL-POST-0.8.3.41-B G4 (DRAFT 6), §4.11 — the format test reaches only a hash that decodes: a parent of h'02' (a code with no digest) is not well-formed at the chain step, 403 capability_denied, never unsupported_content_hash_format"
	g11aRef = "PROPOSAL-POST-0.8.3.41-C G11 (DRAFT 3) — verify_request step 3's order: leaf grantee tests → collection over what the request carries (too deep 400 chain_depth_exceeded, unreachable parent 403 capability_denied) → minted_under → every other link test"
)

// reservedAddress is an address under 0x02 (ECFv1-SHA-512, Reserved) at its
// table width: a hash every peer must refuse, so whether a peer happens to run
// some other format cannot decide the row (G4-a, not 0x01).
func reservedAddress() hash.Hash {
	h, err := hash.DecodeAddress(append([]byte{0x02}, bytes.Repeat([]byte{0x5a}, 64)...))
	if err != nil {
		panic("reservedAddress: " + err.Error())
	}
	return h
}

// mintEditedChain mints n self-delegated tree:get links under the connection
// cap, each signed by the check identity, applying edit(i, m) to link i's raw
// token map before it is hashed (i = 0 is nearest the root; the last is the
// leaf). A key edit deletes is absent from the link.
func mintEditedChain(client *PeerClient, n int, edit func(i int, m map[string]any)) (selfChain, error) {
	kp := client.Keypair()
	identity := client.IdentityEntity()
	now := uint64(time.Now().UnixMilli())
	createdAt := nextSelfChainCreatedAt(now)
	exp := now + 5*60*1000
	parent := client.CapEntity().ContentHash
	chain := selfChain{included: map[hash.Hash]entity.Entity{}}
	grant := validChainCaps(nil, 1)[0].grant
	for i := 0; i < n; i++ {
		ph := parent
		raw, err := ecf.Encode(types.CapabilityTokenData{
			Grants:    []types.GrantEntry{grant},
			Granter:   types.SingleSigGranter(identity.ContentHash),
			Grantee:   identity.ContentHash,
			Parent:    &ph,
			CreatedAt: createdAt,
			ExpiresAt: &exp,
		})
		if err != nil {
			return selfChain{}, err
		}
		if edit != nil {
			var m map[string]any
			if err := cbor.Unmarshal(raw, &m); err != nil {
				return selfChain{}, err
			}
			edit(i, m)
			if raw, err = ecf.Encode(m); err != nil {
				return selfChain{}, err
			}
		}
		link, err := entity.NewEntity(types.TypeCapToken, cbor.RawMessage(raw))
		if err != nil {
			return selfChain{}, err
		}
		sig, err := signEntity(link.ContentHash, kp, identity)
		if err != nil {
			return selfChain{}, fmt.Errorf("sign link %d: %w", i, err)
		}
		chain.included[link.ContentHash] = link
		chain.included[sig.ContentHash] = sig
		chain.links = append(chain.links, link.ContentHash)
		parent = link.ContentHash
	}
	return chain, nil
}

// scoreNamed sends env and requires (wantStatus, wantCode); with named, the
// refusal must also name env by `request` (§3.3's name, protocol.RequestName:
// it passed the boundary).
func scoreNamed(client *PeerClient, env entity.Envelope, wantStatus uint, wantCode string, named bool, ref string) CheckOutcome {
	respEnv, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return FailCheck(fmt.Sprintf("no answer (a request that passed the boundary is answered): %v", err))
	}
	st, code, resp, err := extractStatusAndCode(respEnv)
	if err != nil {
		return FailCheck("decode the answer: " + err.Error())
	}
	if st != wantStatus || code != wantCode {
		return FailCheck(fmt.Sprintf("got %d/%q, want %d/%q (%s)", st, code, wantStatus, wantCode, ref))
	}
	if want := protocol.RequestName(env); named && resp.Request != want {
		return FailCheck(fmt.Sprintf("%d/%q but not named: request=%s, want %s (§3.3's name of the envelope sent; %s)", st, code, resp.Request, want, ref))
	}
	return PassCheck(fmt.Sprintf("%d/%q", st, code))
}

// executeAs is executeWithSelfChain with the EXECUTE's author and capability
// written as given, and a signed deadline (an author that is not the session's
// peer makes the request carried, §4.2a, and its structure step needs one).
func executeAs(client *PeerClient, chain selfChain, author, capRef hash.Hash) (entity.Envelope, error) {
	env, err := executeWithSelfChain(client, chain, serverTreeURI(client), "get", admitResource())
	if err != nil {
		return entity.Envelope{}, err
	}
	ed, err := types.ExecuteDataFromEntity(env.Root)
	if err != nil {
		return entity.Envelope{}, err
	}
	ed.Author, ed.Capability = author, capRef
	ed.ExpiresAt = protocol.RequestDeadline(capability.FreshnessNow())
	root, err := ed.ToEntity()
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
				continue // the old root's signature
			}
		}
		inc[h] = e
	}
	return entity.NewEnvelope(root, inc), nil
}

// runDraft5ChainRows declares and runs G4-a (with DRAFT 6's arm e), G10-a and G11-a. admitSkip gates
// the arms whose PASS is an admitted request (G4-a arm d).
func runDraft5ChainRows(r *CheckRunner, client *PeerClient, admitSkip string) {
	r.Declare("chain_author_unrun_format_400_unsupported_content_hash_format", "ENTITY-CORE-PROTOCOL §1.2, §5.2 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 5 G4 — G4-a arm (a): an EXECUTE whose author is under 0x02 (Reserved) at its 65-byte width is refused 400 unsupported_content_hash_format at the signature step, named by request; never a miss (401), never member types (400 invalid_request)")
	r.Declare("chain_capability_unrun_format_400_unsupported_content_hash_format", "ENTITY-CORE-PROTOCOL §1.2, §5.2 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 5 G4 — G4-a arm (b): an EXECUTE whose capability is under 0x02 is refused 400 unsupported_content_hash_format at the chain step, named by request")
	r.Declare("chain_parent_unrun_format_400_unsupported_content_hash_format", "ENTITY-CORE-PROTOCOL §1.2, §5.2 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 5 G4 — G4-a arm (c): a carried leaf whose parent is under 0x02 is refused 400 unsupported_content_hash_format where collection reaches it, named by request")
	r.Declare("chain_candidate_signer_unrun_format_ignored", "ENTITY-CORE-PROTOCOL §1.2, §5.2 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 5 G4 — G4-a arm (d): an honest request whose included also carries a signature over its capability by a signer under 0x02 executes; signature_verifies compares a candidate and does not resolve it")
	r.Declare("chain_parent_not_well_formed_403_capability_denied", "ENTITY-CORE-PROTOCOL §4.11, §5.5 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 6 G4 — G4-a arm (e): a carried leaf whose parent is h'02' (a code with no digest) does not decode and is 403 capability_denied at the chain step, never 400 unsupported_content_hash_format")
	r.Declare("chain_leaf_grantee_not_well_formed_401_unresolvable_grantee", "ENTITY-CORE-PROTOCOL §5.2 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 4 G10 — G10-a: a leaf grantee that is absent, h'00', h'02' or ZERO_HASH is 401 unresolvable_grantee (§5.2: the zero hash is not a well-formed grantee; a hash that does not decode is not one whatever its code)")
	r.Declare("chain_granter_unrun_format_400_unsupported_content_hash_format", "ENTITY-CORE-PROTOCOL §1.2, §5.5 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 6 G4 — G4-a arm (f): a link whose single-sig granter is under 0x02 is refused 400 unsupported_content_hash_format at the chain step, named by request, at the leaf and at an interior link; never compared with the parent's grantee, never a miss (403)")
	r.Declare("chain_interior_grantee_unrun_format_400_unsupported_content_hash_format", "ENTITY-CORE-PROTOCOL §1.2, §5.5 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 6 G4 — G4-a arm (g): an interior link whose grantee is under 0x02 is refused 400 unsupported_content_hash_format at the chain step, named by request; never compared with the next link's granter (403)")
	r.Declare(rowG4aListedSignerUnrunFormat, "ENTITY-CORE-PROTOCOL §1.2, §5.5 (M4) as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 7 G4 — G4-a arm (h): a recorded 2-of-3 root signed by the peer and the check identity, whose signers also lists an identity under 0x02 that signed nothing, first in the list and then last, is refused 400 unsupported_content_hash_format, named by request, both: every listed signer is tested, threshold met or not. Control: the third signer a real identity that signed nothing, admitted")
	r.Declare("chain_collection_order_depth_unreachable_absent_grantee", "ENTITY-CORE-PROTOCOL §5.2, §5.5 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 3 G11 — G11-a: leaf grantee tests, then collection over what the request carries, then minted_under: 65 delegations each carrying minted_under is 400 chain_depth_exceeded; an uncarried parent is 403 capability_denied; a leaf with no grantee 65 deep is 401 unresolvable_grantee")

	r.Run("chain_author_unrun_format_400_unsupported_content_hash_format", func() CheckOutcome {
		ch, err := mintEditedChain(client, 1, nil)
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		env, err := executeAs(client, ch, reservedAddress(), ch.links[0])
		if err != nil {
			return FailCheck("build: " + err.Error())
		}
		return scoreNamed(client, env, 400, "unsupported_content_hash_format", true, g4aRef)
	})
	r.Run("chain_capability_unrun_format_400_unsupported_content_hash_format", func() CheckOutcome {
		ch, err := mintEditedChain(client, 1, nil)
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		env, err := executeAs(client, ch, client.IdentityEntity().ContentHash, reservedAddress())
		if err != nil {
			return FailCheck("build: " + err.Error())
		}
		return scoreNamed(client, env, 400, "unsupported_content_hash_format", true, g4aRef)
	})
	r.Run("chain_parent_unrun_format_400_unsupported_content_hash_format", func() CheckOutcome {
		ch, err := mintEditedChain(client, 1, func(_ int, m map[string]any) { m["parent"] = reservedAddress().Bytes() })
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck("build: " + err.Error())
		}
		return scoreNamed(client, env, 400, "unsupported_content_hash_format", true, g4aRef)
	})
	r.Run("chain_candidate_signer_unrun_format_ignored", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		ch, err := mintEditedChain(client, 1, nil)
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		odd, err := types.SignatureData{Target: ch.links[0], Signer: reservedAddress(), Signature: bytes.Repeat([]byte{7}, 64)}.ToEntity()
		if err != nil {
			return FailCheck("build the extra candidate: " + err.Error())
		}
		ch.included[odd.ContentHash] = odd
		env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck("build: " + err.Error())
		}
		c := admitOutcome(client, env, "an honest chain beside a candidate signature whose signer is under 0x02")
		if c.Severity != Pass {
			return FailCheck(c.Message + " (" + g4aRef + ")")
		}
		return PassCheck(c.Message)
	})
	r.Run("chain_parent_not_well_formed_403_capability_denied", func() CheckOutcome {
		ch, err := mintEditedChain(client, 1, func(_ int, m map[string]any) { m["parent"] = []byte{0x02} })
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck("build: " + err.Error())
		}
		return scoreNamed(client, env, 403, "capability_denied", false, g4aeRef)
	})
	r.Run("chain_leaf_grantee_not_well_formed_401_unresolvable_grantee", func() CheckOutcome {
		arms := []struct {
			name string
			edit func(m map[string]any)
		}{
			{"absent", func(m map[string]any) { delete(m, "grantee") }},
			{"h'00'", func(m map[string]any) { m["grantee"] = []byte{0x00} }},
			{"h'02'", func(m map[string]any) { m["grantee"] = []byte{0x02} }},
			{"ZERO_HASH", func(m map[string]any) { m["grantee"] = make([]byte, hash.ZeroHashWireSize) }},
		}
		var seen []string
		for _, a := range arms {
			ch, err := mintEditedChain(client, 1, func(_ int, m map[string]any) { a.edit(m) })
			if err != nil {
				return FailCheck(a.name + ": mint: " + err.Error())
			}
			env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
			if err != nil {
				return FailCheck(a.name + ": build: " + err.Error())
			}
			o := scoreNamed(client, env, 401, "unresolvable_grantee", false, g10aRef)
			if o.Severity() != Pass {
				return FailCheck("leaf grantee " + a.name + ": " + o.message)
			}
			seen = append(seen, a.name+" → 401")
		}
		return PassCheck(fmt.Sprint(seen))
	})
	// G4's scope is every address a protocol algorithm resolves inside the
	// chain, not the four names arms (a)–(c) reach. The two below are the ones
	// where a walk that compares before it resolves answers 403. A multi-
	// granter's signers is the third: arm (h), every listed signer tested
	// whether or not the threshold is already met (DRAFT 7).
	r.Run("chain_granter_unrun_format_400_unsupported_content_hash_format", func() CheckOutcome {
		var seen []string
		for _, arm := range []struct {
			name string
			n, i int
		}{{"leaf", 1, 0}, {"interior", 2, 0}} {
			ch, err := mintEditedChain(client, arm.n, func(i int, m map[string]any) {
				if i == arm.i {
					m["granter"] = reservedAddress().Bytes()
				}
			})
			if err != nil {
				return FailCheck(arm.name + ": mint: " + err.Error())
			}
			env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
			if err != nil {
				return FailCheck(arm.name + ": build: " + err.Error())
			}
			if o := scoreNamed(client, env, 400, "unsupported_content_hash_format", true, g4aRef); o.Severity() != Pass {
				return FailCheck(arm.name + " granter under 0x02: " + o.message)
			}
			seen = append(seen, arm.name+" → 400")
		}
		return PassCheck(fmt.Sprint(seen))
	})
	r.Run("chain_interior_grantee_unrun_format_400_unsupported_content_hash_format", func() CheckOutcome {
		ch, err := mintEditedChain(client, 2, func(i int, m map[string]any) {
			if i == 0 {
				m["grantee"] = reservedAddress().Bytes()
			}
		})
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck("build: " + err.Error())
		}
		return scoreNamed(client, env, 400, "unsupported_content_hash_format", true, g4aRef)
	})
	r.Run(rowG4aListedSignerUnrunFormat, func() CheckOutcome {
		return probeG4aListedSignerUnrunFormat(client)
	})
	r.Run("chain_collection_order_depth_unreachable_absent_grantee", func() CheckOutcome {
		deep := defaultDeclaredMaxChainDepth + 1
		// (a) too deep, every link carrying minted_under: collection precedes
		// the minted_under test.
		ch, err := mintEditedChain(client, deep, func(_ int, m map[string]any) {
			m["minted_under"] = client.CapEntity().ContentHash.Bytes()
		})
		if err != nil {
			return FailCheck("(a) mint: " + err.Error())
		}
		env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck("(a) build: " + err.Error())
		}
		if o := scoreNamed(client, env, 400, "chain_depth_exceeded", false, g11aRef); o.Severity() != Pass {
			return FailCheck(fmt.Sprintf("(a) %d delegations, each carrying minted_under: %s", deep, o.message))
		}
		// (b) a parent the request does not carry (a run hash the peer was
		// never given): collection fails, 403.
		missing, _ := hash.Compute("app/g11a-missing-parent", cbor.RawMessage{0xa0})
		ch, err = mintEditedChain(client, 1, func(_ int, m map[string]any) { m["parent"] = missing.Bytes() })
		if err != nil {
			return FailCheck("(b) mint: " + err.Error())
		}
		if env, err = executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource()); err != nil {
			return FailCheck("(b) build: " + err.Error())
		}
		if o := scoreNamed(client, env, 403, "capability_denied", false, g11aRef); o.Severity() != Pass {
			return FailCheck("(b) a parent the request does not carry: " + o.message)
		}
		// (c) the leaf's grantee test precedes collection.
		ch, err = mintEditedChain(client, deep, func(i int, m map[string]any) {
			if i == deep-1 {
				delete(m, "grantee")
			}
		})
		if err != nil {
			return FailCheck("(c) mint: " + err.Error())
		}
		if env, err = executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource()); err != nil {
			return FailCheck("(c) build: " + err.Error())
		}
		if o := scoreNamed(client, env, 401, "unresolvable_grantee", false, g11aRef); o.Severity() != Pass {
			return FailCheck(fmt.Sprintf("(c) a leaf with no grantee, %d delegations deep: %s", deep, o.message))
		}
		return PassCheck(fmt.Sprintf("(a) %d deep with minted_under → 400 chain_depth_exceeded; (b) uncarried parent → 403 capability_denied; (c) no leaf grantee, %d deep → 401 unresolvable_grantee", deep, deep))
	})
}

const rowG4aListedSignerUnrunFormat = "chain_multisig_listed_signer_unrun_format_400_unsupported_content_hash_format"

// probeG4aListedSignerUnrunFormat is G4-a arm (h). M4's count stops once the
// threshold verifies and the root check stops at the local peer, so a test
// made only where a signer is looked up refuses the root with the unrun
// signer listed first and admits it listed last. The row drives both.
func probeG4aListedSignerUnrunFormat(client *PeerClient) CheckOutcome {
	peerKP, _, err := crypto.LookupKeypairByPeerID(string(client.RemotePeerID()))
	if err != nil {
		return SkipCheck("needs the peer's on-disk key to co-sign the root (M6); start it with a persistent name: " + err.Error())
	}
	peerID, err := peerKP.IdentityEntity()
	if err != nil {
		return FailCheck(err.Error())
	}
	aux, err := makeNAuxSigners(1)
	if err != nil {
		return FailCheck(err.Error())
	}
	self := multiSigSigner{kp: client.Keypair(), identity: client.IdentityEntity()}
	peer := multiSigSigner{kp: peerKP, identity: peerID}
	signWith := []multiSigSigner{peer, self}

	control, _, err := buildMultiSigExecuteOpts(client, []multiSigSigner{peer, self, aux[0]}, 2, signWith, nil, "get", "system/type/system/peer", multiSigBuild{})
	if err != nil {
		return FailCheck("control: build: " + err.Error())
	}
	resp, _, err := client.SendRawEnvelope(control)
	if err != nil {
		return FailCheck("control: " + err.Error())
	}
	if st, code, _, err := extractStatusAndCode(resp); err != nil || st < 200 || st >= 300 {
		return FailCheck(fmt.Sprintf("control: the 2-of-3 root with a third signer that signed nothing answered %d/%q (%v), want it admitted — the row cannot discriminate", st, code, err))
	}

	reserved := reservedAddress()
	var seen []string
	for _, at := range []string{"first", "last"} {
		listed := []hash.Hash{peer.identity.ContentHash, self.identity.ContentHash}
		if at == "first" {
			listed = append([]hash.Hash{reserved}, listed...)
		} else {
			listed = append(listed, reserved)
		}
		env, _, err := buildMultiSigExecuteOpts(client, signWith, 2, signWith, nil, "get", "system/type/system/peer", multiSigBuild{listed: listed})
		if err != nil {
			return FailCheck(at + ": build: " + err.Error())
		}
		if o := scoreNamed(client, env, 400, "unsupported_content_hash_format", true, g4aRef); o.Severity() != Pass {
			return FailCheck("a signer under 0x02 listed " + at + ", threshold met by the peer and the check identity: " + o.message)
		}
		seen = append(seen, at+" → 400")
	}
	return PassCheck(fmt.Sprintf("%v; control (a third real signer that signed nothing) admitted", seen))
}

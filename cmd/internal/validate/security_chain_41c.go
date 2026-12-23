package validate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/tree"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The §4 rows of PROPOSAL-POST-0.8.3.41-C DRAFT 3 (F1-a, F2-b, F8-a, F10-a,
// G9-a, G12-a) and of -41-B (R10-a) that a self-minted chain, or a put under
// the connection cap, can drive. Each refusal row carries a control built the
// same way minus the defect, so a peer that refuses everything cannot pass.

const (
	f1aRef  = "PROPOSAL-POST-0.8.3.41-C F1-a (DRAFT 3), §5.7 — a delegation_caveats that is not a map, or a defined caveat not of its declared type (no_delegation a boolean), denies the child 403 capability_denied, as an unknown key does"
	f2bRef  = "PROPOSAL-POST-0.8.3.41-C F2-b (DRAFT 3), §6.2 — configure is authorized on the path it writes, policy/{params.peer_pattern}, whatever EXECUTE.resource carries: 403 capability_denied, after classification's 400 invalid_request"
	f8aRef  = "PROPOSAL-POST-0.8.3.41-C F8-a (DRAFT 3), §5.6/§6.3 — a grant entry whose constraints carry a key the tree handler does not declare is unreadable at check_path_permission too: get of P is 403 capability_denied, and a listing omits P"
	f10aRef = "PROPOSAL-POST-0.8.3.41-C F10-a (DRAFT 3), §5.4/§5.5 — a link any of whose resources patterns canonicalizes to NEVER_MATCH (exclude \"*/secret\") is 403 capability_denied at verification, even on an operation with no resource"
	g9aRef  = "PROPOSAL-POST-0.8.3.41-C G9-a (DRAFT 3), §6.3 put step 1 — a content_hash that does not decode (h'02', the format byte alone) is 400 invalid_request whatever its format code: malformed wins"
	g12aRef = "PROPOSAL-POST-0.8.3.41-C G12-a (DRAFT 3), §5.5 Validity — a link whose created_at is later than now + S is 403 capability_not_yet_valid whatever its not_before"
	g12bRef = "PROPOSAL-POST-0.8.3.41-C G12-b (DRAFT 6), §5.2 — a child that outlives its parent is the chain step's 403 capability_denied, emitted before validity's capability_not_yet_valid or capability_expired"
	r10aRef = "PROPOSAL-POST-0.8.3.41-B R10-a, §6.7 Masking option (normative) — a caller whose presented capability covers the handler for operation A, sending operation B, is 403 capability_denied, never 404"
)

// statusCode sends env and returns the answer's (status, code).
func statusCode(client *PeerClient, env entity.Envelope) (uint, string, entity.Envelope, error) {
	resp, _, err := client.SendRawEnvelope(env)
	if err != nil {
		return 0, "", entity.Envelope{}, err
	}
	st, code, _, err := extractStatusAndCode(resp)
	return st, code, resp, err
}

// listingNames decodes a 200 tree listing's child names.
func listingNames(resp entity.Envelope) (map[string]bool, error) {
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return nil, err
	}
	var res entity.Entity
	if err := ecf.Decode(rd.Result, &res); err != nil {
		return nil, fmt.Errorf("decode result: %w", err)
	}
	ld, err := types.ListingDataFromEntity(res)
	if err != nil {
		return nil, fmt.Errorf("decode listing: %w", err)
	}
	out := map[string]bool{}
	for k := range ld.Entries {
		out[k] = true
	}
	return out, nil
}

func nonce41c() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// runDraft41CRows declares and runs the -41-C DRAFT 3 rows above and -41-B's
// R10-a. admitSkip gates the rows whose control is an admitted request.
func runDraft41CRows(r *CheckRunner, client *PeerClient, admitSkip string) {
	ctx := context.Background()
	r.Declare("chain_caveats_wrong_type_denied", "ENTITY-CORE-PROTOCOL §5.7 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 3 F1 — F1-a: under a parent whose delegation_caveats is {no_delegation: 1}, 5, or [true], the child is 403 capability_denied each; control {no_delegation: false} admitted")
	r.Declare("chain_resources_never_match_exclude_no_resource_denied", "ENTITY-CORE-PROTOCOL §5.4, §5.5 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 3 F10 — F10-a: a link whose resources exclude a pattern that canonicalizes to NEVER_MATCH, presented on an operation with no resource, is 403 capability_denied")
	r.Declare("put_content_hash_format_byte_alone_400_invalid_request", "ENTITY-CORE-PROTOCOL §6.3 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 3 G9 — G9-a: a put whose entity.content_hash is h'02', the format byte alone, does not decode and is 400 invalid_request whatever its code; control: a well-formed put at the same path lands 200")
	r.Declare("validity_future_created_at_past_not_before_not_yet_valid", "ENTITY-CORE-PROTOCOL §5.5, §5.7 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 3 G12 — G12-a: a delegated link with not_before an hour past and created_at a day ahead is 403 capability_not_yet_valid")
	r.Declare("validity_child_outliving_parent_denied_before_validity", "ENTITY-CORE-PROTOCOL §5.2, §5.5, §5.6 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 6 G12 — G12-b: under a parent expiring in an hour, a child future-dated and expiring in two days is 403 capability_denied; under an expired parent, an expired child expiring later is 403 capability_denied; control: the future-dated child inside its parent's expiry is 403 capability_not_yet_valid")
	r.Declare("chain_operation_not_granted_403_not_404", "ENTITY-CORE-PROTOCOL §6.7 as amended by core PROPOSAL-POST-0.8.3.41-B DRAFT 5 R10 — R10-a: a caller whose capability covers a handler for get and sends put there is 403 capability_denied, never the masking 404; control: the get admitted")
	r.Declare("restriction_undeclared_constraint_path_permission_and_listing", "ENTITY-CORE-PROTOCOL §5.6, §6.3 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 3 F8 — F8-a: get of P under an entry whose constraints carry a key the tree handler does not declare is 403 capability_denied; beside an unconstrained entry covering the prefix and excluding P, the listing omits P; control: unconstrained, P served and listed")
	r.Declare("configure_authorized_on_the_policy_path_it_writes", "ENTITY-CORE-PROTOCOL §6.2 as amended by core PROPOSAL-POST-0.8.3.41-C DRAFT 3 F2 — F2-b: a caller whose configure grant covers only policy/{X} configuring peer_pattern Y is 403 capability_denied and Y is unchanged; then 00abc* is 400 invalid_request; control: X written")

	r.Run("chain_caveats_wrong_type_denied", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		send := func(cav any) (uint, string, error) {
			ch, err := mintEditedChain(client, 2, func(i int, m map[string]any) {
				if i == 0 {
					m["delegation_caveats"] = cav
				}
			})
			if err != nil {
				return 0, "", fmt.Errorf("mint: %w", err)
			}
			env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
			if err != nil {
				return 0, "", fmt.Errorf("build: %w", err)
			}
			st, code, _, err := statusCode(client, env)
			return st, code, err
		}
		st, code, err := send(map[string]any{"no_delegation": false})
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if st < 200 || st >= 300 {
			return FailCheck(fmt.Sprintf("control {no_delegation: false} answered %d/%q, want admitted (the arms cannot discriminate) (%s)", st, code, f1aRef))
		}
		arms := []struct {
			name string
			v    any
		}{
			{"{no_delegation: 1}", map[string]any{"no_delegation": uint64(1)}},
			{"5", uint64(5)},
			{"[true]", []any{true}},
		}
		var seen []string
		for _, a := range arms {
			st, code, err := send(a.v)
			if err != nil {
				return FailCheck(a.name + ": " + err.Error())
			}
			if st != 403 || code != "capability_denied" {
				return FailCheck(fmt.Sprintf("parent delegation_caveats %s: answered %d/%q, want 403/\"capability_denied\" (%s)", a.name, st, code, f1aRef))
			}
			seen = append(seen, a.name+" → 403")
		}
		return PassCheck(strings.Join(seen, "; ") + "; control {no_delegation: false} admitted")
	})

	r.Run("chain_resources_never_match_exclude_no_resource_denied", func() CheckOutcome {
		mint := func(exclude []string) (selfChain, error) {
			caps := validChainCaps(nil, 1)
			caps[0].grant.Resources.Exclude = exclude
			return mintSelfChain(client, caps)
		}
		send := func(ch selfChain) (uint, string, error) {
			env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", nil)
			if err != nil {
				return 0, "", err
			}
			st, code, _, err := statusCode(client, env)
			return st, code, err
		}
		ctl, err := mint(nil)
		if err != nil {
			return FailCheck("mint control: " + err.Error())
		}
		cst, ccode, err := send(ctl)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if cst == 403 && ccode == "capability_denied" {
			return SkipCheck("control (the same link with no exclude, no resource) already answers 403/\"capability_denied\": the row cannot attribute the refusal to the pattern")
		}
		bad, err := mint([]string{"*/secret"})
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		st, code, err := send(bad)
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		if st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("a link with resources exclude [\"*/secret\"], no resource on the request: answered %d/%q, want 403/\"capability_denied\" (%s)", st, code, f10aRef))
		}
		// rn0 (arch -08-r §1, conformance's rn0): the arm above is refused by
		// §6.3's root check through §5.2 matches_scope's exclude arm, so a peer
		// that skips §5.5's structural pass still passes it. Here the sentinel
		// sits in the entry that admits a capability:request, which reads no
		// path under that entry, and the request asks for the OTHER entry: no
		// matcher reads the pattern, so only §5.5's pass can refuse.
		g0 := validChainCaps(nil, 1)[0].grant
		e1 := func(exclude []string) types.GrantEntry {
			e := capRequestGrant(client)
			e.Resources.Exclude = exclude
			return e
		}
		ask := func(exclude []string) (uint, string, error) {
			ch, err := mintSelfChain(client, []chainCap{{grant: e1(exclude), extra: []types.GrantEntry{g0}}})
			if err != nil {
				return 0, "", fmt.Errorf("mint: %w", err)
			}
			params, err := types.CapabilityRequestData{Grants: []types.GrantEntry{g0}}.ToEntity()
			if err != nil {
				return 0, "", err
			}
			env, err := executeWithSelfChainParams(client, ch, fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID()), "request", params, nil)
			if err != nil {
				return 0, "", err
			}
			st, code, _, err := statusCode(client, env)
			return st, code, err
		}
		rst, rcode, err := ask(nil)
		if err != nil {
			return FailCheck("rn0 control: " + err.Error())
		}
		if rst != 200 {
			return SkipCheck(fmt.Sprintf("arm 1 passed; rn0's control (request [E0] under [E1, E0], no sentinel) answered %d/%q, not 200, so rn0 cannot attribute a refusal to the pattern", rst, rcode))
		}
		st, code, err = ask([]string{"*/secret"})
		if err != nil {
			return FailCheck("rn0: " + err.Error())
		}
		if st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("rn0: capability:request under an entry whose resources exclude [\"*/secret\"], asking for the other entry (no matcher reads the pattern): answered %d/%q, want 403/\"capability_denied\" — only §5.5's structural pass refuses this arm (%s)", st, code, f10aRef))
		}
		return PassCheck(fmt.Sprintf("exclude [\"*/secret\"], no resource → 403/\"capability_denied\"; control without it → %d/%q. rn0 (the sentinel in an entry no matcher reads) → 403/\"capability_denied\"; control → 200", cst, ccode))
	})

	r.Run("put_content_hash_format_byte_alone_400_invalid_request", func() CheckOutcome {
		uri := serverTreeURI(client)
		path := "system/validate/g9a-" + nonce41c()
		res := &types.ResourceTarget{Targets: []string{path}}
		d, _ := ecf.Encode(map[string]string{"v": "g9a"})
		good, err := entity.NewEntity("system/validate/g9a", cbor.RawMessage(d))
		if err != nil {
			return FailCheck(err.Error())
		}
		put := func(ent map[string]any) (uint, string, error) {
			raw, err := ecf.Encode(ent)
			if err != nil {
				return 0, "", err
			}
			params, err := types.PutRequestData{Entity: cbor.RawMessage(raw)}.ToEntity()
			if err != nil {
				return 0, "", err
			}
			env, _, err := client.SendExecute(ctx, uri, "put", params, res)
			if err != nil {
				return 0, "", err
			}
			st, code, _, err := extractStatusAndCode(env)
			return st, code, err
		}
		st, code, err := put(map[string]any{"type": good.Type, "data": good.Data, "content_hash": good.ContentHash})
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if st != 200 {
			return SkipCheck(fmt.Sprintf("control put at %s answered %d/%q, not 200: the connection cap cannot write here, so the row cannot reach put admission", path, st, code))
		}
		st, code, err = put(map[string]any{"type": good.Type, "data": good.Data, "content_hash": []byte{0x02}})
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		if st != 400 || code != "invalid_request" {
			return FailCheck(fmt.Sprintf("put with entity.content_hash h'02' answered %d/%q, want 400/\"invalid_request\" (%s)", st, code, g9aRef))
		}
		return PassCheck("content_hash h'02' → 400/\"invalid_request\"; control → 200")
	})

	r.Run("validity_future_created_at_past_not_before_not_yet_valid", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		// expires_at stays as minted, under every parent the controls are
		// admitted under: an edited one outlived a parent with an expiry
		// (rust's connection cap; go's floor cap has none), so the input
		// failed §5.6 attenuation too and the row measured the order of two
		// steps, not G12 (rust -30-f §2).
		now := uint64(time.Now().UnixMilli())
		mint := func(future bool) (selfChain, error) {
			return mintEditedChain(client, 1, func(_ int, m map[string]any) {
				m["not_before"] = now - 3_600_000
				if future {
					m["created_at"] = now + 86_400_000
				}
			})
		}
		ctl, err := mint(false)
		if err != nil {
			return FailCheck("mint control: " + err.Error())
		}
		ctlEnv, err := executeWithSelfChain(client, ctl, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck("build control: " + err.Error())
		}
		if c := admitOutcome(client, ctlEnv, "G12-a control: the same link, created_at as minted"); c.Severity != Pass {
			return FailCheck("control failed, so the row cannot discriminate: " + c.Message)
		}
		ch, err := mint(true)
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck("build: " + err.Error())
		}
		return scoreNamed(client, env, 403, "capability_not_yet_valid", false, g12aRef)
	})

	r.Run("validity_child_outliving_parent_denied_before_validity", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		// Two links: 0 is the parent, 1 the child. §5.2 emits the first
		// failing step's code, and attenuation (the child outlives its
		// parent) is the chain step, ahead of step 4's validity. The control
		// differs from arm 1 only in the child's expires_at, so a peer that
		// tests future-dating first answers not_yet_valid at both.
		now := uint64(time.Now().UnixMilli())
		const hour = 3_600_000
		send := func(parentExp, childExp uint64, future bool) (uint, string, error) {
			ch, err := mintEditedChain(client, 2, func(i int, m map[string]any) {
				if i == 0 {
					m["expires_at"] = parentExp
					return
				}
				m["expires_at"] = childExp
				if future {
					m["not_before"] = now - hour
					m["created_at"] = now + 24*hour
				}
			})
			if err != nil {
				return 0, "", fmt.Errorf("mint: %w", err)
			}
			env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
			if err != nil {
				return 0, "", fmt.Errorf("build: %w", err)
			}
			st, code, _, err := statusCode(client, env)
			return st, code, err
		}
		st, code, err := send(now+hour, now+hour/2, true)
		if err != nil {
			return FailCheck("control: " + err.Error())
		}
		if st != 403 || code != "capability_not_yet_valid" {
			return FailCheck(fmt.Sprintf("control (future-dated child expiring inside its parent) answered %d/%q, want 403/\"capability_not_yet_valid\" (the arms cannot discriminate) (%s)", st, code, g12bRef))
		}
		arms := []struct {
			name                string
			parentExp, childExp uint64
			future              bool
		}{
			{"future-dated child expiring a day after its parent", now + hour, now + 48*hour, true},
			{"expired child expiring an hour after its expired parent", now - 2*hour, now - hour, false},
		}
		var seen []string
		for _, a := range arms {
			st, code, err := send(a.parentExp, a.childExp, a.future)
			if err != nil {
				return FailCheck(a.name + ": " + err.Error())
			}
			if st != 403 || code != "capability_denied" {
				return FailCheck(fmt.Sprintf("%s: answered %d/%q, want 403/\"capability_denied\" (%s)", a.name, st, code, g12bRef))
			}
			seen = append(seen, a.name+" → 403/\"capability_denied\"")
		}
		return PassCheck(strings.Join(seen, "; ") + "; control → 403/\"capability_not_yet_valid\"")
	})

	r.Run("chain_operation_not_granted_403_not_404", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		ch, err := mintSelfChain(client, validChainCaps(nil, 1))
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		ctlEnv, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", admitResource())
		if err != nil {
			return FailCheck("build control: " + err.Error())
		}
		if c := admitOutcome(client, ctlEnv, "R10-a control: operation A (get) under the chain"); c.Severity != Pass {
			return FailCheck("control failed, so the row cannot discriminate: " + c.Message)
		}
		d, _ := ecf.Encode(map[string]string{"v": "r10a"})
		ent, err := entity.NewEntity("system/validate/r10a", cbor.RawMessage(d))
		if err != nil {
			return FailCheck(err.Error())
		}
		path := "system/validate/r10a-" + nonce41c()
		params, res, err := tree.CreatePutRequest(path, &ent)
		if err != nil {
			return FailCheck("build put: " + err.Error())
		}
		env, err := executeWithSelfChainParams(client, ch, serverTreeURI(client), "put", params, res)
		if err != nil {
			return FailCheck("build: " + err.Error())
		}
		st, code, _, err := statusCode(client, env)
		if err != nil {
			return FailCheck("send: " + err.Error())
		}
		if st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("tree put under a chain granting only tree get: answered %d/%q, want 403/\"capability_denied\", never 404 (%s)", st, code, r10aRef))
		}
		return PassCheck("put under a get-only chain → 403/\"capability_denied\"; control get admitted")
	})

	r.Run("restriction_undeclared_constraint_path_permission_and_listing", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		// Grant patterns are absolute in the target's namespace: a relative
		// pattern in a link the check identity grants canonicalizes against
		// the check identity's own namespace (§1.4, PR-8), not the target's.
		ns := "/" + string(client.RemotePeerID()) + "/"
		p := securityAdmitPath
		i := strings.LastIndex(p, "/")
		prefix, leaf := p[:i+1], p[i+1:]
		k, err := ecf.Encode(map[string]any{"f8a_undeclared": uint64(1)})
		if err != nil {
			return FailCheck("encode constraints: " + err.Error())
		}
		entryP := func(constrained bool) types.GrantEntry {
			g := treeGetGrant(ns + p)
			if constrained {
				g.Constraints = cbor.RawMessage(k)
			}
			return g
		}
		listEntry := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{ns + prefix + "*"}, Exclude: []string{ns + p}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}
		mint := func(entries ...types.GrantEntry) (selfChain, error) {
			return mintSelfChain(client, []chainCap{{grant: entries[0], extra: entries[1:]}})
		}
		get := func(ch selfChain, target string) (uint, string, entity.Envelope, error) {
			env, err := executeWithSelfChain(client, ch, serverTreeURI(client), "get", &types.ResourceTarget{Targets: []string{target}})
			if err != nil {
				return 0, "", entity.Envelope{}, err
			}
			return statusCode(client, env)
		}
		// Control: P's entry with no constraints serves P, and with the
		// listing entry beside it lists P.
		ctl, err := mint(entryP(false), listEntry)
		if err != nil {
			return FailCheck("mint control: " + err.Error())
		}
		if st, code, _, err := get(ctl, p); err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("control: get of %s under the unconstrained entry answered %d/%q (%v), want 200 — the row cannot discriminate", p, st, code, err))
		}
		st, code, resp, err := get(ctl, prefix)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("control: listing of %s answered %d/%q (%v), want 200", prefix, st, code, err))
		}
		names, err := listingNames(resp)
		if err != nil {
			return FailCheck("control listing: " + err.Error())
		}
		if !names[leaf] {
			return FailCheck(fmt.Sprintf("control: the listing of %s under the unconstrained entry does not list %q — the listing arm cannot discriminate", prefix, leaf))
		}
		// Get arm: the constrained entry alone.
		lone, err := mint(entryP(true))
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		if st, code, _, err = get(lone, p); err != nil {
			return FailCheck("get arm: " + err.Error())
		}
		if st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("get of %s under an entry whose constraints carry an undeclared key: answered %d/%q, want 403/\"capability_denied\" (%s)", p, st, code, f8aRef))
		}
		// Listing arm: the constrained entry beside the listing entry.
		both, err := mint(entryP(true), listEntry)
		if err != nil {
			return FailCheck("mint listing arm: " + err.Error())
		}
		st, code, resp, err = get(both, prefix)
		if err != nil || st != 200 {
			return FailCheck(fmt.Sprintf("listing arm: listing of %s answered %d/%q (%v), want 200 with %q omitted (%s)", prefix, st, code, err, leaf, f8aRef))
		}
		if names, err = listingNames(resp); err != nil {
			return FailCheck("listing arm: " + err.Error())
		}
		if names[leaf] {
			return FailCheck(fmt.Sprintf("listing arm: the listing of %s lists %q, which only the entry with an undeclared constraint key covers (%s)", prefix, leaf, f8aRef))
		}
		return PassCheck(fmt.Sprintf("get %s → 403/\"capability_denied\"; listing of %s omits %q; control serves and lists it", p, prefix, leaf))
	})

	r.Run("configure_authorized_on_the_policy_path_it_writes", func() CheckOutcome {
		if admitSkip != "" {
			return SkipCheck(admitSkip)
		}
		_, x, err := pIdentity()
		if err != nil {
			return FailCheck(err.Error())
		}
		_, y, err := pIdentity()
		if err != nil {
			return FailCheck(err.Error())
		}
		const policy = "system/capability/policy/"
		ns := "/" + string(client.RemotePeerID()) + "/" // see F8-a: absolute in the target's namespace
		cfgGrant := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
			Resources:  types.CapabilityScope{Include: []string{ns + policy + x}},
			Operations: types.CapabilityScope{Include: []string{"configure"}},
		}
		ch, err := mintSelfChain(client, []chainCap{{grant: cfgGrant, extra: []types.GrantEntry{validChainCaps(nil, 1)[0].grant}}})
		if err != nil {
			return FailCheck("mint: " + err.Error())
		}
		capURI := fmt.Sprintf("entity://%s/system/capability", client.RemotePeerID())
		entryGrants := []types.GrantEntry{treeGetGrant(ns + "system/validate/f2b/*")}
		configure := func(pattern string) (uint, string, error) {
			params, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: entryGrants, Notes: "validate-peer -41-C F2-b"}.ToEntity()
			if err != nil {
				return 0, "", err
			}
			env, err := executeWithSelfChainParams(client, ch, capURI, "configure", params, &types.ResourceTarget{Targets: []string{policy + x}})
			if err != nil {
				return 0, "", err
			}
			st, code, _, err := statusCode(client, env)
			return st, code, err
		}
		// Control first: X is written, so the chain itself is admitted.
		st, code, err := configure(x)
		if err != nil {
			return FailCheck("control peer_pattern X: " + err.Error())
		}
		if st != 200 {
			return FailCheck(fmt.Sprintf("control: configure peer_pattern X under a grant covering policy/{X} answered %d/%q, want 200 — the arms below cannot be attributed to F2 (%s)", st, code, f2bRef))
		}
		if b, err := treeGetExistsClient(ctx, client, policy+x); err != nil {
			return FailCheck("read back policy/{X}: " + err.Error())
		} else if !b {
			return FailCheck("control: configure peer_pattern X answered 200 but policy/{X} is not bound")
		}
		// Y: authorized by resource (policy/X), not by the path written.
		st, code, err = configure(y)
		if err != nil {
			return FailCheck("peer_pattern Y: " + err.Error())
		}
		if st != 403 || code != "capability_denied" {
			return FailCheck(fmt.Sprintf("configure peer_pattern Y under a grant covering only policy/{X} (resource policy/{X}): answered %d/%q, want 403/\"capability_denied\" (%s)", st, code, f2bRef))
		}
		if b, err := treeGetExistsClient(ctx, client, policy+y); err != nil {
			return FailCheck("read back policy/{Y}: " + err.Error())
		} else if b {
			return FailCheck("configure peer_pattern Y answered 403 but policy/{Y} is now bound (" + f2bRef + ")")
		}
		// Classification first.
		if st, code, err = configure("00abc*"); err != nil {
			return FailCheck("peer_pattern \"00abc*\": " + err.Error())
		}
		if st != 400 || code != "invalid_request" {
			return FailCheck(fmt.Sprintf("configure peer_pattern \"00abc*\": answered %d/%q, want 400/\"invalid_request\" (classification precedes F2's 403) (%s)", st, code, f2bRef))
		}
		return PassCheck("peer_pattern Y → 403/\"capability_denied\", policy/{Y} unbound; \"00abc*\" → 400/\"invalid_request\"; control X first → 200, bound")
	})
}

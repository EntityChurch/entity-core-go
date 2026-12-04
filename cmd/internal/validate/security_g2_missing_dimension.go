package validate

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// childCapOmitting delegates a self-signed child of the connection cap whose one
// grant is validChainCaps' admitted shape with the `drop` dimension REMOVED from
// the raw grant map ("" drops nothing — the readable control). It works on the
// encoded bytes because types.GrantEntry always encodes all three dimensions: a
// missing dimension is a shape only a raw map can carry.
func childCapOmitting(client *PeerClient, drop string) (capEnt, sigEnt entity.Entity, err error) {
	td := selfChildTokenData(client, validChainCaps(nil, 1)[0].grant)
	raw, err := ecf.Encode(td)
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	if drop != "" {
		var m map[interface{}]interface{}
		if err := ecf.Decode(raw, &m); err != nil {
			return entity.Entity{}, entity.Entity{}, err
		}
		grants, ok := m["grants"].([]interface{})
		if !ok || len(grants) != 1 {
			return entity.Entity{}, entity.Entity{}, fmt.Errorf("unexpected grants shape %T", m["grants"])
		}
		g, ok := grants[0].(map[interface{}]interface{})
		if !ok {
			return entity.Entity{}, entity.Entity{}, fmt.Errorf("unexpected grant shape %T", grants[0])
		}
		delete(g, drop)
		if raw, err = ecf.Encode(m); err != nil {
			return entity.Entity{}, entity.Entity{}, err
		}
	}
	capEnt, err = entity.NewEntity(types.TypeCapToken, raw)
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	sigEnt, err = signEntity(capEnt.ContentHash, client.Keypair(), client.IdentityEntity())
	return capEnt, sigEnt, err
}

// probeMissingDimensionDenied — 0.8.3.24 G-2 (§3.6/§5.2 grant_readable; check-set
// requirement C-10, dispatch arm). A grant MISSING `resources` (or `operations`)
// is unreadable and satisfies nothing. Keystone measured four of five peers
// reading a missing `resources` as an empty scope, which authorized an EXECUTE
// carrying no resource, because the resources dimension is consulted only when
// the request names one. go did the same until 0.8.3.24.
//
// The request is a resource-less system/tree get. The control is the same child
// with every dimension present; it must be admitted (2xx), which proves the
// request is covered when the grant is readable. Three outcomes, scored apart
// so a refusal is never filed as a fail-open:
//
//   - 2xx: FAIL-OPEN — the missing dimension was read as satisfiable;
//   - 403: PASS — denied on the authorization path with its status (§3.3);
//   - any other refusal: fail-CLOSED, but FAIL on the code. §3.3's
//     authorization-path discipline: "Implementations MUST NOT surface a
//     generic catch-all default (e.g. verification_failed) on an authorization
//     path." (rust answered 400 verification_failed on first measurement — not
//     the fail-open; an earlier 403-vs-not-403 oracle mislabelled it as one.)
func probeMissingDimensionDenied(client *PeerClient, drop string) CheckResult {
	name := "grant_missing_" + drop + "_denied"
	const ref = "V7 §3.6/§5.2 grant_readable (0.8.3.24, G-2)"
	send := func(drop string) (uint, string, error) {
		capEnt, sigEnt, err := childCapOmitting(client, drop)
		if err != nil {
			return 0, "", fmt.Errorf("build child: %w", err)
		}
		params, _, err := buildSimpleGetParams()
		if err != nil {
			return 0, "", err
		}
		env, err := buildDelegatedExecute(client, capEnt, sigEnt, serverTreeURI(client), "get", params, nil)
		if err != nil {
			return 0, "", err
		}
		respEnv, _, err := client.SendRawEnvelope(env)
		if err != nil {
			return 0, "", fmt.Errorf("send: %w", err)
		}
		status, code, _, err := extractStatusAndCode(respEnv)
		return status, code, err
	}
	ctlStatus, ctlCode, err := send("")
	if err != nil {
		return warn(catSecurity, name, ref, "control: "+err.Error())
	}
	if ctlStatus < 200 || ctlStatus >= 300 {
		return warn(catSecurity, name, ref, fmt.Sprintf("control: the readable child answered %d/%q, not 2xx, so the request is not covered and the probe cannot discriminate", ctlStatus, ctlCode))
	}
	status, code, err := send(drop)
	if err != nil {
		return fail(catSecurity, name, ref, "probe: "+err.Error())
	}
	switch {
	case status >= 200 && status < 300:
		return fail(catSecurity, name, ref, fmt.Sprintf(
			"FAIL-OPEN: a grant MISSING %q authorized a resource-less get (%d, as the readable control's %d) — a missing required dimension is unreadable and satisfies nothing", drop, status, ctlStatus))
	case status == 403:
		return pass(catSecurity, name, ref, fmt.Sprintf("grant missing %q denied 403/%q (readable control: %d)", drop, code, ctlStatus))
	default:
		return fail(catSecurity, name, ref, fmt.Sprintf(
			"fail-CLOSED, wrong code: a grant missing %q was refused %d/%q — not the fail-open, but an authorization DENY is 403 with the domain's code, and §3.3 forbids a generic catch-all such as verification_failed on an authorization path (readable control: %d)", drop, status, code, ctlStatus))
	}
}

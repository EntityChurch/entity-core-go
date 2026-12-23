package validate

import (
	"context"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/conformance"
)

// conformanceProbe sends system/validate/echo:echo and returns the status.
// 404 is conformance mode off (every system/validate/ operation is 404
// handler_not_found then); 403 is mode on without a capability covering it;
// 200 is a caller holding one.
func (c *PeerClient) conformanceProbe(ctx context.Context) (uint, error) {
	raw, _ := ecf.Encode(map[string]any{})
	params, err := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
	if err != nil {
		return 0, err
	}
	env, _, err := c.SendExecute(ctx, fmt.Sprintf("entity://%s/%s", c.remotePeerID, conformance.PatternEcho), "echo", params, nil)
	if err != nil {
		return 0, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return 0, err
	}
	return rd.Status, nil
}

// AcquireHarnessEntry gives this validator an exact-match policy entry at the
// peer under test covering its own grants and the conformance handlers
// (GUIDE-CONFORMANCE §7a), and re-handshakes (ensureHarnessEntry) — the
// operator's act, which the gate's posture lets the harness perform. A token
// grants what it grants: nothing here depends on who the harness is, only on
// what its entry covers. It returns what it found, for the record; it never
// fails a check on its own. A row that needs the floor's behaviour uses a
// fresh identity.
func (c *PeerClient) AcquireHarnessEntry(ctx context.Context) string {
	st, err := c.conformanceProbe(ctx)
	switch {
	case err != nil:
		return "conformance probe failed: " + err.Error()
	case st == 404:
		return "conformance mode off (system/validate/ answers 404)"
	case st == 200:
		return "already holds a capability covering the conformance handlers"
	case st != 403:
		return fmt.Sprintf("conformance probe answered %d", st)
	}
	if err := ensureHarnessEntry(ctx, c); err != nil {
		return "the harness could not configure its policy entry, so the conformance handlers stay unreachable: " + err.Error()
	}
	if st, err := c.conformanceProbe(ctx); err != nil || st != 200 {
		return fmt.Sprintf("after configure + re-handshake the conformance probe answered %d (%v)", st, err)
	}
	return "configured an exact-match policy entry for the harness and re-handshook; conformance handlers reachable"
}

func rdStatus(env entity.Envelope) uint {
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return 0
	}
	return rd.Status
}

// Reconnect closes the transport and performs the connect exchange again, so
// a policy written since is reflected in the connection capability.
func (c *PeerClient) Reconnect(ctx context.Context) error {
	_ = c.Close()
	if err := c.Connect(ctx); err != nil {
		return err
	}
	for _, r := range c.PerformHandshake(ctx) {
		if r.Severity == Fail {
			return fmt.Errorf("%s: %s", r.Name, r.Message)
		}
	}
	return nil
}

// Renew is connect:renew on this client's live session (S-6), signed as
// -E E1 requires: a session proof by this client's identity over the
// session's binding, its params naming the token the granter last delivered
// to that identity. The client adopts the returned token.
//
// It names the token this client holds. When that answer is 403
// capability_revoked and another of the harness's sessions under the same
// identity was delivered a later token (a redial, a probe session), it names
// that one once: a client with several sessions knows what each was handed.
func (c *PeerClient) Renew(ctx context.Context) error {
	err := c.renewNaming(c.deliveredToken)
	if err == nil || c.identityEntity.ContentHash.IsZero() {
		return err
	}
	var rf renewRefused
	if errors.As(err, &rf) && rf.code == "capability_revoked" {
		if last, ok := lastDeliveredTo(c.remotePeerID, c.identityEntity.ContentHash); ok && last != c.deliveredToken {
			return c.renewNaming(last)
		}
	}
	return err
}

// renewRefused is a renew the granter answered with something other than 200.
type renewRefused struct {
	status uint
	code   string
}

func (e renewRefused) Error() string {
	return fmt.Sprintf("connect:renew answered %d/%q", e.status, e.code)
}

// renewNaming sends this client's signed renew naming replaces.
func (c *PeerClient) renewNaming(replaces hash.Hash) error {
	if c.sessionConn == nil {
		return fmt.Errorf("connect:renew needs a session: its proof binds the session's binding value (-E E1)")
	}
	b := c.sessionConn.Binding()
	env, err := buildRenew(renewParts{signer: c.keypair, channel: c.sessionConn.Channel(), binding: b[:],
		replaces: replaces, format: c.activeHashFormat})
	if err != nil {
		return err
	}
	resp, _, err := c.SendRawEnvelope(env)
	if err != nil {
		return err
	}
	st, code, _, err := extractStatusAndCode(resp)
	if err != nil {
		return err
	}
	if st != 200 {
		return renewRefused{st, code}
	}
	g, tok, ok := responseGrantToken(resp)
	if !ok {
		return fmt.Errorf("connect:renew's result is not a grant naming a token its response carries")
	}
	td, err := types.CapabilityTokenDataFromEntity(tok)
	if err != nil {
		return err
	}
	c.deliveredToken = g
	noteDelivered(c.remotePeerID, c.identityEntity.ContentHash, g)
	c.capEntity = tok
	c.capGrants = td.Grants
	c.authenticateIncluded = resp.Included
	return nil
}

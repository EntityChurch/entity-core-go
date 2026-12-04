package validate

import (
	"context"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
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

// Renew is connect:renew on this client's live session (S-6): it needs
// neither author nor capability, and the peer answers with the grant its
// handshake would mint now, on its own clock. The client adopts the returned
// token.
func (c *PeerClient) Renew(ctx context.Context) error {
	env, err := renewEnvelope(c.remotePeerID)
	if err != nil {
		return err
	}
	resp, _, err := c.SendRawEnvelope(env)
	if err != nil {
		return err
	}
	st, code, rd, err := extractStatusAndCode(resp)
	if err != nil {
		return err
	}
	if st != 200 {
		return fmt.Errorf("connect:renew answered %d/%q", st, code)
	}
	var ge entity.Entity
	var g types.CapabilityGrantData
	if ecf.Decode(rd.Result, &ge) != nil || ecf.Decode(ge.Data, &g) != nil || g.Token.IsZero() {
		return fmt.Errorf("connect:renew's result is not a grant naming a token")
	}
	tok, ok := resp.Included[g.Token]
	if !ok {
		return fmt.Errorf("connect:renew's grant names a token its response does not carry")
	}
	td, err := types.CapabilityTokenDataFromEntity(tok)
	if err != nil {
		return err
	}
	c.capEntity = tok
	c.capGrants = td.Grants
	c.authenticateIncluded = resp.Included
	return nil
}

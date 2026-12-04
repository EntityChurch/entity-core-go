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

// seamProbe sends system/validate/clock:read and returns the status. 404 is
// conformance mode off (core rev 7 R-3: every system/validate/ operation is
// 404 handler_not_found then); 403 is mode on without a capability the
// operator chose; 200 is a caller holding one.
func (c *PeerClient) seamProbe(ctx context.Context) (uint, error) {
	raw, _ := ecf.Encode(map[string]any{})
	params, err := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
	if err != nil {
		return 0, err
	}
	env, _, err := c.SendExecute(ctx, fmt.Sprintf("entity://%s/%s", c.remotePeerID, conformance.PatternClock), "read", params, nil)
	if err != nil {
		return 0, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(env.Root)
	if err != nil {
		return 0, err
	}
	return rd.Status, nil
}

// AcquireSeamAuthority makes this validator a party the operator chose at
// the peer under test, so the conformance surface (system/validate/*) is
// reachable (core rev 7 R-3: a capability covering system/validate/* that
// neither the floor nor `default` may cover; the harness holds one from the
// operator). It writes an exact-match policy entry for its own identity with
// non-empty grants — the operator's act, which the gate's posture lets the
// harness perform — and re-handshakes (ensureOperatorChosen). It returns what
// it found, for the record; it never fails a check on its own.
//
// It also makes every chain this validator presents operator-chosen (rev 7
// S-7): its signatures bind and its case-(b) revokes write markers. A row
// that needs the floor's behaviour uses a fresh identity.
func (c *PeerClient) AcquireSeamAuthority(ctx context.Context) string {
	st, err := c.seamProbe(ctx)
	switch {
	case err != nil:
		return "seam probe failed: " + err.Error()
	case st == 404:
		return "conformance mode off (system/validate/ answers 404)"
	case st == 200:
		return "already holds a capability covering system/validate/*"
	case st != 403:
		return fmt.Sprintf("seam probe answered %d", st)
	}
	if err := ensureOperatorChosen(ctx, c); err != nil {
		return "the harness could not become operator-chosen, so the seams stay unreachable: " + err.Error()
	}
	if st, err := c.seamProbe(ctx); err != nil || st != 200 {
		return fmt.Sprintf("after configure + re-handshake the seam probe answered %d (%v)", st, err)
	}
	return "configured an exact-match policy entry for the harness and re-handshook; seams reachable"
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

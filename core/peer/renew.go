package peer

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
)

// Renew sends connect:renew on this established session and returns the
// verified answer (§4.4: the session's own operation, bare — no author, no
// capability). Either end may send it: core -M M1 has either end serve renew
// for the grant it issued, so a responder renews the grant its dialer
// delivered at authenticate the same way a dialer renews the responder's. It
// needs no capability, so an accepted connection whose dialer delivered no
// grant can still send it. The answer is any status the other end gives,
// verified as every response is (§3.3).
func (c *Connection) Renew(ctx context.Context) (entity.Envelope, error) {
	if c.connState == nil || c.connState.SessionBinding == nil || !c.connState.Completed {
		return entity.Envelope{}, fmt.Errorf("renew: not an established session (§4.4, S-6)")
	}
	if c.IsClosed() {
		return entity.Envelope{}, fmt.Errorf("renew: %w", ErrConnClosed)
	}
	env, err := protocol.CreateSessionRenew(c.activeFormat())
	if err != nil {
		return entity.Envelope{}, err
	}
	rid := bestEffortRequestID(env.Root)
	ch, err := c.registerPending(rid, env)
	if err != nil {
		return entity.Envelope{}, err
	}
	defer c.pending.Delete(rid)
	if err := c.SendEnvelope(env); err != nil {
		return entity.Envelope{}, fmt.Errorf("renew: send: %w", err)
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(15 * time.Second)
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.env, r.err
	case <-timer.C:
		return entity.Envelope{}, fmt.Errorf("renew: recv response: %w", errRecvTimeout)
	case <-ctx.Done():
		return entity.Envelope{}, fmt.Errorf("renew: recv response: %w", ctx.Err())
	case <-c.readerDone:
		err := c.closeErr
		if err == nil {
			err = ErrConnClosed
		}
		return entity.Envelope{}, fmt.Errorf("renew: recv response: %w", err)
	}
}

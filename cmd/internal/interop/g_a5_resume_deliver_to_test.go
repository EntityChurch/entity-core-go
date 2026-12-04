package interop

import (
	"context"
	"testing"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestGA5_ResumeDeliverToBeyondTheResumerIsRefused (go AUDIT-2026-11-12-a
// F-1). G-A5 bounded a continuation's deliver_to by its installer at install.
// `resume` (EXTENSION-CONTINUATION §3.7) carries a deliver_to of its own, and
// the dispatcher mints the same result deliver_token for it, so it is a mint
// at the resumer's request (ENTITY-CORE-PROTOCOL §6.2 Mints at a caller's
// request, rule 1): a deliver_to beyond the resumer's capability is refused
// 403 scope_exceeds_authority, as it is at install.
//
// The resumer holds resume on system/continuation/*, the sink the suspended
// target names, and receive on system/inbox/mine/* only. The control resumes
// into its own inbox and lands; the other arm names system/inbox/victim.
func TestGA5_ResumeDeliverToBeyondTheResumerIsRefused(t *testing.T) {
	mine := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/inbox"}},
		Resources:  types.CapabilityScope{Include: []string{"system/inbox/mine/*"}},
		Operations: types.CapabilityScope{Include: []string{"receive"}},
	}
	resume := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/continuation"}},
		Resources:  types.CapabilityScope{Include: []string{"system/continuation/*"}},
		Operations: types.CapabilityScope{Include: []string{"resume"}},
	}
	for _, tc := range []struct {
		name    string
		inbox   string
		control bool
	}{
		{"control_own_inbox", "system/inbox/mine/resumed", true},
		{"foreign_inbox", "system/inbox/victim", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newGA4Env(t, true, mine, resume)
			local := string(e.client.RemotePeerID())
			path := "system/continuation/ga5-resume-" + tc.name

			params, _ := ecf.Encode(map[string]string{"v": "x"})
			suspended, err := types.ContinuationSuspendedData{
				Params:      params,
				Target:      "app/secret-sink",
				Operation:   "touch",
				Resource:    &types.ResourceTarget{Targets: []string{"app/secret-sink/x"}},
				Reason:      "chain_depth_exceeded",
				ChainID:     "ga5-resume",
				SuspendedAt: uint64(time.Now().UnixMilli()),
			}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			h, err := e.p.Store().Put(suspended)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.p.LocationIndex().Set("/"+local+"/"+path, h); err != nil {
				t.Fatal(err)
			}

			req, err := types.ContinuationResumeRequestData{
				DeliverTo: &types.DeliverySpec{URI: "entity://" + local + "/" + tc.inbox, Operation: "receive"},
			}.ToEntity()
			if err != nil {
				t.Fatal(err)
			}
			env, _, err := e.client.SendExecute(context.Background(), "entity://"+local+"/system/continuation", "resume", req,
				&types.ResourceTarget{Targets: []string{path}})
			if err != nil {
				t.Fatalf("resume: %v", err)
			}
			rs, rc := statusCode(t, env)
			if rd, err := types.ExecuteResponseDataFromEntity(env.Root); err == nil {
				var errEnt entity.Entity
				if ecf.Decode(rd.Result, &errEnt) == nil {
					if d, err := types.ErrorDataFromEntity(errEnt); err == nil {
						t.Logf("resume %d %s: %s", rs, d.Code, d.Message)
					}
				}
			}

			landed := false
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) && !landed {
				if len(e.p.LocationIndex().List("/"+local+"/"+tc.inbox+"/")) > 0 {
					landed = true
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if tc.control {
				if !landed || e.sink.hits.Load() != 1 {
					t.Fatalf("control: resume %d %q, sink hits %d, delivery landed=%v — the harness, not the rule, would explain the refusal below",
						rs, rc, e.sink.hits.Load(), landed)
				}
				return
			}
			if landed {
				t.Fatalf("F-1: a resumer with receive on system/inbox/mine/* only had this peer mint a deliver_token for %s and deliver into it (resume %d %q) — a deliver_to beyond the resumer's authority is refused",
					tc.inbox, rs, rc)
			}
			if rs != 403 || rc != "scope_exceeds_authority" {
				t.Fatalf("resume %d %q, want 403 scope_exceeds_authority", rs, rc)
			}
		})
	}
}

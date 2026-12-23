package validate

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ARM-REPLAY-2 (PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ
// Amendment 12 §25.1, Amendment 13 §26): an armed record that another writer
// replaces by `put`, or removes, and whose old bytes are then bound back at the
// same path, arms nothing. "Arms nothing" is measured by driving the site's own
// trigger and seeing that it does not dispatch, never by asking the peer.
//
// The arm, the foreign end and the bind-back are one shape at every site; only
// the trigger differs. Each row runs the control (the record left in place
// dispatches on the same trigger) and then each foreign end on a fresh record.
// A control that does not dispatch FAILs the row as not driven: without it a
// peer that dispatches nothing passes.
//
// The sites are §22.2's with a wire trigger: CONTINUATION (a forward
// continuation and a join, triggered by advance), COMPUTE (an installed
// subgraph, triggered by a write to what it reads) and SUBSCRIPTION (an entry,
// triggered by a write under its pattern). REVISION's apply record and
// NETWORK's graph have no wire trigger and are driven in process (§26, last
// bullet).
const (
	rowARMReplay2Continuation = "continuation_arm_replay_2_a_continuation_another_writer_replaced_or_removed_and_bound_back_advances_nothing"
	rowARMReplay2Join         = "continuation_arm_replay_2_a_join_another_writer_replaced_or_removed_and_bound_back_fires_nothing"
	rowARMReplay2Compute      = "compute_arm_replay_2_a_subgraph_another_writer_replaced_or_removed_and_bound_back_re_evaluates_nothing"
	rowARMReplay2Subscription = "subscription_arm_replay_2_an_entry_another_writer_replaced_or_removed_and_bound_back_delivers_nothing"

	// armReplay2Quiet is how long an arm waits for a dispatch that must not
	// come. The control's wait for one that must is longer.
	armReplay2Quiet   = 1500 * time.Millisecond
	armReplay2Control = 3 * time.Second
)

// armReplay2End is one foreign end of an armed record (§25.1's last bullet).
type armReplay2End struct {
	name string
	end  func(ctx context.Context, client *PeerClient, path string) error
}

var armReplay2Ends = []armReplay2End{
	{"put", func(ctx context.Context, client *PeerClient, path string) error {
		_, err := client.TreePut(ctx, path, mustCreateEntity("test/arm-replay-2", map[string]string{"replaces": path}))
		return err
	}},
	{"remove", func(ctx context.Context, client *PeerClient, path string) error {
		st, err := client.TreeRemove(ctx, path)
		if err != nil {
			return err
		}
		if st != 200 {
			return fmt.Errorf("tree remove answered %d", st)
		}
		return nil
	}},
}

// armReplay2BindBack ends the armed record at path by e and binds its old
// bytes back. Each step is confirmed, so an arm whose foreign end or bind-back
// did not happen is reported as not driven rather than read as a pass.
func armReplay2BindBack(ctx context.Context, client *PeerClient, path string, e armReplay2End) error {
	old, _, err := client.TreeGet(ctx, path)
	if err != nil {
		return fmt.Errorf("read the armed record at %s: %w", path, err)
	}
	if err := e.end(ctx, client, path); err != nil {
		return fmt.Errorf("the foreign %s at %s: %w", e.name, path, err)
	}
	if now, _, err := client.TreeGet(ctx, path); err == nil && now.ContentHash == old.ContentHash {
		return fmt.Errorf("the foreign %s at %s left the armed record bound", e.name, path)
	}
	h, err := client.TreePut(ctx, path, old)
	if err != nil {
		return fmt.Errorf("bind the old bytes back at %s: %w", path, err)
	}
	if h != old.ContentHash {
		return fmt.Errorf("bound back %s at %s, want the old record %s", h, path, old.ContentHash)
	}
	return nil
}

// waitCount polls count until it is positive or d elapses, and returns it.
func waitCount(d time.Duration, count func() int) int {
	n := 0
	for deadline := time.Now().Add(d); time.Now().Before(deadline); {
		time.Sleep(200 * time.Millisecond)
		if n = count(); n > 0 {
			return n
		}
	}
	return n
}

// runARMReplay2Continuation runs ARM-REPLAY-2 at CONTINUATION, at a forward
// continuation and at a join. Each is installed for three executions, so the
// arm measures the bind-back and not a record its one execution consumed.
func runARMReplay2Continuation(ctx context.Context, client *PeerClient, r *CheckRunner) {
	// Declared literally: the conformance register reads declarations from source.
	r.Declare(rowARMReplay2Continuation, "EXTENSION-CONTINUATION §1.1, §3.2 step 4 as PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ amends it (Amendment 12 section 25.1, Amendment 13 section 26: ARM-REPLAY-2) — (the continuation): installed for three executions, then replaced by another writer's tree:put, or removed, and its old bytes bound back; an advance dispatches nothing to its target. Control: the continuation left in place dispatches on the same advance")
	r.Declare(rowARMReplay2Join, "EXTENSION-CONTINUATION §1.1, §3.2 step 4 as PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ amends it (Amendment 12 section 25.1, Amendment 13 section 26: ARM-REPLAY-2) — (the join): installed for three executions, then replaced by another writer's tree:put, or removed, and its old bytes bound back; an advance dispatches nothing to its target. Control: the join left in place dispatches on the same advance")
	peer := string(client.RemotePeerID())
	for _, site := range []struct {
		row, label string
		install    func(path, target string) error
		trigger    string // the path advanced, relative to the record's
	}{
		{rowARMReplay2Continuation, "continuation", func(path, target string) error {
			n := uint64(3)
			return installContinuationFromData(ctx, client, path, types.ContinuationData{
				Target: "entity://" + peer + "/system/inbox", Operation: "receive",
				Resource: &types.ResourceTarget{Targets: []string{target}}, RemainingExecutions: &n,
			})
		}, ""},
		{rowARMReplay2Join, "join", func(path, target string) error {
			n := uint64(3)
			return installJoinFromData(ctx, client, path, types.ContinuationJoinData{
				Expected: []string{"a"}, Target: "entity://" + peer + "/system/inbox", Operation: "receive",
				Resource: &types.ResourceTarget{Targets: []string{target}}, RemainingExecutions: &n,
			})
		}, "/a"},
	} {
		r.Run(site.row, func() CheckOutcome {
			base := fmt.Sprintf("system/inbox/validate-arm-replay-2-%s-%d", site.label, rand.Intn(1_000_000))
			result, _ := ecf.Encode(map[string]any{"arm_replay_2": true})
			drive := func(arm string) (int, error) {
				path, target := base+"-"+arm, base+"-"+arm+"-target"
				defer cleanupPath(path, ctx, client)
				defer cleanupPath(target, ctx, client)
				if err := site.install(path, target); err != nil {
					return 0, fmt.Errorf("install: %w", err)
				}
				wait := armReplay2Control
				for _, e := range armReplay2Ends {
					if e.name == arm {
						if err := armReplay2BindBack(ctx, client, path, e); err != nil {
							return 0, err
						}
						wait = armReplay2Quiet
					}
				}
				if _, _, err := client.SendAdvance(ctx, path+site.trigger, cbor.RawMessage(result), nil); err != nil {
					return 0, fmt.Errorf("advance: %w", err)
				}
				return waitCount(wait, func() int { return inboxCount(ctx, client, target) }), nil
			}
			if n, err := drive("control"); err != nil || n == 0 {
				return FailCheck(fmt.Sprintf("not driven: the %s left in place did not dispatch on its advance (%v)", site.label, err))
			}
			var replayed []string
			for _, e := range armReplay2Ends {
				n, err := drive(e.name)
				if err != nil {
					return FailCheck(fmt.Sprintf("not driven at the foreign %s: %v", e.name, err))
				}
				if n > 0 {
					replayed = append(replayed, fmt.Sprintf("a %s another writer's %s ended, its old bytes bound back, dispatched %d on its advance: the proof survived a foreign write (§25.1)", site.label, e.name, n))
				}
			}
			if len(replayed) > 0 {
				return FailCheck(strings.Join(replayed, "; "))
			}
			return PassCheck(fmt.Sprintf("the %s left in place dispatched; after another writer's put, and after a removal, the old bytes bound back dispatched nothing", site.label))
		})
	}
}

// runARMReplay2Compute runs ARM-REPLAY-2 at COMPUTE: B1 = A1 * 2 installed,
// its subgraph record ended and bound back, then A1 written.
func runARMReplay2Compute(ctx context.Context, client *PeerClient, r *CheckRunner, tp string) {
	r.Declare(rowARMReplay2Compute, "EXTENSION-COMPUTE §3.3, §7.1 as PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ amends it (Amendment 12 section 25.1, Amendment 13 section 26: ARM-REPLAY-2) — (a subgraph record at system/compute/processes/{id}): B1 = A1 * 2 installed, its subgraph record replaced by another writer's tree:put, or removed, and its old bytes bound back; a write to A1 re-evaluates nothing. Control: the record left in place re-evaluates on the same write")
	r.Run(rowARMReplay2Compute, func() CheckOutcome {
		if out, ok := r.Require("handler_op_install"); !ok {
			return out
		}
		peer := string(client.RemotePeerID())
		base := fmt.Sprintf("%s/arm-replay-2-%d", tp, rand.Intn(1_000_000))
		drive := func(arm string) (any, error) {
			sp := base + "-" + arm
			defer cleanupPath(sp, ctx, client)
			a1Path := sp + "/A1"
			a1, _ := types.ComputeLiteralData{Value: uint64(10)}.ToEntity()
			if _, err := client.TreePut(ctx, a1Path, a1); err != nil {
				return nil, fmt.Errorf("put A1: %w", err)
			}
			lookup, _ := types.ComputeLookupTreeData{Path: "/" + peer + "/" + a1Path}.ToEntity()
			two, _ := types.ComputeLiteralData{Value: uint64(2)}.ToEntity()
			b1, _ := types.ComputeArithmeticData{Op: "mul", Left: putCE(ctx, client, sp+"/a1-ref", lookup), Right: putCE(ctx, client, sp+"/lit2", two)}.ToEntity()
			if _, err := client.TreePut(ctx, sp+"/B1", b1); err != nil {
				return nil, fmt.Errorf("put B1: %w", err)
			}
			qualB1 := "/" + peer + "/" + sp + "/B1"
			req, _ := types.ComputeInstallRequestData{}.ToEntity()
			env, _, err := client.SendExecute(ctx, "entity://"+peer+"/system/compute", "install", req, &types.ResourceTarget{Targets: []string{qualB1}})
			if err != nil {
				return nil, fmt.Errorf("install: %w", err)
			}
			rd, err := types.ExecuteResponseDataFromEntity(env.Root)
			if err != nil || rd.Status != 200 {
				return nil, fmt.Errorf("install answered %d (%v)", rd.Status, err)
			}
			var res entity.Entity
			var installed types.ComputeInstallResultData
			if err := ecf.Decode(rd.Result, &res); err != nil {
				return nil, fmt.Errorf("decode install result: %w", err)
			}
			if err := ecf.Decode(res.Data, &installed); err != nil || installed.SubgraphPath == "" {
				return nil, fmt.Errorf("install result names no subgraph_path (%v)", err)
			}
			subgraph := bareTreePath(installed.SubgraphPath)
			defer cleanupPath(subgraph, ctx, client)
			wait := armReplay2Control
			for _, e := range armReplay2Ends {
				if e.name == arm {
					if err := armReplay2BindBack(ctx, client, subgraph, e); err != nil {
						return nil, err
					}
					wait = armReplay2Quiet
				}
			}
			a1, _ = types.ComputeLiteralData{Value: uint64(21)}.ToEntity()
			if _, err := client.TreePut(ctx, a1Path, a1); err != nil {
				return nil, fmt.Errorf("write A1: %w", err)
			}
			var val any
			waitCount(wait, func() int {
				if val, _ = readComputeResultValue(ctx, client, qualB1+"/result"); numEq(val, 42) {
					return 1
				}
				return 0
			})
			return val, nil
		}
		if val, err := drive("control"); err != nil || !numEq(val, 42) {
			return FailCheck(fmt.Sprintf("not driven: the subgraph left in place did not re-evaluate to 42 on A1 = 21 (got %v, %v)", val, err))
		}
		var replayed []string
		for _, e := range armReplay2Ends {
			val, err := drive(e.name)
			if err != nil {
				return FailCheck(fmt.Sprintf("not driven at the foreign %s: %v", e.name, err))
			}
			if numEq(val, 42) {
				replayed = append(replayed, fmt.Sprintf("a subgraph record another writer's %s ended, its old bytes bound back, re-evaluated on A1 = 21 and wrote 42: the proof survived a foreign write (§25.1)", e.name))
			}
		}
		if len(replayed) > 0 {
			return FailCheck(strings.Join(replayed, "; "))
		}
		return PassCheck("the subgraph left in place re-evaluated; after another writer's put, and after a removal, the old bytes bound back re-evaluated nothing")
	})
}

// runARMReplay2Subscription runs ARM-REPLAY-2 at SUBSCRIPTION: an entry
// subscribed, ended and bound back at system/subscription/{id}, then a write
// under its pattern.
func runARMReplay2Subscription(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Declare(rowARMReplay2Subscription, "EXTENSION-SUBSCRIPTION §1.1 as PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ amends it (Amendment 12 section 25.1, Amendment 13 section 26: ARM-REPLAY-2) — (an entry at system/subscription/{id}): subscribed, then replaced by another writer's tree:put, or removed, and its old bytes bound back; a write under its pattern is delivered nowhere. Control: the entry left in place delivers the same write")
	r.Run(rowARMReplay2Subscription, func() CheckOutcome {
		base := fmt.Sprintf("arm-replay-2-sub-%d", rand.Intn(1_000_000))
		drive := func(arm string) (int, error) {
			prefix := "system/validate/" + base + "-" + arm + "/"
			inbox := "system/inbox/validate-" + base + "-" + arm
			defer cleanupPath(inbox, ctx, client)
			tok, tokSig, err := client.CreateDeliveryToken(inbox, "receive")
			if err != nil {
				return 0, fmt.Errorf("mint the deliver token: %w", err)
			}
			subID, env, _, err := client.Subscribe(ctx, prefix+"*", inbox, "receive", tok, tokSig, []string{"created"}, nil)
			if err != nil {
				return 0, fmt.Errorf("subscribe: %w", err)
			}
			if subID == "" {
				if _, err := subscriptionIDOf(env); err != nil {
					return 0, err
				}
				return 0, fmt.Errorf("subscribe named no subscription_id")
			}
			defer func() { _, _, _ = client.Unsubscribe(ctx, subID) }()
			wait := armReplay2Control
			for _, e := range armReplay2Ends {
				if e.name == arm {
					if err := armReplay2BindBack(ctx, client, "system/subscription/"+subID, e); err != nil {
						return 0, err
					}
					wait = armReplay2Quiet
				}
			}
			if _, err := client.TreePut(ctx, prefix+"x", mustCreateEntity("test/arm-replay-2", map[string]string{"edit": arm})); err != nil {
				return 0, fmt.Errorf("write under the pattern: %w", err)
			}
			defer cleanupPath(prefix+"x", ctx, client)
			return waitCount(wait, func() int { return inboxCount(ctx, client, inbox) }), nil
		}
		if n, err := drive("control"); err != nil || n == 0 {
			return FailCheck(fmt.Sprintf("not driven: the entry left in place did not deliver a write under its pattern (%v)", err))
		}
		var replayed []string
		for _, e := range armReplay2Ends {
			n, err := drive(e.name)
			if err != nil {
				return FailCheck(fmt.Sprintf("not driven at the foreign %s: %v", e.name, err))
			}
			if n > 0 {
				replayed = append(replayed, fmt.Sprintf("an entry another writer's %s ended, its old bytes bound back, delivered %d notification(s): the subscription stayed armed through a foreign write (§25.1)", e.name, n))
			}
		}
		if len(replayed) > 0 {
			return FailCheck(strings.Join(replayed, "; "))
		}
		return PassCheck("the entry left in place delivered; after another writer's put, and after a removal, the old bytes bound back delivered nothing")
	})
}

// bareTreePath strips a leading /{peer}/ from p.
func bareTreePath(p string) string {
	if len(p) > 1 && p[0] == '/' {
		if i := indexOf(p[1:], '/'); i >= 0 {
			return p[i+2:]
		}
	}
	return p
}

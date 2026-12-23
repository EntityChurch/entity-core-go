package validate

import (
	"context"
	"fmt"
	"math/rand"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ARM-REPLAY-1 (binding-admits Amendment 11 §24.1, as Amendment 12 §25.1
// enumerates it): a record the handler itself consumed or replaced, its old
// bytes bound back by a put, arms nothing. The row is enumerated by the
// ENDERS, one arm per road that ends or replaces the record, never by the
// callers of a disarm helper; this file runs every ender a wire caller can
// drive. Each arm reads the armed record, lets the ender end it, binds the old
// bytes back and drives the site's trigger; the control is the record left in
// place, which arms on the same trigger.
//
// Ends with no wire road are in process at go: COMPUTE's freeze, NETWORK's
// release-peer and its restore-subscriptions drop, REVISION's completion,
// IDENTITY's configure.
const (
	rowARMReplay1Continuation = "continuation_arm_replay_1_a_continuation_its_decrement_consume_or_a_second_install_ended_and_bound_back_advances_nothing"
	rowARMReplay1Join         = "continuation_arm_replay_1_a_join_its_round_or_its_exhaustion_ended_and_bound_back_fires_nothing"
	rowARMReplay1Compute      = "compute_arm_replay_1_a_subgraph_uninstall_or_a_second_install_ended_and_bound_back_re_evaluates_nothing"
	rowARMReplay1Subscription = "subscription_arm_replay_1_an_entry_unsubscribe_a_limit_or_a_renewal_ended_and_bound_back_delivers_nothing"
)

// bindBack binds old at path again and confirms the path binds it.
func bindBack(ctx context.Context, client *PeerClient, path string, old entity.Entity) error {
	h, err := client.TreePut(ctx, path, old)
	if err != nil {
		return fmt.Errorf("bind the old bytes back at %s: %w", path, err)
	}
	if h != old.ContentHash {
		return fmt.Errorf("bound back %s at %s, want the old record %s", h, path, old.ContentHash)
	}
	return nil
}

// endedOrReplaced confirms the ender moved the record at path off old.
func endedOrReplaced(ctx context.Context, client *PeerClient, path string, old entity.Entity, ender string) error {
	if now, _, err := client.TreeGet(ctx, path); err == nil && now.ContentHash == old.ContentHash {
		return fmt.Errorf("%s left the record at %s as it was", ender, path)
	}
	return nil
}

func runARMReplay1Continuation(ctx context.Context, client *PeerClient, r *CheckRunner) {
	peer := string(client.RemotePeerID())
	result, _ := ecf.Encode(map[string]any{"arm_replay_1": true})
	advance := func(path string) error {
		_, _, err := client.SendAdvance(ctx, path, cbor.RawMessage(result), nil)
		return err
	}
	forward := func(path, target string, n uint64) error {
		return installContinuationFromData(ctx, client, path, types.ContinuationData{
			Target: "entity://" + peer + "/system/inbox", Operation: "receive",
			Resource: &types.ResourceTarget{Targets: []string{target}}, RemainingExecutions: &n,
		})
	}
	join := func(path, target string, n uint64) error {
		return installJoinFromData(ctx, client, path, types.ContinuationJoinData{
			Expected: []string{"a", "b"}, Target: "entity://" + peer + "/system/inbox", Operation: "receive",
			Resource: &types.ResourceTarget{Targets: []string{target}}, RemainingExecutions: &n,
		})
	}
	// run drives one arm: fix returns the old record after its ender ran and
	// the dispatches it caused; the trigger runs after the bind-back. It
	// answers the dispatches after the trigger, and the count before it.
	type arm struct {
		name string
		fix  func(path, target string) (entity.Entity, int, error)
	}
	run := func(base, label, trigger string, arms []arm, control func(path, target string) error) CheckOutcome {
		dispatched := func(target string) int { return inboxCount(ctx, client, target) }
		{
			path, target := base+"-control", base+"-control-target"
			defer cleanupPath(path, ctx, client)
			defer cleanupPath(target, ctx, client)
			if err := control(path, target); err != nil {
				return FailCheck(fmt.Sprintf("not driven: the %s left in place did not arm twice (%v)", label, err))
			}
		}
		var replayed []string
		for _, a := range arms {
			path, target := base+"-"+a.name, base+"-"+a.name+"-target"
			old, before, err := a.fix(path, target)
			if err == nil {
				err = bindBack(ctx, client, path, old)
			}
			if err == nil {
				err = advance(path + trigger)
			}
			if err != nil {
				cleanupPath(path, ctx, client)
				cleanupPath(target, ctx, client)
				return FailCheck(fmt.Sprintf("not driven at the %s arm: %v", a.name, err))
			}
			after := before
			waitCount(armReplay2Quiet, func() int {
				if after = dispatched(target); after > before {
					return 1
				}
				return 0
			})
			cleanupPath(path, ctx, client)
			cleanupPath(target, ctx, client)
			if after > before {
				replayed = append(replayed, fmt.Sprintf("a %s its %s ended, its old bytes bound back, dispatched again on its trigger (%d → %d): the proof outlived its record (§24.1)", label, a.name, before, after))
			}
		}
		names := make([]string, len(arms))
		for i, a := range arms {
			names[i] = a.name
		}
		if len(replayed) > 0 {
			return FailCheck(strings.Join(replayed, "; "))
		}
		return PassCheck(fmt.Sprintf("the %s left in place armed twice; after each ender (%s), the old bytes bound back dispatched nothing", label, strings.Join(names, ", ")))
	}
	// once waits for the first dispatch an advance causes.
	once := func(path, target string, want int) error {
		if err := advance(path); err != nil {
			return err
		}
		if n := waitCount(armReplay2Control, func() int {
			if inboxCount(ctx, client, target) >= want {
				return 1
			}
			return 0
		}); n == 0 {
			return fmt.Errorf("advance at %s did not dispatch (%d of %d)", path, inboxCount(ctx, client, target), want)
		}
		return nil
	}

	r.Declare(rowARMReplay1Continuation, "EXTENSION-CONTINUATION §1.1, §3.2 step 4 as PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ amends it (Amendment 11 section 24.1, Amendment 12 section 25.1: ARM-REPLAY-1, enumerated by enders) — (a forward continuation), at each ender a wire caller drives: advance's decrement (installed for two, advanced once), its consume (installed for one, advanced), and a second install over the bound record; the old bytes bound back, an advance dispatches nothing. Control: installed for two, left in place, two advances dispatch twice")
	r.Run(rowARMReplay1Continuation, func() CheckOutcome {
		base := fmt.Sprintf("system/inbox/validate-arm-replay-1-cont-%d", rand.Intn(1_000_000))
		read := func(path string) (entity.Entity, error) {
			old, _, err := client.TreeGet(ctx, path)
			return old, err
		}
		return run(base, "continuation", "", []arm{
			{"decrement", func(path, target string) (entity.Entity, int, error) {
				if err := forward(path, target, 2); err != nil {
					return entity.Entity{}, 0, err
				}
				old, err := read(path)
				if err == nil {
					err = once(path, target, 1)
				}
				if err == nil {
					err = endedOrReplaced(ctx, client, path, old, "the decrement")
				}
				return old, 1, err
			}},
			{"consume", func(path, target string) (entity.Entity, int, error) {
				if err := forward(path, target, 1); err != nil {
					return entity.Entity{}, 0, err
				}
				old, err := read(path)
				if err == nil {
					err = once(path, target, 1)
				}
				if err == nil {
					err = endedOrReplaced(ctx, client, path, old, "the consume")
				}
				return old, 1, err
			}},
			{"second-install", func(path, target string) (entity.Entity, int, error) {
				if err := forward(path, target, 2); err != nil {
					return entity.Entity{}, 0, err
				}
				old, err := read(path)
				if err == nil {
					err = forward(path, target+"-second", 2)
				}
				if err == nil {
					err = endedOrReplaced(ctx, client, path, old, "the second install")
				}
				defer cleanupPath(target+"-second", ctx, client)
				return old, 0, err
			}},
		}, func(path, target string) error {
			if err := forward(path, target, 2); err != nil {
				return err
			}
			if err := once(path, target, 1); err != nil {
				return err
			}
			return once(path, target, 2)
		})
	})

	r.Declare(rowARMReplay1Join, "EXTENSION-CONTINUATION §1.1, §3.2 step 4 as PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ amends it (Amendment 11 section 24.1, Amendment 12 section 25.1: ARM-REPLAY-1, enumerated by enders) — (a join expecting a and b), at each ender a wire caller drives: the round reset after a fire (installed for two) and the exhaustion (installed for one); the mid-round record (slot a received) bound back, an advance of slot b fires nothing. Control: installed for two, left in place, two rounds fire twice")
	r.Run(rowARMReplay1Join, func() CheckOutcome {
		base := fmt.Sprintf("system/inbox/validate-arm-replay-1-join-%d", rand.Intn(1_000_000))
		round := func(n uint64) func(path, target string) (entity.Entity, int, error) {
			return func(path, target string) (entity.Entity, int, error) {
				if err := join(path, target, n); err != nil {
					return entity.Entity{}, 0, err
				}
				if err := advance(path + "/a"); err != nil {
					return entity.Entity{}, 0, err
				}
				mid, _, err := client.TreeGet(ctx, path)
				if err != nil {
					return entity.Entity{}, 0, fmt.Errorf("read the mid-round record: %w", err)
				}
				if err := once(path+"/b", target, 1); err != nil {
					return mid, 0, err
				}
				return mid, 1, endedOrReplaced(ctx, client, path, mid, "the fire")
			}
		}
		return run(base, "join", "/b", []arm{{"round", round(2)}, {"exhaustion", round(1)}}, func(path, target string) error {
			if err := join(path, target, 2); err != nil {
				return err
			}
			for i := 1; i <= 2; i++ {
				if err := advance(path + "/a"); err != nil {
					return err
				}
				if err := once(path+"/b", target, i); err != nil {
					return err
				}
			}
			return nil
		})
	})
}

func runARMReplay1Compute(ctx context.Context, client *PeerClient, r *CheckRunner, tp string) {
	r.Declare(rowARMReplay1Compute, "EXTENSION-COMPUTE §3.3, §7.1 as PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ amends it (Amendment 11 section 24.1, Amendment 12 section 25.1: ARM-REPLAY-1, enumerated by enders) — (a subgraph record at system/compute/processes/{id}), at each ender a wire caller drives: uninstall, and a second install of the same expression; the old subgraph record bound back, a write to what it reads re-evaluates nothing. Control: the record left in place re-evaluates. A second install that binds the same bytes is no ender, and the arm says so")
	r.Run(rowARMReplay1Compute, func() CheckOutcome {
		if out, ok := r.Require("handler_op_install"); !ok {
			return out
		}
		peer := string(client.RemotePeerID())
		uri := "entity://" + peer + "/system/compute"
		base := fmt.Sprintf("%s/arm-replay-1-%d", tp, rand.Intn(1_000_000))
		install := func(qualB1 string) (string, error) {
			req, _ := types.ComputeInstallRequestData{}.ToEntity()
			env, _, err := client.SendExecute(ctx, uri, "install", req, &types.ResourceTarget{Targets: []string{qualB1}})
			if err != nil {
				return "", err
			}
			rd, err := types.ExecuteResponseDataFromEntity(env.Root)
			if err != nil || rd.Status != 200 {
				return "", fmt.Errorf("install answered %d (%v)", rd.Status, err)
			}
			var res entity.Entity
			var installed types.ComputeInstallResultData
			if err := ecf.Decode(rd.Result, &res); err != nil {
				return "", err
			}
			if err := ecf.Decode(res.Data, &installed); err != nil || installed.SubgraphPath == "" {
				return "", fmt.Errorf("install result names no subgraph_path (%v)", err)
			}
			return bareTreePath(installed.SubgraphPath), nil
		}
		notes := []string{}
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
			subgraph, err := install(qualB1)
			if err != nil {
				return nil, fmt.Errorf("install: %w", err)
			}
			defer cleanupPath(subgraph, ctx, client)
			wait := armReplay2Control
			if arm != "control" {
				old, _, err := client.TreeGet(ctx, subgraph)
				if err != nil {
					return nil, fmt.Errorf("read the subgraph record: %w", err)
				}
				switch arm {
				case "uninstall":
					// uninstall names the subgraph path, absolute, and takes no
					// params. An absolute path naming the peer is always its own.
					req, _ := entity.NewEntity("primitive/any", cbor.RawMessage{0xa0})
					env, _, err := client.SendExecute(ctx, uri, "uninstall", req, &types.ResourceTarget{Targets: []string{"/" + peer + "/" + subgraph}})
					if err != nil {
						return nil, fmt.Errorf("uninstall: %w", err)
					}
					if rd, err := types.ExecuteResponseDataFromEntity(env.Root); err != nil || rd.Status != 200 {
						return nil, fmt.Errorf("uninstall answered %d (%v)", rd.Status, err)
					}
				case "second-install":
					again, err := install(qualB1)
					if err != nil {
						return nil, fmt.Errorf("second install: %w", err)
					}
					if again != subgraph {
						defer cleanupPath(again, ctx, client)
					}
					if now, _, err := client.TreeGet(ctx, subgraph); err == nil && now.ContentHash == old.ContentHash {
						notes = append(notes, "the second install bound the same bytes, so it ended nothing and was not measured")
						return nil, nil
					}
				}
				if err := endedOrReplaced(ctx, client, subgraph, old, arm); err != nil {
					return nil, err
				}
				if err := bindBack(ctx, client, subgraph, old); err != nil {
					return nil, err
				}
				wait = armReplay2Quiet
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
		for _, arm := range []string{"uninstall", "second-install"} {
			val, err := drive(arm)
			if err != nil {
				return FailCheck(fmt.Sprintf("not driven at the %s arm: %v", arm, err))
			}
			if numEq(val, 42) {
				replayed = append(replayed, fmt.Sprintf("a subgraph record its %s ended, its old bytes bound back, re-evaluated on A1 = 21 and wrote 42: the proof outlived its record (§24.1)", arm))
			}
		}
		if len(replayed) > 0 {
			return FailCheck(strings.Join(replayed, "; "))
		}
		msg := "the subgraph left in place re-evaluated; after uninstall and after a second install, the old record bound back re-evaluated nothing"
		if len(notes) > 0 {
			msg += " (" + strings.Join(notes, "; ") + ")"
		}
		return PassCheck(msg)
	})
}

func runARMReplay1Subscription(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Declare(rowARMReplay1Subscription, "EXTENSION-SUBSCRIPTION §1.1 as PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-CALLER-SUPPLIED-OR-COULD-ALREADY-READ amends it (Amendment 11 section 24.1, Amendment 12 section 25.1: ARM-REPLAY-1, enumerated by enders) — (an entry at system/subscription/{id}), at each ender a wire caller drives: unsubscribe, the max_events limit's termination, and a renewal with other limits; the old entry bound back, a write under its pattern is delivered nowhere new. Control: the entry left in place delivers")
	r.Run(rowARMReplay1Subscription, func() CheckOutcome {
		base := fmt.Sprintf("arm-replay-1-sub-%d", rand.Intn(1_000_000))
		drive := func(arm string) (before, after int, err error) {
			prefix := "system/validate/" + base + "-" + arm + "/"
			inbox := "system/inbox/validate-" + base + "-" + arm
			defer cleanupPath(inbox, ctx, client)
			tok, tokSig, err := client.CreateDeliveryToken(inbox, "receive")
			if err != nil {
				return 0, 0, fmt.Errorf("mint the deliver token: %w", err)
			}
			subscribe := func(maxEvents uint64) (string, error) {
				var limits *types.SubscriptionLimitsData
				if maxEvents > 0 {
					limits = &types.SubscriptionLimitsData{MaxEvents: &maxEvents}
				}
				id, env, _, err := client.Subscribe(ctx, prefix+"*", inbox, "receive", tok, tokSig, []string{"created"}, limits)
				if err == nil && id == "" {
					_, err = subscriptionIDOf(env)
					if err == nil {
						err = fmt.Errorf("subscribe named no subscription_id")
					}
				}
				return id, err
			}
			write := func(name string) error {
				_, err := client.TreePut(ctx, prefix+name, mustCreateEntity("test/arm-replay-1", map[string]string{"edit": arm + "-" + name}))
				return err
			}
			delivered := func() int { return inboxCount(ctx, client, inbox) }
			id, err := subscribe(map[string]uint64{"limit": 1, "renewal": 100}[arm])
			if err != nil {
				return 0, 0, fmt.Errorf("subscribe: %w", err)
			}
			defer func() { _, _, _ = client.Unsubscribe(ctx, id) }()
			path := "system/subscription/" + id
			if arm != "control" {
				old, _, err := client.TreeGet(ctx, path)
				if err != nil {
					return 0, 0, fmt.Errorf("read the entry: %w", err)
				}
				switch arm {
				case "unsubscribe":
					if _, _, err := client.Unsubscribe(ctx, id); err != nil {
						return 0, 0, fmt.Errorf("unsubscribe: %w", err)
					}
				case "limit":
					// One delivery reaches max_events; the next event ends it.
					if err := write("first"); err != nil {
						return 0, 0, err
					}
					if waitCount(armReplay2Control, delivered) == 0 {
						return 0, 0, fmt.Errorf("the first write under a max_events=1 entry was not delivered")
					}
					if err := write("second"); err != nil {
						return 0, 0, err
					}
					if waitCount(armReplay2Control, func() int {
						if _, _, err := client.TreeGet(ctx, path); err != nil {
							return 1
						}
						return 0
					}) == 0 {
						return 0, 0, fmt.Errorf("the entry at its max_events limit was not ended")
					}
				case "renewal":
					again, err := subscribe(50)
					if err != nil {
						return 0, 0, fmt.Errorf("renew: %w", err)
					}
					if again != id {
						return 0, 0, fmt.Errorf("the renewal answered a new subscription %s, not %s", again, id)
					}
				}
				if err := endedOrReplaced(ctx, client, path, old, arm); err != nil {
					return 0, 0, err
				}
				if err := bindBack(ctx, client, path, old); err != nil {
					return 0, 0, err
				}
			}
			before = delivered()
			if err := write("trigger"); err != nil {
				return 0, 0, err
			}
			wait := armReplay2Quiet
			if arm == "control" {
				wait = armReplay2Control
			}
			after = before
			waitCount(wait, func() int {
				if after = delivered(); after > before {
					return 1
				}
				return 0
			})
			return before, after, nil
		}
		if before, after, err := drive("control"); err != nil || after <= before {
			return FailCheck(fmt.Sprintf("not driven: the entry left in place did not deliver a write under its pattern (%v)", err))
		}
		var replayed []string
		for _, arm := range []string{"unsubscribe", "limit", "renewal"} {
			before, after, err := drive(arm)
			if err != nil {
				return FailCheck(fmt.Sprintf("not driven at the %s arm: %v", arm, err))
			}
			if after > before {
				replayed = append(replayed, fmt.Sprintf("an entry its %s ended, its old bytes bound back, delivered a write under its pattern (%d → %d): the proof outlived its record (§24.1)", arm, before, after))
			}
		}
		if len(replayed) > 0 {
			return FailCheck(strings.Join(replayed, "; "))
		}
		return PassCheck("the entry left in place delivered; after unsubscribe, the limit's end and a renewal, the old entry bound back delivered nothing")
	})
}

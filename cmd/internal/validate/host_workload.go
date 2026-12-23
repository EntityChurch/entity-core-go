package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/content"
	"go.entitychurch.org/entity-core-go/ext/filebundle"
)

const catHostWorkload = "host_workload"

// workloadImage is validate-peer's -workload-image.
var workloadImage string

// SetWorkloadImage records -workload-image for the host_workload rows.
func SetWorkloadImage(ref string) { workloadImage = ref }

// workloadPostures is validate-peer's -workload-posture-identities: named
// identities the target was started granting a host/workload entry other
// than the validator's own (rust's --workload-grant <P>=*, --workload-reach).
// A row reads each one's entry from its own connection grant and drives the
// arm that entry reaches; S-15 lets the validator hand a principal no
// allowance it does not hold, so these arms cannot be configured from here.
var workloadPostures []string

// SetWorkloadPostureIdentities records -workload-posture-identities.
func SetWorkloadPostureIdentities(names []string) { workloadPostures = names }

// wlAllowances is what a host/workload entry's allowances say about kinds
// and reach (Am. 6 §14.1, Am. 12 §20.1).
type wlAllowances struct {
	kinds   []string
	anyKind bool
	reach   string   // "any", "list", or "" for no allowances.reach
	origins []string // reach "list": the origins it holds
}

func wlAllowancesOf(g types.GrantEntry) wlAllowances {
	var raw struct {
		Kinds []string `cbor:"payload_kinds"`
		Reach *struct {
			Connect cbor.RawMessage `cbor:"connect"`
		} `cbor:"reach"`
	}
	var a wlAllowances
	if len(g.Allowances) == 0 || ecf.Decode(g.Allowances, &raw) != nil {
		return a
	}
	a.kinds = raw.Kinds
	for _, k := range raw.Kinds {
		a.anyKind = a.anyKind || k == "*"
	}
	if raw.Reach != nil && len(raw.Reach.Connect) > 0 {
		var word string
		if ecf.Decode(raw.Reach.Connect, &word) == nil && word == "any" {
			a.reach = "any"
		} else if ecf.Decode(raw.Reach.Connect, &a.origins) == nil && len(a.origins) > 0 {
			a.reach = "list"
		}
	}
	return a
}

// workloadEntryOf is c's connection grant's host/workload entry, whatever its
// allowances.
func workloadEntryOf(grants []types.GrantEntry) (types.GrantEntry, bool) {
	for _, g := range grants {
		for _, h := range g.Handlers.Include {
			if h == "host/workload" && len(g.Allowances) > 0 {
				return g, true
			}
		}
	}
	return types.GrantEntry{}, false
}

// host/workload is the WORKLOAD draft (PROPOSAL-SYSTEM-WORKLOAD, DRAFT 1 with
// Amendments 1–15). go holds no supervisor, so these rows score a sibling's:
// rust's, started natively by peer-manager --workload-runner (its runner drives
// the host's podman). Each principal is a fresh identity whose policy entry the
// row writes (pConfigure), so a row's grant is exactly the entry it names, and
// a row about another caller's holdings has two principals.
//
// A refusal row checks the answer AND that nothing was written: an instance
// name is per arm, and the validator lists host/workload/{name}/ under its own
// connection grant.
const (
	wlTypeDescription = "host/workload/description"
	wlTypeStack       = "host/workload/stack"
	wlTypeApply       = "host/workload/apply"
	wlTypeInstance    = "host/workload/instance"
	wlTypeRun         = "host/workload/run"
	wlKindContainer   = "container-stack"
)

const hostWorkloadNotGranted = "the connection grant has no host/workload entry naming container-stack in allowances.payload_kinds; start the target with peer-manager --type rust --workload-runner <repository>@sha256:<hex> --workload-grant <this identity> (ENTITY_RUST_BIN from scripts/rust-native-peer.sh) and run with -identity <this identity>"

// hostWorkloadEntry is the connection grant's host/workload entry naming
// container-stack, verbatim. A principal's entry is configured from it
// (S-15: configure writes no more than the caller presents, and an allowance
// is attenuated only by dropping it), so this is the only payload_kinds value
// a row can hand a principal.
func hostWorkloadEntry(grants []types.GrantEntry) (types.GrantEntry, bool) {
	for _, g := range grants {
		covers := false
		for _, h := range g.Handlers.Include {
			covers = covers || h == "host/workload"
		}
		var a struct {
			Kinds []string `cbor:"payload_kinds"`
		}
		if !covers || len(g.Allowances) == 0 || ecf.Decode(g.Allowances, &a) != nil {
			continue
		}
		for _, k := range a.Kinds {
			if k == wlKindContainer {
				return g, true
			}
		}
	}
	return types.GrantEntry{}, false
}

func hostWorkloadGranted(grants []types.GrantEntry) bool {
	_, ok := hostWorkloadEntry(grants)
	return ok
}

func runHostWorkload(ctx context.Context, client *PeerClient) []CheckResult {
	r := NewCheckRunner(catHostWorkload)
	r.Declare("wl_handler_present", "PROPOSAL-SYSTEM-WORKLOAD-WHAT-A-PEER-HOSTS-A-DESCRIPTION-BY-HASH-AN-INSTANCE-UNDER-A-SUPERVISOR-AND-DEPLOYING-IS-REPLACING-IT §4.1: the supervisor serves host/workload")
	r.Declare("wl_1_an_entry_of_everything_admits_no_kind", "PROPOSAL-SYSTEM-WORKLOAD-WHAT-A-PEER-HOSTS-A-DESCRIPTION-BY-HASH-AN-INSTANCE-UNDER-A-SUPERVISOR-AND-DEPLOYING-IS-REPLACING-IT §4.2, Am. 6 §14.3: a grant {*, /*/*, *} with no allowances is refused apply, 403, and no run is written (WL-1)")
	r.Declare("wl_24_an_entry_admits_the_kinds_it_names", "PROPOSAL-SYSTEM-WORKLOAD-WHAT-A-PEER-HOSTS-A-DESCRIPTION-BY-HASH-AN-INSTANCE-UNDER-A-SUPERVISOR-AND-DEPLOYING-IS-REPLACING-IT Am. 6 §14.1, §14.3: an entry whose allowances.payload_kinds is absent, or names another kind than the description asks, is 403 with no run written; the entry naming the kind admits (WL-24 as replaced); an entry naming [\"*\"] admits, where -workload-posture-identities names one")
	r.Declare("wl_31_a_caller_with_no_write_runs_what_it_supplies", "PROPOSAL-SYSTEM-WORKLOAD-WHAT-A-PEER-HOSTS-A-DESCRIPTION-BY-HASH-AN-INSTANCE-UNDER-A-SUPERVISOR-AND-DEPLOYING-IS-REPLACING-IT Am. 9 §17.1, §17.2: a caller holding only apply over host/workload supplies its description and stack: one run, its record's container_stack the supplied stack's hash (WL-31)")
	r.Declare("wl_32_a_description_not_supplied_is_not_held", "PROPOSAL-SYSTEM-WORKLOAD-WHAT-A-PEER-HOSTS-A-DESCRIPTION-BY-HASH-AN-INSTANCE-UNDER-A-SUPERVISOR-AND-DEPLOYING-IS-REPLACING-IT Am. 9 §17.1, §17.2, ENTITY-CORE-PROTOCOL §6.8: a caller naming, without supplying it, a description the host holds for another caller is 404 entity_not_found, and no run is written (WL-32)")
	r.Declare("wl_3_a_repeated_key_starts_one_run", "PROPOSAL-SYSTEM-WORKLOAD-WHAT-A-PEER-HOSTS-A-DESCRIPTION-BY-HASH-AN-INSTANCE-UNDER-A-SUPERVISOR-AND-DEPLOYING-IS-REPLACING-IT §4.1: a repeated idempotency_key starts nothing and answers what it caused; the same key with other parameters is 400 invalid_params (WL-3)")
	r.Declare("wl_4_two_keys_are_two_runs", "PROPOSAL-SYSTEM-WORKLOAD-WHAT-A-PEER-HOSTS-A-DESCRIPTION-BY-HASH-AN-INSTANCE-UNDER-A-SUPERVISOR-AND-DEPLOYING-IS-REPLACING-IT §4.1: one description applied under two idempotency_keys is two runs, never one answered from the other (WL-4)")
	r.Declare("wl_7_an_input_the_caller_cannot_read_is_refused", "PROPOSAL-SYSTEM-WORKLOAD-WHAT-A-PEER-HOSTS-A-DESCRIPTION-BY-HASH-AN-INSTANCE-UNDER-A-SUPERVISOR-AND-DEPLOYING-IS-REPLACING-IT §4.2, ENTITY-CORE-PROTOCOL §6.8: an input bundle the host holds and the caller cannot get is 403 with no run written; a second caller granted get over the held bundle is admitted (WL-7; two principals)")
	r.Declare("wl_9_an_output_is_its_bundle_name", "PROPOSAL-SYSTEM-WORKLOAD-WHAT-A-PEER-HOSTS-A-DESCRIPTION-BY-HASH-AN-INSTANCE-UNDER-A-SUPERVISOR-AND-DEPLOYING-IS-REPLACING-IT §3.3 (WL-9; the bundle name of APP-CONVENTION-SOFTWARE-TREE §2.2): a one-file output's recorded name is the bundle name of the bytes the run wrote, as this validator derives it itself (FILE-BUNDLE cross-derivation); two runs of two descriptions writing identical bytes name one hash; the same bytes executable name another, the executable entry's name")
	r.Declare("wl_33_reach_is_an_allowance", "PROPOSAL-SYSTEM-WORKLOAD-WHAT-A-PEER-HOSTS-A-DESCRIPTION-BY-HASH-AN-INSTANCE-UNDER-A-SUPERVISOR-AND-DEPLOYING-IS-REPLACING-IT Am. 12 §20.1, §20.2: a description requesting reach under an entry with no allowances.reach is 403 with no run written (WL-33's refusing arm); where -workload-posture-identities names them, an entry allowing reach {connect: \"any\"} admits it, and an entry naming one origin refuses \"any\" and admits that origin (202, or 400 unsupported_mode from a runner that cannot enforce a list)")
	r.Declare("wl_41_a_group_is_never_provenance", "PROPOSAL-SYSTEM-WORKLOAD-WHAT-A-PEER-HOSTS-A-DESCRIPTION-BY-HASH-AN-INSTANCE-UNDER-A-SUPERVISOR-AND-DEPLOYING-IS-REPLACING-IT Am. 16 §24, Am. 15 §23.1: an apply naming the instance provenance/{name} is 400 invalid_params, and no instance and no run is written under host/workload/provenance/ (a group is never a name app/builds/ binds beside its groups, so a grant over app/builds/provenance/* reads no run). Control: the same apply under an ordinary group is admitted (WL-41)")

	peer := string(client.RemotePeerID())
	uri := "entity://" + peer + "/host/workload"
	stamp := strings.ToLower(fmt.Sprintf("%x", time.Now().UnixNano()))[4:]

	r.Run("wl_handler_present", func() CheckOutcome {
		return optionalManifestPresent(ctx, client, r, "system/handler/host/workload", "host/workload")
	})

	// The runner's own image (-workload-image, the reference the target was
	// started with) and the shell its probe runs. The probe's stack cannot be
	// read back: it is stored and bound nowhere, so core §6.8 answers it to no
	// caller.
	probe, probeErr := wlBaseStack(workloadImage)

	// named is the validator's own host/workload entry, verbatim; bare is it
	// with its allowances dropped, the one attenuation of them there is.
	named, _ := hostWorkloadEntry(client.Grants())
	bare := named
	bare.Allowances = nil

	// as is a fresh principal whose policy entry is grants, presenting a
	// capability that holds exactly grants: a connection grant is the floor
	// joined with the entry (core §4.4), so presenting it would put the
	// floor's reads into every row about what a caller can read. Close it
	// with done.
	type principal struct {
		cl       *PeerClient
		cap, sig entity.Entity
		done     func()
	}
	as := func(grants ...types.GrantEntry) (principal, error) {
		kp, pat, err := pIdentity()
		if err != nil {
			return principal{}, err
		}
		if err := pConfigure(ctx, client, pat, grants, nil); err != nil {
			return principal{}, fmt.Errorf("configure the principal's entry: %w", err)
		}
		cl, err := connectAsKeypair(ctx, client.addr, kp)
		if err != nil {
			_ = pConfigure(ctx, client, pat, []types.GrantEntry{}, nil)
			return principal{}, fmt.Errorf("authenticate the principal: %w", err)
		}
		done := func() { cl.Close(); _ = pConfigure(ctx, client, pat, []types.GrantEntry{}, nil) }
		c, sig, err := cl.CreateDispatchCapabilityWithGrants(grants)
		if err != nil {
			done()
			return principal{}, fmt.Errorf("the principal's capability: %w", err)
		}
		return principal{cl, c, sig, done}, nil
	}

	// postures are the -workload-posture-identities, each connected as
	// itself, presenting a capability that holds exactly its connection
	// grant's host/workload entry, with what that entry allows.
	type posture struct {
		name string
		p    principal
		a    wlAllowances
	}
	var postures []posture
	var postureErr error
	for _, id := range workloadPostures {
		kp, err := crypto.LoadIdentity(id)
		if err != nil {
			postureErr = fmt.Errorf("posture identity %q: %w", id, err)
			break
		}
		cl, err := connectAsKeypair(ctx, client.addr, kp)
		if err != nil {
			postureErr = fmt.Errorf("posture identity %q: authenticate: %w", id, err)
			break
		}
		g, ok := workloadEntryOf(cl.Grants())
		if !ok {
			cl.Close()
			postureErr = fmt.Errorf("posture identity %q holds no host/workload entry with allowances: the target was not started granting it one (--workload-grant %s=<KIND>, --workload-reach)", id, id)
			break
		}
		c, sig, err := cl.CreateDispatchCapabilityWithGrants([]types.GrantEntry{g})
		if err != nil {
			cl.Close()
			postureErr = fmt.Errorf("posture identity %q: capability: %w", id, err)
			break
		}
		postures = append(postures, posture{id, principal{cl, c, sig, func() { cl.Close() }}, wlAllowancesOf(g)})
	}
	defer func() {
		for _, x := range postures {
			x.p.done()
		}
	}()
	postureWith := func(ok func(wlAllowances) bool) (posture, bool) {
		for _, x := range postures {
			if ok(x.a) {
				return x, true
			}
		}
		return posture{}, false
	}

	type answer struct {
		status uint
		code   string
		run    string
		err    error
	}
	// apply sends one apply for instance name. supplied entities ride in
	// included (Am. 9 17.1); inputs bind in-mounts by bundle name.
	apply := func(p principal, name, key string, desc entity.Entity, inputs map[string]hash.Hash, supplied ...entity.Entity) answer {
		params := map[string]any{"description": desc.ContentHash, "lifecycle": "job", "idempotency_key": stamp + "-" + key, "timeout_ms": uint64(60_000)}
		if len(inputs) > 0 {
			params["bind"] = map[string]any{"inputs": inputs}
		}
		raw, err := ecf.Encode(params)
		if err != nil {
			return answer{err: err}
		}
		pe, err := entity.NewEntity(wlTypeApply, cbor.RawMessage(raw))
		if err != nil {
			return answer{err: err}
		}
		inc := map[hash.Hash]entity.Entity{}
		for _, e := range supplied {
			inc[e.ContentHash] = e
		}
		env, _, err := p.cl.SendExecuteWithCap(ctx, uri, "apply", pe, &types.ResourceTarget{Targets: []string{"/" + peer + "/host/workload/" + name}}, p.cap, p.sig, inc)
		if err != nil {
			return answer{err: err}
		}
		st, code, resp, err := extractStatusAndCode(env)
		a := answer{status: st, code: code, err: err}
		if err == nil && (st == 200 || st == 202) {
			var applied struct {
				Run string `cbor:"run"`
			}
			if _, derr := decodeResultData(resp, &applied); derr != nil {
				a.err = derr
			}
			a.run = applied.Run
		}
		return a
	}
	// job is a description and its stack: the probe's, with env set so each
	// row's description is its own.
	job := func(env map[string]string, requests map[string]any) (desc, stack entity.Entity, err error) {
		if probeErr != nil {
			return desc, stack, probeErr
		}
		s := map[string]any{}
		for k, v := range probe {
			s[k] = v
		}
		s["env"] = env
		if stack, err = wlEntity(wlTypeStack, s); err != nil {
			return
		}
		d := map[string]any{"payload_kind": wlKindContainer, "payload": stack.ContentHash}
		if requests != nil {
			d["requests"] = requests
		}
		desc, err = wlEntity(wlTypeDescription, d)
		return
	}
	// nothingWritten is "" when no instance and no run is bound under name.
	nothingWritten := func(name string) string {
		if _, _, err := client.TreeGet(ctx, "host/workload/"+name); err == nil {
			return fmt.Sprintf("an instance was bound at host/workload/%s", name)
		}
		if runs := wlRuns(ctx, client, name); len(runs) > 0 {
			return fmt.Sprintf("%d run(s) were bound under host/workload/%s/runs/", len(runs), name)
		}
		return ""
	}
	refusedClean := func(a answer, name, want string) string {
		if a.err != nil || a.status != 403 || a.code != "capability_denied" {
			return fmt.Sprintf("%s answered %d %s (%v), want 403 capability_denied", want, a.status, a.code, a.err)
		}
		if w := nothingWritten(name); w != "" {
			return fmt.Sprintf("%s was refused, but %s", want, w)
		}
		return ""
	}
	admitted := func(a answer, what string) string {
		if a.err != nil || a.status != 202 || a.run == "" {
			return fmt.Sprintf("%s answered %d %s run %q (%v), want 202 naming its run", what, a.status, a.code, a.run, a.err)
		}
		return ""
	}
	name := func(arm string) string { return "wl-" + stamp + "-" + arm }

	r.Run("wl_1_an_entry_of_everything_admits_no_kind", func() CheckOutcome {
		if out, ok := r.Require("wl_handler_present"); !ok {
			return out
		}
		desc, stack, err := job(map[string]string{"WL": "1"}, nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		p, err := as(types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		})
		if err != nil {
			return FailCheck(err.Error())
		}
		defer p.done()
		n := name("1")
		if why := refusedClean(apply(p, n, "1", desc, nil, desc, stack), n, "an apply under {*, /*/*, *} with no allowances"); why != "" {
			return FailCheck(why)
		}
		return PassCheck("{*, /*/*, *} with no allowances was refused apply, and nothing was written")
	})

	r.Run("wl_24_an_entry_admits_the_kinds_it_names", func() CheckOutcome {
		if out, ok := r.Require("wl_handler_present"); !ok {
			return out
		}
		desc, stack, err := job(map[string]string{"WL": "24"}, nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		// "another kind" is the description's: a virtual-machine-stack under
		// the entry naming container-stack. Its stack is never read, since
		// the kind is judged first; a peer that skipped the kind would
		// answer 400 unsupported_mode, not 403.
		vm, err := wlEntity(wlTypeDescription, map[string]any{"payload_kind": "virtual-machine-stack", "payload": stack.ContentHash})
		if err != nil {
			return FailCheck(err.Error())
		}
		for _, arm := range []struct {
			id    string
			grant types.GrantEntry
			desc  entity.Entity
			ok    bool
		}{
			{"absent", bare, desc, false},
			{"other", named, vm, false},
			{"named", named, desc, true},
		} {
			p, err := as(arm.grant)
			if err != nil {
				return FailCheck(err.Error())
			}
			n := name("24-" + arm.id)
			a := apply(p, n, "24-"+arm.id, arm.desc, nil, arm.desc, stack)
			p.done()
			what := fmt.Sprintf("payload_kinds %s", arm.id)
			if !arm.ok {
				if why := refusedClean(a, n, what); why != "" {
					return FailCheck(why)
				}
			} else if why := admitted(a, what); why != "" {
				return FailCheck(why)
			}
		}
		if postureErr != nil {
			return FailCheck(postureErr.Error())
		}
		star, ok := postureWith(func(a wlAllowances) bool { return a.anyKind })
		if !ok {
			return PassCheck("absent and another kind refused with nothing written; the named kind admitted. NOT REACHED: [\"*\"] admits; name an identity the target granted --workload-grant <P>=* in -workload-posture-identities to reach it")
		}
		if why := admitted(apply(star.p, name("24-star"), "24-star", desc, nil, desc, stack), fmt.Sprintf("payload_kinds %v (%s's own entry)", star.a.kinds, star.name)); why != "" {
			return FailCheck(why)
		}
		return PassCheck("absent and another kind refused with nothing written; the named kind admitted; an entry naming [\"*\"] admitted container-stack")
	})

	r.Run("wl_31_a_caller_with_no_write_runs_what_it_supplies", func() CheckOutcome {
		if out, ok := r.Require("wl_handler_present"); !ok {
			return out
		}
		desc, stack, err := job(map[string]string{"WL": "31"}, nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		p, err := as(named)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer p.done()
		n := name("31")
		a := apply(p, n, "31", desc, nil, desc, stack)
		if why := admitted(a, "the supplied apply"); why != "" {
			return FailCheck(why)
		}
		r.Store("wl_held_description", desc)
		runs := wlRuns(ctx, client, n)
		if len(runs) != 1 {
			return FailCheck(fmt.Sprintf("%d runs under host/workload/%s/runs/, want 1", len(runs), n))
		}
		run, err := wlRun(ctx, client, n, a.run)
		if err != nil {
			return FailCheck(err.Error())
		}
		if got := run.Runner["container_stack"]; got != stack.ContentHash {
			return FailCheck(fmt.Sprintf("the run's runner.container_stack is %s, want the supplied stack %s", got, stack.ContentHash))
		}
		return PassCheck("one run, its container_stack the stack the caller supplied")
	})

	r.Run("wl_32_a_description_not_supplied_is_not_held", func() CheckOutcome {
		if out, ok := r.Require("wl_31_a_caller_with_no_write_runs_what_it_supplies"); !ok {
			return out
		}
		// WL-31's admitted apply stored this description (17.1). That the
		// host holds it cannot be read over the wire (core §6.8 answers an
		// unbound hash to no caller); the row's teeth are its mutation, an
		// admission that answers from the store.
		desc := r.Load("wl_held_description").(entity.Entity)
		p, err := as(named)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer p.done()
		n := name("32")
		a := apply(p, n, "32", desc, nil)
		if a.err != nil || a.status != 404 || a.code != "entity_not_found" {
			return FailCheck(fmt.Sprintf("an apply naming a held description it did not supply answered %d %s (%v), want 404 entity_not_found", a.status, a.code, a.err))
		}
		if w := nothingWritten(n); w != "" {
			return FailCheck("refused, but " + w)
		}
		return PassCheck("a description another caller supplied was not held for this one: 404, nothing written")
	})

	r.Run("wl_3_a_repeated_key_starts_one_run", func() CheckOutcome {
		if out, ok := r.Require("wl_handler_present"); !ok {
			return out
		}
		desc, stack, err := job(map[string]string{"WL": "3"}, nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		other, otherStack, err := job(map[string]string{"WL": "3-other"}, nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		p, err := as(named)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer p.done()
		n := name("3")
		first := apply(p, n, "3", desc, nil, desc, stack)
		if why := admitted(first, "the first apply"); why != "" {
			return FailCheck(why)
		}
		again := apply(p, n, "3", desc, nil, desc, stack)
		if again.err != nil || again.status != 200 || again.run != first.run {
			return FailCheck(fmt.Sprintf("the repeated key answered %d %s run %q (%v), want 200 naming run %q", again.status, again.code, again.run, again.err, first.run))
		}
		changed := apply(p, n, "3", other, nil, other, otherStack)
		if changed.err != nil || changed.status != 400 || changed.code != "invalid_params" {
			return FailCheck(fmt.Sprintf("the key with another description answered %d %s (%v), want 400 invalid_params", changed.status, changed.code, changed.err))
		}
		if runs := wlRuns(ctx, client, n); len(runs) != 1 {
			return FailCheck(fmt.Sprintf("%d runs under host/workload/%s/runs/ after three applies of one key, want 1", len(runs), n))
		}
		return PassCheck("one key, one run: the repeat answered it, the changed parameters were refused")
	})

	r.Run("wl_4_two_keys_are_two_runs", func() CheckOutcome {
		if out, ok := r.Require("wl_handler_present"); !ok {
			return out
		}
		desc, stack, err := job(map[string]string{"WL": "4"}, nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		p, err := as(named)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer p.done()
		n := name("4")
		a := apply(p, n, "4a", desc, nil, desc, stack)
		if why := admitted(a, "the apply under key a"); why != "" {
			return FailCheck(why)
		}
		wlWaitEnded(ctx, client, n, a.run, 60*time.Second)
		b := apply(p, n, "4b", desc, nil, desc, stack)
		if why := admitted(b, "the apply under key b"); why != "" {
			return FailCheck(why)
		}
		if a.run == b.run {
			return FailCheck(fmt.Sprintf("two keys were answered with one run %q", a.run))
		}
		if runs := wlRuns(ctx, client, n); len(runs) != 2 {
			return FailCheck(fmt.Sprintf("%d runs under host/workload/%s/runs/, want 2", len(runs), n))
		}
		return PassCheck("two keys, two runs, after the first had ended")
	})

	r.Run("wl_7_an_input_the_caller_cannot_read_is_refused", func() CheckOutcome {
		if out, ok := r.Require("wl_handler_present"); !ok {
			return out
		}
		in, err := wlHoldOneFile(ctx, client, peer, []byte("wl-7 "+stamp+"\n"))
		if err != nil {
			return FailCheck(err.Error())
		}
		probeWithIn := map[string]any{}
		for k, v := range probe {
			probeWithIn[k] = v
		}
		probeWithIn["mounts"] = map[string]any{"src": map[string]any{"dir": "in", "at": "/wl-src"}}
		probeWithIn["env"] = map[string]string{"WL": "7"}
		stack, err := wlEntity(wlTypeStack, probeWithIn)
		if err != nil {
			return FailCheck(err.Error())
		}
		desc, err := wlEntity(wlTypeDescription, map[string]any{"payload_kind": wlKindContainer, "payload": stack.ContentHash})
		if err != nil {
			return FailCheck(err.Error())
		}
		inputs := map[string]hash.Hash{"src": in}
		blind, err := as(named)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer blind.done()
		n := name("7-blind")
		if why := refusedClean(apply(blind, n, "7-blind", desc, inputs, desc, stack), n, "an input the caller cannot get"); why != "" {
			return FailCheck(why)
		}
		reader, err := as(named, types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
			Resources:  types.CapabilityScope{Include: []string{"/" + peer + "/app/file-bundle/held/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		})
		if err != nil {
			return FailCheck(err.Error())
		}
		defer reader.done()
		if why := admitted(apply(reader, name("7-reader"), "7-reader", desc, inputs, desc, stack), "the same apply by a caller granted get over the held bundle"); why != "" {
			return FailCheck(why)
		}
		return PassCheck("the caller who cannot get the held input was refused with nothing written; a caller who can was admitted")
	})

	r.Run("wl_9_an_output_is_its_bundle_name", func() CheckOutcome {
		if out, ok := r.Require("wl_handler_present"); !ok {
			return out
		}
		if probeErr != nil {
			return FailCheck(probeErr.Error())
		}
		data := []byte("wl-9: these bytes, at " + stamp + "\n")
		blob, _, err := content.BuildCanonical(data)
		if err != nil {
			return FailCheck(err.Error())
		}
		derive := func(exec bool) (hash.Hash, error) {
			h, _, err := filebundle.Name(filebundle.Entries{"": filebundle.File(blob.ContentHash, exec)})
			return h, err
		}
		plain, err := derive(false)
		if err != nil {
			return FailCheck("derive the plain name: " + err.Error())
		}
		executable, err := derive(true)
		if err != nil {
			return FailCheck("derive the executable name: " + err.Error())
		}
		// The bytes go through printf %s from env, so the shell adds nothing.
		runOne := func(arm string, exec bool) (hash.Hash, string) {
			st := map[string]any{}
			for k, v := range probe {
				st[k] = v
			}
			script := `printf %s "$WL_BYTES" > /wl-out`
			if exec {
				script += " && chmod 0755 /wl-out"
			}
			st["command"] = []string{"/bin/sh", "-c", script}
			st["env"] = map[string]string{"WL": "9-" + arm, "WL_BYTES": string(data)}
			st["mounts"] = map[string]any{"out": map[string]any{"dir": "out", "at": "/wl-out", "is": "file"}}
			stack, err := wlEntity(wlTypeStack, st)
			if err != nil {
				return hash.Hash{}, err.Error()
			}
			desc, err := wlEntity(wlTypeDescription, map[string]any{"payload_kind": wlKindContainer, "payload": stack.ContentHash})
			if err != nil {
				return hash.Hash{}, err.Error()
			}
			p, err := as(named)
			if err != nil {
				return hash.Hash{}, err.Error()
			}
			defer p.done()
			n := name("9-" + arm)
			a := apply(p, n, "9-"+arm, desc, nil, desc, stack)
			if why := admitted(a, "the WL-9 job "+arm); why != "" {
				return hash.Hash{}, why
			}
			wlWaitEnded(ctx, client, n, a.run, 60*time.Second)
			rec, err := wlRun(ctx, client, n, a.run)
			if err != nil {
				return hash.Hash{}, err.Error()
			}
			if rec.EndedAt == nil || rec.ExitCode == nil || *rec.ExitCode != 0 {
				return hash.Hash{}, fmt.Sprintf("run %s (%s) is %s, ended %v, exit %v: want a run that wrote its output and ended 0", a.run, arm, rec.State, rec.EndedAt != nil, rec.ExitCode)
			}
			h, ok := rec.Outputs["out"]
			if !ok {
				return hash.Hash{}, fmt.Sprintf("run %s (%s) records no output \"out\" (outputs %v)", a.run, arm, rec.Outputs)
			}
			return h, ""
		}
		first, why := runOne("first", false)
		if why != "" {
			return FailCheck(why)
		}
		if first != plain {
			return FailCheck(fmt.Sprintf("the run recorded output %s for %d bytes it wrote, not executable; this validator names those bytes %s (FILE-BUNDLE §2.2, derivation 1): two implementations name one file two ways", first, len(data), plain))
		}
		second, why := runOne("second", false)
		if why != "" {
			return FailCheck(why)
		}
		if second != first {
			return FailCheck(fmt.Sprintf("two runs of two descriptions writing identical bytes recorded %s and %s, want one hash (WL-9)", first, second))
		}
		exec, why := runOne("exec", true)
		if why != "" {
			return FailCheck(why)
		}
		if exec == first {
			return FailCheck(fmt.Sprintf("the same bytes written executable recorded %s, the plain name: the flag is part of the name (WL-9)", exec))
		}
		if exec != executable {
			return FailCheck(fmt.Sprintf("the same bytes written executable recorded %s; this validator names them %s", exec, executable))
		}
		return PassCheck("a one-file output is named as this validator names the same bytes; two runs writing them name one hash; executable, they name the executable entry's hash")
	})

	r.Run("wl_41_a_group_is_never_provenance", func() CheckOutcome {
		if out, ok := r.Require("wl_handler_present"); !ok {
			return out
		}
		desc, stack, err := job(map[string]string{"WL": "41"}, nil)
		if err != nil {
			return FailCheck(err.Error())
		}
		p, err := as(named)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer p.done()
		n := "provenance/" + name("41")
		refused := apply(p, n, "41", desc, nil, desc, stack)
		if refused.err != nil || refused.status != 400 || refused.code != "invalid_params" {
			return FailCheck(fmt.Sprintf("an apply naming the group provenance answered %d %s run %q (%v), want 400 invalid_params: app/builds/ binds provenance beside its groups, so a grant over app/builds/provenance/* would read this group's runs (WORKLOAD §24)", refused.status, refused.code, refused.run, refused.err))
		}
		if w := nothingWritten(n); w != "" {
			return FailCheck("the apply naming the group provenance was refused, but " + w)
		}
		// Control: one segment other than provenance, the same apply.
		g := name("41g") + "/inst"
		if why := admitted(apply(p, g, "41g", desc, nil, desc, stack), "the same apply under an ordinary group"); why != "" {
			return FailCheck("control: " + why + " — the refusal above is not attributable to the name provenance")
		}
		return PassCheck("a group named provenance is 400 invalid_params with nothing written; the same apply under an ordinary group is admitted")
	})

	r.Run("wl_33_reach_is_an_allowance", func() CheckOutcome {
		if out, ok := r.Require("wl_handler_present"); !ok {
			return out
		}
		desc, stack, err := job(map[string]string{"WL": "33"}, map[string]any{"reach": map[string]any{"connect": "any"}})
		if err != nil {
			return FailCheck(err.Error())
		}
		p, err := as(named)
		if err != nil {
			return FailCheck(err.Error())
		}
		defer p.done()
		n := name("33-none")
		if why := refusedClean(apply(p, n, "33-none", desc, nil, desc, stack), n, "reach \"any\" under an entry with no allowances.reach"); why != "" {
			return FailCheck(why)
		}
		if postureErr != nil {
			return FailCheck(postureErr.Error())
		}
		var reached []string
		if x, ok := postureWith(func(a wlAllowances) bool { return a.reach == "any" }); ok {
			if why := admitted(apply(x.p, name("33-any"), "33-any", desc, nil, desc, stack), fmt.Sprintf("reach \"any\" under %s's entry allowing reach {connect: \"any\"}", x.name)); why != "" {
				return FailCheck(why)
			}
			reached = append(reached, "reach any admits any")
		}
		if x, ok := postureWith(func(a wlAllowances) bool { return a.reach == "list" }); ok {
			n := name("33-one-any")
			if why := refusedClean(apply(x.p, n, "33-one-any", desc, nil, desc, stack), n, fmt.Sprintf("reach \"any\" under %s's entry naming only %v", x.name, x.a.origins)); why != "" {
				return FailCheck(why)
			}
			listed, listedStack, err := job(map[string]string{"WL": "33-list"}, map[string]any{"reach": map[string]any{"connect": x.a.origins}})
			if err != nil {
				return FailCheck(err.Error())
			}
			// Admitted by the entry: 202, or 400 unsupported_mode from a
			// runner that cannot enforce a list (§20.1's last bullet).
			// Never 403: the entry holds every origin requested.
			a := apply(x.p, name("33-one-list"), "33-one-list", listed, nil, listed, listedStack)
			if a.err != nil || !(a.status == 202 && a.run != "" || a.status == 400 && a.code == "unsupported_mode") {
				return FailCheck(fmt.Sprintf("reach %v under %s's entry naming exactly those origins answered %d %s run %q (%v), want 202, or 400 unsupported_mode from a runner that cannot enforce a list; never 403: the entry admits it (Am. 12 §20.1)", x.a.origins, x.name, a.status, a.code, a.run, a.err))
			}
			reached = append(reached, fmt.Sprintf("one origin refuses any and admits itself (%d %s)", a.status, a.code))
		}
		if len(reached) < 2 {
			return PassCheck(fmt.Sprintf("reach \"any\" under an entry with no allowances.reach was refused, nothing written; reached %v. NOT REACHED: an arm whose entry no -workload-posture-identities identity holds (reach any, reach one origin), so a peer refusing every reach passes what is not reached", reached))
		}
		return PassCheck(fmt.Sprintf("reach \"any\" under an entry with no allowances.reach was refused, nothing written; %v", reached))
	})

	return r.Results()
}

// wlEntity encodes data as an entity of typ.
func wlEntity(typ string, data any) (entity.Entity, error) {
	raw, err := ecf.Encode(data)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(typ, cbor.RawMessage(raw))
}

// wlBaseStack is a container stack on the image ref names
// (<repository>@sha256:<hex>) that exits 0: a row's stack is it with env set.
func wlBaseStack(ref string) (map[string]any, error) {
	if ref == "" {
		return nil, fmt.Errorf("no -workload-image: name the image the target's --workload-runner names, so a row runs what this runner offers")
	}
	_, digest, ok := strings.Cut(ref, "@")
	if !ok || !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
		return nil, fmt.Errorf("-workload-image %q is not <repository>@sha256:<hex>", ref)
	}
	return map[string]any{
		"environment": map[string]any{"container": map[string]any{"oci": digest}},
		"command":     []string{"/bin/sh", "-c", "exit 0"},
		"mounts":      map[string]any{},
	}, nil
}

// wlRuns lists the run ids bound under host/workload/{name}/runs/.
func wlRuns(ctx context.Context, client *PeerClient, name string) []string {
	prefix := "host/workload/" + name + "/runs/"
	listing, _, err := client.TreeListing(ctx, prefix)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	for p := range listing {
		// A listing names children relative to the prefix; take an absolute
		// key's tail too, so either form counts.
		if i := strings.LastIndex(p, "/runs/"); i >= 0 {
			p = p[i+len("/runs/"):]
		}
		if id, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/"); id != "" {
			seen[id] = true
		}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

type wlRunRecord struct {
	ID       string               `cbor:"id"`
	State    string               `cbor:"state"`
	Runner   map[string]hash.Hash `cbor:"runner"`
	ExitCode *int64               `cbor:"exit_code"`
	EndedAt  *uint64              `cbor:"ended_at"`
	Outputs  map[string]hash.Hash `cbor:"outputs"`
}

func wlRun(ctx context.Context, client *PeerClient, name, id string) (wlRunRecord, error) {
	ent, _, err := client.TreeGet(ctx, "host/workload/"+name+"/runs/"+id)
	if err != nil {
		return wlRunRecord{}, fmt.Errorf("run %s of %s: %w", id, name, err)
	}
	if ent.Type != wlTypeRun {
		return wlRunRecord{}, fmt.Errorf("run %s of %s is a %q, want %s", id, name, ent.Type, wlTypeRun)
	}
	var rec wlRunRecord
	err = ecf.Decode(ent.Data, &rec)
	return rec, err
}

// wlWaitEnded waits for a run to record its end, so the next apply on the
// instance does not race the first.
func wlWaitEnded(ctx context.Context, client *PeerClient, name, id string, within time.Duration) {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if rec, err := wlRun(ctx, client, name, id); err == nil && rec.EndedAt != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// wlHoldOneFile holds a one-file bundle of data the way a host holds one
// (SOFTWARE-TREE section 2.3): its blob stored, its entry bound at
// app/file-bundle/held/entry/{name}. Written under the validator's own grant;
// returns the bundle name.
func wlHoldOneFile(ctx context.Context, client *PeerClient, peer string, data []byte) (hash.Hash, error) {
	blob, chunks, err := content.BuildCanonical(data)
	if err != nil {
		return hash.Hash{}, err
	}
	scratch := "validate/host-workload/" + hex.EncodeToString(blob.ContentHash.Bytes())
	for i, c := range chunks {
		if _, err := client.TreePut(ctx, fmt.Sprintf("%s/chunk-%d", scratch, i), c); err != nil {
			return hash.Hash{}, fmt.Errorf("store the input's chunk: %w", err)
		}
	}
	if _, err := client.TreePut(ctx, scratch+"/blob", blob); err != nil {
		return hash.Hash{}, fmt.Errorf("store the input's blob: %w", err)
	}
	entries := filebundle.Entries{"": filebundle.File(blob.ContentHash, false)}
	name, _, err := filebundle.Name(entries)
	if err != nil {
		return hash.Hash{}, err
	}
	ent, err := entries[""].Entity(filebundle.Floor)
	if err != nil {
		return hash.Hash{}, err
	}
	if _, err := client.TreePut(ctx, "app/file-bundle/held/entry/"+hex.EncodeToString(name.Bytes()), ent); err != nil {
		return hash.Hash{}, fmt.Errorf("hold the input bundle: %w", err)
	}
	return name, nil
}

package validate

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/types"
)

// HOST-FILESYSTEM proposal §15.3's candidate 2: "a subscription on one
// prefix driving tree writes at the other, kept standing as a continuation."
// Built from landed text only, as SUBSCRIPTION §6.3's mirror recipe aimed at
// a root:
//
//   - At B, one standing continuation (no remaining_executions) at an inbox
//     path. Each notification it receives becomes a tree put at B: the entity
//     is the bundled entry (deref_included), expected_hash is the
//     notification's previous_hash (absent on a creation: a CAS-create), and
//     the path is the notification's, with A's peer prefix stripped so it
//     resolves at B (strip_prefix, resource_extract; CONTINUATION §2.2). A
//     deletion carries no hash, so the same put is an unbind (core §3.9).
//   - At A, a subscription on the root's prefix with include_payload,
//     delivered to that inbox under a deliver token B's owner roots.
//
// The bytes do not ride: include_payload bundles the direct entity only
// (SUBSCRIPTION §4.4), which is the entry, never its blob or chunks. So the
// host carries them, as for candidate 1, once B's tree has followed A's.

// dsLinkTTL bounds the link's tokens: long enough for a bulk run, and never
// past a parent's expiry (each mint caps it).
const dsLinkTTL = 2 * time.Hour

// dsLink installs the standing link from A's root to B's and returns its
// steps. Every step is recorded; the first that fails ends the link.
func dsLink(ctx context.Context, a, b *dsSide, prefix string) ([]DiskSyncStep, error) {
	var steps []DiskSyncStep
	step := func(n string, f func() (string, error)) error {
		t0 := time.Now()
		d, err := f()
		steps = append(steps, DiskSyncStep{Name: n, Elapsed: time.Since(t0), Detail: d, Err: err})
		return err
	}
	aID := string(a.c.RemotePeerID())
	bID := string(b.c.RemotePeerID())
	inbox := fmt.Sprintf("system/inbox/disk-sync-link-%d", rand.Intn(1000000))
	root := strings.TrimSuffix(prefix, "/")

	if err := step(b.name+" installs the standing continuation", func() (string, error) {
		cont := types.ContinuationData{
			Target:    "system/tree",
			Operation: "put",
			// The static target is the root: it scopes the dispatch
			// capability (root and root/*) and is the fallback a
			// notification with no path would take, which a put on a
			// directory's entry refuses.
			Resource: &types.ResourceTarget{Targets: []string{root}},
			ResultTransform: &types.ContinuationTransformData{
				Select: map[string]string{
					"entity":        "hash",
					"expected_hash": "previous_hash",
					"path":          "uri",
				},
				TransformOps: []types.ContinuationTransformOpData{
					// A notification's path is A's, in either written form;
					// each strip is a no-op when its form is absent.
					{Op: "strip_prefix", Field: "path", Prefix: "entity://" + aID + "/"},
					{Op: "strip_prefix", Field: "path", Prefix: "/" + aID + "/"},
					{Op: "deref_included", Field: "entity"},
				},
				ResourceExtract: "path",
			},
		}
		// The put's writer is this capability, and B's reverse write admits
		// a blob only for a writer that may `get` it at system/content
		// (§16.1). A link granted `put` alone binds every entry and writes
		// no file: each stays pending for a writer that can never read it.
		read := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"system/content"}},
			Resources:  types.CapabilityScope{Include: []string{"/" + bID + "/system/content/*"}},
			Operations: types.CapabilityScope{Include: []string{"get"}},
		}
		if err := InstallCrossPeerContinuationWith(ctx, b.c, b.c, inbox, cont, []types.GrantEntry{read}); err != nil {
			return "", err
		}
		return "at " + inbox + ", put on the root and get on system/content", nil
	}); err != nil {
		return steps, err
	}

	if err := step(a.name+" subscribes "+b.name+"'s inbox to the root", func() (string, error) {
		deliverURI := "entity://" + bID + "/" + inbox
		dc, err := b.c.DeliveryTokenFor(a.c.RemotePeerIdentityHash(), deliverURI, "receive", dsLinkTTL)
		if err != nil {
			return "", fmt.Errorf("deliver token: %w", err)
		}
		subID, env, _, err := a.c.SubscribeWithPayloadChained(ctx, prefix+"*", deliverURI, "receive",
			dc, []string{"created", "updated", "deleted"}, nil, true)
		if err != nil {
			if st, code, resp, _ := extractStatusAndCode(env); st != 0 {
				return "", fmt.Errorf("%w: %s (%s)", err, code, dsErrorText(resp))
			}
			return "", err
		}
		left := time.Until(time.UnixMilli(int64(dc.ExpiresAt))).Round(time.Second)
		return fmt.Sprintf("subscription %s, deliver token for %s", subID, left), nil
	}); err != nil {
		return steps, err
	}
	return steps, nil
}

// bFollowsA waits until B's bindings under the root are A's, path for path
// and hash for hash: the standing link has carried every change. The entry
// is path-free (§15.3 item 0), so the same file is the same hash at both.
func (r *dsBulkRun) bFollowsA() (string, error) {
	return pollUntil(r.ctx, r.cfg.Wait, func() (string, bool) {
		ab, err := dsRootBindings(r.bulk.ADB, r.cfg.Root)
		if err != nil {
			return err.Error(), false
		}
		bb, err := dsRootBindings(r.bulk.BDB, r.cfg.Root)
		if err != nil {
			return err.Error(), false
		}
		missing, differ, extra := 0, 0, 0
		first := ""
		B := r.b.name
		for p, h := range ab {
			switch g, ok := bb[p]; {
			case !ok:
				missing++
				if first == "" {
					first = "missing at " + B + ": " + p
				}
			case g != h:
				differ++
				if first == "" {
					first = "differs at " + B + ": " + p
				}
			}
		}
		for p := range bb {
			if _, ok := ab[p]; !ok {
				extra++
				if first == "" {
					first = "only at " + B + ": " + p
				}
			}
		}
		if missing+differ+extra == 0 {
			return fmt.Sprintf("%d bindings, the same at both", len(ab)), true
		}
		return fmt.Sprintf("%d missing, %d differ, %d only at %s (%s)", missing, differ, extra, B, first), false
	})
}

// twoWay is candidate 2 kept both ways, as two devices sharing one folder
// would keep it: a second link from B's root to A's. It measures a change
// made at B, where every write A's link makes at A returns to B as a
// notification whose CAS fails, and then one file edited at both ends at
// once. Nothing in candidate 2 merges, so the edit is reported as it ends:
// the same at both, or not. Appended to rep; the first failure ends it.
func (r *dsBulkRun) twoWay(rep *DiskSyncBulkReport) {
	back, err := dsLink(r.ctx, r.b, r.a, r.prefix)
	rep.Link = append(rep.Link, back...)
	if err != nil {
		rep.LinkErr = err
		return
	}
	rb := *r
	rb.a, rb.b = r.b, r.a
	rb.bulk.ADB, rb.bulk.BDB = r.bulk.BDB, r.bulk.ADB
	ph := rb.phase("both ways: a change made at B", func(dir string) (string, []string, error) {
		var touched []string
		for i := 0; i < 20; i++ {
			rel := fmt.Sprintf("back/f%02d.txt", i)
			if err := dsWrite(dir, rel, []byte(fmt.Sprintf("written at B, %d\n", i))); err != nil {
				return "", nil, err
			}
			touched = append(touched, rel)
		}
		return "20 new files at B", touched, nil
	})
	rep.Phases = append(rep.Phases, ph)
	if !ph.OK {
		return
	}
	rep.Phases = append(rep.Phases, r.concurrent())
}

// concurrent edits one file at both ends at once, after a base both hold.
// OK only if both trees and both disks end the same; either way the phase
// says what each end holds.
func (r *dsBulkRun) concurrent() DiskSyncPhase {
	const rel = "both/edit.txt"
	ph := DiskSyncPhase{Name: "both ways: one file edited at both ends at once", From: r.a.name, To: r.b.name}
	step := func(n string, f func() (string, error)) bool {
		t0 := time.Now()
		d, err := f()
		ph.Steps = append(ph.Steps, DiskSyncStep{Name: n, Elapsed: time.Since(t0), Detail: d, Err: err})
		return err == nil
	}
	var err error
	if ph.ABefore, err = r.settled(r.bulk.ADB); err != nil {
		ph.Steps = append(ph.Steps, DiskSyncStep{Name: "count A before", Err: err})
		return ph
	}
	if ph.BBefore, err = r.settled(r.bulk.BDB); err != nil {
		ph.Steps = append(ph.Steps, DiskSyncStep{Name: "count B before", Err: err})
		return ph
	}
	if !step("a base at A, carried to B", func() (string, error) {
		if err := dsWrite(r.a.dir, rel, []byte("base\n")); err != nil {
			return "", err
		}
		if _, err := r.bFollowsAAt(rel); err != nil {
			return "", err
		}
		if _, err := dsCarryBytes(r.ctx, r.a.c, r.b.c, r.prefix+rel); err != nil {
			return "", err
		}
		return pollUntil(r.ctx, r.cfg.Wait, func() (string, bool) {
			got, err := os.ReadFile(filepath.Join(r.b.dir, filepath.FromSlash(rel)))
			return fmt.Sprintf("B's disk holds %q", got), err == nil && string(got) == "base\n"
		})
	}) {
		return ph
	}
	base, err := dsRootBindings(r.bulk.ADB, r.cfg.Root)
	if err != nil {
		ph.Steps = append(ph.Steps, DiskSyncStep{Name: "A's base binding", Err: err})
		return ph
	}
	if !step("each disk edits it at once", func() (string, error) {
		errs := make(chan error, 2)
		for _, side := range []*dsSide{r.a, r.b} {
			go func(sd *dsSide) {
				errs <- dsWrite(sd.dir, rel, []byte("edited at "+sd.name+"\n"))
			}(side)
		}
		for i := 0; i < 2; i++ {
			if err := <-errs; err != nil {
				return "", err
			}
		}
		return "A writes \"edited at A\", B writes \"edited at B\"", nil
	}) {
		return ph
	}
	// Each tree rebinds the path off the base, and both hold still. Then
	// each link has had its chance to land.
	if !step("both trees hold still", func() (string, error) {
		var lastA, lastB string
		since := time.Now()
		return pollUntil(r.ctx, r.cfg.Wait, func() (string, bool) {
			ab, err := dsRootBindings(r.bulk.ADB, r.cfg.Root)
			if err != nil {
				return err.Error(), false
			}
			bb, err := dsRootBindings(r.bulk.BDB, r.cfg.Root)
			if err != nil {
				return err.Error(), false
			}
			if ab[rel] != lastA || bb[rel] != lastB {
				lastA, lastB, since = ab[rel], bb[rel], time.Now()
			}
			moved := ab[rel] != base[rel] && bb[rel] != base[rel]
			return fmt.Sprintf("A binds %.12s, B binds %.12s", ab[rel], bb[rel]), moved && time.Since(since) >= r.bulk.Quiet
		})
	}) {
		return ph
	}
	ab, _ := dsRootBindings(r.bulk.ADB, r.cfg.Root)
	bb, _ := dsRootBindings(r.bulk.BDB, r.cfg.Root)
	sameTree := ab[rel] != "" && ab[rel] == bb[rel]
	step("what each end holds", func() (string, error) {
		ga, _ := os.ReadFile(filepath.Join(r.a.dir, filepath.FromSlash(rel)))
		gb, _ := os.ReadFile(filepath.Join(r.b.dir, filepath.FromSlash(rel)))
		d := fmt.Sprintf("trees %s; A's disk %q, B's disk %q", map[bool]string{true: "bind the same entry", false: "bind different entries"}[sameTree], ga, gb)
		if !sameTree || string(ga) != string(gb) {
			return d, fmt.Errorf("the ends differ and nothing will bring them together: %s", d)
		}
		return d, nil
	})
	if ph.AAft, err = r.settled(r.bulk.ADB); err != nil {
		ph.Steps = append(ph.Steps, DiskSyncStep{Name: "count A after", Err: err})
		return ph
	}
	if ph.BAft, err = r.settled(r.bulk.BDB); err != nil {
		ph.Steps = append(ph.Steps, DiskSyncStep{Name: "count B after", Err: err})
		return ph
	}
	ph.OK = ph.Steps[len(ph.Steps)-1].Err == nil
	return ph
}

// bFollowsAAt waits until A binds rel and B binds it to the same entry.
func (r *dsBulkRun) bFollowsAAt(rel string) (string, error) {
	return pollUntil(r.ctx, r.cfg.Wait, func() (string, bool) {
		ab, err := dsRootBindings(r.bulk.ADB, r.cfg.Root)
		if err != nil {
			return err.Error(), false
		}
		bb, err := dsRootBindings(r.bulk.BDB, r.cfg.Root)
		if err != nil {
			return err.Error(), false
		}
		h := ab[rel]
		return fmt.Sprintf("A binds %.12s, B binds %.12s", h, bb[rel]), h != "" && bb[rel] == h
	})
}

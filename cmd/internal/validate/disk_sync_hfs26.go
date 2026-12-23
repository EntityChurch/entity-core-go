package validate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/hostfilesystem"
)

// HFS-26 on the wire (HOST-FILESYSTEM Am. 14 A14-2): two peers keep a root
// the same by pull, and delivery to the receiver's reverse write is dropped
// for some of a 300-file pull, forced by starting B with a small reverse-write
// buffer (peer-manager --files-event-buffer). Then B's watcher rescans.
//
// A baseline is built first in pulls small enough for that buffer, so every
// file is on both disks; then every file is rewritten at A and B pulls once.
// The run passes when:
//
//   - at least one file was missed (B's disk differs from A's): a run that
//     forced no drop measured nothing, and says so;
//   - each missed file still holds its baseline bytes on B's disk;
//   - after B's watcher rescans, B's bindings equal A's: no binding was
//     replaced by B's older disk bytes;
//   - after A pulls from B, A's bindings are as before: no rollback reached
//     the sender;
//   - a later write of one missed path at A lands on B's disk.
//
// What B records for a missed file is its own (go keeps a pending record
// under its watch path); the count is reported for go and is not judged.

// DiskSyncHFS26 is the HFS-26 mode's shape.
type DiskSyncHFS26 struct {
	ADB, BDB string
	Files    int // zero is 300
	Batch    int // baseline files per pull; zero is 20
	Quiet    time.Duration
}

// DiskSyncHFS26Report is the run.
type DiskSyncHFS26Report struct {
	APeer, BPeer string
	Baseline     []DiskSyncPhase
	Steps        []DiskSyncStep
	Missed       int
	Pending      int // go's pending records at B; -1 when the store keeps none it can read
	PendingAfter int // the same, after the later write landed
	OK           bool
}

// RunDiskSyncHFS26 runs HFS-26 against the two peers of cfg.
func RunDiskSyncHFS26(ctx context.Context, cfg DiskSyncConfig, m DiskSyncHFS26) (*DiskSyncHFS26Report, error) {
	if cfg.Wait == 0 {
		cfg.Wait = 120 * time.Second
	}
	if m.Files == 0 {
		m.Files = 300
	}
	if m.Batch == 0 {
		m.Batch = 20
	}
	if m.Quiet == 0 {
		m.Quiet = 3 * time.Second
	}
	if cfg.Root == "" {
		return nil, errors.New("disk-sync hfs26: no root name")
	}
	for _, db := range []string{m.ADB, m.BDB} {
		if _, err := dsCount(db, cfg.Root); err != nil {
			return nil, fmt.Errorf("disk-sync hfs26: store %q cannot be counted: %w", db, err)
		}
	}
	a, b, closeAll, err := dsSetup(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer closeAll()
	rep := &DiskSyncHFS26Report{APeer: string(a.c.RemotePeerID()), BPeer: string(b.c.RemotePeerID()), Pending: -1, PendingAfter: -1}
	prefix := "host/filesystem/" + cfg.Root + "/"
	r := &dsBulkRun{ctx: ctx, cfg: cfg, bulk: DiskSyncBulk{ADB: m.ADB, BDB: m.BDB, Quiet: m.Quiet}, prefix: prefix, a: a, b: b}

	name := func(i int) string { return fmt.Sprintf("hfs26/d%02d/f%04d.txt", i%10, i) }
	body := func(i, gen int) []byte {
		return []byte(fmt.Sprintf("file %d, generation %d\n%s", i, gen, strings.Repeat("y", 200+i%700)))
	}

	// The baseline, in pulls the forced buffer holds.
	for lo := 0; lo < m.Files; lo += m.Batch {
		hi := min(lo+m.Batch, m.Files)
		ph := r.phase(fmt.Sprintf("baseline %d-%d", lo, hi-1), func(dir string) (string, []string, error) {
			var touched []string
			for i := lo; i < hi; i++ {
				if err := dsWrite(dir, name(i), body(i, 0)); err != nil {
					return "", nil, err
				}
				touched = append(touched, name(i))
			}
			return fmt.Sprintf("%d new files", len(touched)), touched, nil
		})
		rep.Baseline = append(rep.Baseline, ph)
		if !ph.OK {
			return rep, nil // a baseline that did not land: nothing after it measures HFS-26
		}
	}

	step := func(n string, f func() (string, error)) bool {
		t0 := time.Now()
		d, err := f()
		rep.Steps = append(rep.Steps, DiskSyncStep{Name: n, Elapsed: time.Since(t0), Detail: d, Err: err})
		return err == nil
	}
	pull := func(to, from *dsSide) (string, error) {
		resp, err := revCall(ctx, to.c, "pull", types.RevisionPullParamsData{Prefix: prefix, Remote: string(from.c.RemotePeerID()), RemotePrefix: prefix})
		if err != nil {
			return "", err
		}
		mr, err := revMergeResult(resp)
		if err != nil {
			return "", err
		}
		return mr.Status, nil
	}
	bindings := func(db string) (map[string]string, error) { return dsRootBindings(db, cfg.Root) }

	beforeA, err := bindings(m.ADB)
	if err != nil {
		return nil, err
	}
	var touched []string
	if !step("A rewrites every file", func() (string, error) {
		for i := 0; i < m.Files; i++ {
			if err := dsWrite(a.dir, name(i), body(i, 1)); err != nil {
				return "", err
			}
			touched = append(touched, name(i))
		}
		return fmt.Sprintf("%d files, new bytes", len(touched)), nil
	}) || !step("A's tree settles on its disk", func() (string, error) { return r.treeSettles(beforeA, touched) }) ||
		!step("A commits", func() (string, error) { v, err := revCommit(ctx, a.c, prefix); return v.String(), err }) ||
		!step("B pulls from A: one pull of every file", func() (string, error) { return pull(b, a) }) ||
		!step("host carries the bytes", func() (string, error) {
			n, total, err := r.carryDiffering()
			return fmt.Sprintf("%d files, %d bytes", n, total), err
		}) {
		return rep, nil
	}

	var aBindings map[string]string
	if !step("B's tree equals A's, and B's disk settles", func() (string, error) {
		var err error
		if aBindings, err = bindings(m.ADB); err != nil {
			return "", err
		}
		if _, err := pollUntil(ctx, cfg.Wait, func() (string, bool) {
			bb, err := bindings(m.BDB)
			if err != nil {
				return err.Error(), false
			}
			return fmt.Sprintf("%d of %d bindings", len(bb), len(aBindings)), dsSameBindings(dsOnly(aBindings, "hfs26/"), dsOnly(bb, "hfs26/"))
		}); err != nil {
			return "", err
		}
		return dsDiskQuiet(ctx, b.dir, m.Quiet, cfg.Wait)
	}) {
		return rep, nil
	}

	var missed []string
	if !step("some files were missed, each holding its baseline bytes", func() (string, error) {
		var stale []string
		for i := 0; i < m.Files; i++ {
			got, _ := os.ReadFile(filepath.Join(b.dir, filepath.FromSlash(name(i))))
			switch {
			case bytes.Equal(got, body(i, 1)):
			case bytes.Equal(got, body(i, 0)):
				missed = append(missed, name(i))
			default:
				stale = append(stale, name(i))
			}
		}
		rep.Missed = len(missed)
		if len(stale) > 0 {
			return "", fmt.Errorf("%d files on B's disk hold neither the baseline nor A's bytes, e.g. %s", len(stale), stale[0])
		}
		if len(missed) == 0 {
			return "", errors.New("no file was missed: no event was lost, so nothing here measured HFS-26 (start B with a smaller --files-event-buffer)")
		}
		return fmt.Sprintf("%d of %d missed, %d landed", len(missed), m.Files, m.Files-len(missed)), nil
	}) {
		return rep, nil
	}

	if !step("B's watcher rescans (watch start)", func() (string, error) {
		params, err := hostfilesystem.WatchRequestData{Action: "start"}.ToEntity()
		if err != nil {
			return "", err
		}
		uri := fmt.Sprintf("entity://%s/host/filesystem", b.c.RemotePeerID())
		env, _, err := b.c.SendExecute(ctx, uri, "watch", params, &types.ResourceTarget{Targets: []string{"host/filesystem/" + cfg.Root}})
		if err != nil {
			return "", err
		}
		if st, code, _, _ := extractStatusAndCode(env); st != 200 {
			return "", fmt.Errorf("watch start answered %d %s", st, code)
		}
		_, err = r.settled(m.BDB)
		return "restarted and settled", err
	}) || !step("no binding at B replaced by its older disk bytes", func() (string, error) {
		bb, err := bindings(m.BDB)
		if err != nil {
			return "", err
		}
		var rolled []string
		for k, v := range dsOnly(aBindings, "hfs26/") {
			if bb[k] != v {
				rolled = append(rolled, k)
			}
		}
		if len(rolled) > 0 {
			sort.Strings(rolled)
			return "", fmt.Errorf("%d bindings at B differ from A's after the rescan, e.g. %s", len(rolled), rolled[0])
		}
		for _, p := range missed {
			got, _ := os.ReadFile(filepath.Join(b.dir, filepath.FromSlash(p)))
			var i int
			fmt.Sscanf(filepath.Base(p), "f%04d.txt", &i)
			if !bytes.Equal(got, body(i, 0)) {
				return "", fmt.Errorf("%s changed on B's disk after the rescan: written for no writer", p)
			}
		}
		rep.Pending = dsGoPending(m.BDB, cfg.Root)
		return fmt.Sprintf("%d bindings equal A's; %d missed files untouched", len(dsOnly(aBindings, "hfs26/")), len(missed)), nil
	}) || !step("A pulls from B: no rollback reaches the sender", func() (string, error) {
		st, err := pull(a, b)
		if err != nil {
			return "", err
		}
		if _, err := r.settled(m.ADB); err != nil {
			return "", err
		}
		after, err := bindings(m.ADB)
		if err != nil {
			return "", err
		}
		if !dsSameBindings(dsOnly(after, "hfs26/"), dsOnly(aBindings, "hfs26/")) {
			return "", errors.New("A's bindings moved after pulling from B")
		}
		return st + ", A unchanged", nil
	}) {
		return rep, nil
	}

	one := missed[0]
	var oneI int
	fmt.Sscanf(filepath.Base(one), "f%04d.txt", &oneI)
	beforeA, _ = bindings(m.ADB)
	if !step("a later write of one missed path at A", func() (string, error) {
		return one, dsWrite(a.dir, one, body(oneI, 2))
	}) || !step("A's tree settles on its disk", func() (string, error) { return r.treeSettles(beforeA, []string{one}) }) ||
		!step("A commits", func() (string, error) { v, err := revCommit(ctx, a.c, prefix); return v.String(), err }) ||
		!step("B pulls from A", func() (string, error) { return pull(b, a) }) ||
		!step("host carries the bytes", func() (string, error) {
			n, total, err := r.carryDiffering()
			return fmt.Sprintf("%d files, %d bytes", n, total), err
		}) ||
		!step("it lands on B's disk", func() (string, error) {
			return pollUntil(ctx, cfg.Wait, func() (string, bool) {
				got, _ := os.ReadFile(filepath.Join(b.dir, filepath.FromSlash(one)))
				return one, bytes.Equal(got, body(oneI, 2))
			})
		}) {
		return rep, nil
	}
	if _, err := r.settled(m.BDB); err == nil {
		rep.PendingAfter = dsGoPending(m.BDB, cfg.Root)
	}
	rep.OK = true
	return rep, nil
}

// dsOnly is the bindings under one directory of the root.
func dsOnly(m map[string]string, dir string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if strings.HasPrefix(k, dir) {
			out[k] = v
		}
	}
	return out
}

// dsDiskQuiet waits until no file under dir has changed for quiet.
func dsDiskQuiet(ctx context.Context, dir string, quiet, wait time.Duration) (string, error) {
	snap := func() string {
		files, _ := dsFiles(dir)
		var b strings.Builder
		keys := make([]string, 0, len(files))
		for k := range files {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fi, err := os.Stat(filepath.Join(dir, filepath.FromSlash(k)))
			if err == nil {
				fmt.Fprintf(&b, "%s %d %d\n", k, fi.Size(), fi.ModTime().UnixNano())
			}
		}
		return b.String()
	}
	deadline := time.Now().Add(wait)
	last, since := snap(), time.Now()
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
		if cur := snap(); cur != last {
			last, since = cur, time.Now()
			continue
		}
		if time.Since(since) >= quiet {
			return "B's disk quiet", nil
		}
	}
	return "", fmt.Errorf("B's disk did not settle within %s", wait)
}

// dsGoPending counts go's pending records for root in the store at db: its
// own layout, reported and not judged. -1 when the store has none it reads.
func dsGoPending(db, root string) int {
	d, err := dsOpen(db)
	if err != nil {
		return -1
	}
	defer d.Close()
	marker := "system/config/host/filesystem/watch/" + root + "/pending/"
	rows, err := d.Query(`SELECT path FROM locations WHERE instr(path, ?) > 0`, marker)
	if err != nil {
		return -1
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return -1
		}
		// The record's own binding, bare or under its peer's namespace:
		// never another subtree (a history head) that only mentions it.
		lead := p[:strings.Index(p, marker)]
		if lead == "" || (strings.HasPrefix(lead, "/") && strings.Count(lead, "/") == 2 && strings.HasSuffix(lead, "/")) {
			n++
		}
	}
	if rows.Err() != nil {
		return -1
	}
	return n
}

// String is the report.
func (r *DiskSyncHFS26Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "HFS-26: A %s → B %s\n", r.APeer, r.BPeer)
	okBatches := 0
	for _, ph := range r.Baseline {
		if ph.OK {
			okBatches++
			continue
		}
		fmt.Fprintf(&b, "  baseline %s FAILED\n", ph.Name)
		for _, s := range ph.Steps {
			if s.Err != nil {
				fmt.Fprintf(&b, "    %s: %v\n", s.Name, s.Err)
			}
		}
	}
	fmt.Fprintf(&b, "  baseline: %d of %d pulls landed\n", okBatches, len(r.Baseline))
	for _, s := range r.Steps {
		mark := "ok"
		detail := s.Detail
		if s.Err != nil {
			mark, detail = "FAIL", s.Err.Error()
		}
		fmt.Fprintf(&b, "  %-4s %-55s %8s  %s\n", mark, s.Name, s.Elapsed.Round(time.Millisecond), detail)
	}
	fmt.Fprintf(&b, "  missed %d; go pending records at B %d, %d after the later write landed\n", r.Missed, r.Pending, r.PendingAfter)
	if r.OK {
		b.WriteString("HFS-26 PASS\n")
	} else {
		b.WriteString("HFS-26 FAIL\n")
	}
	return b.String()
}

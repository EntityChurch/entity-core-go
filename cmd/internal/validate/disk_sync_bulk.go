package validate

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite" // read a peer's store, read-only, to count what it holds

	"go.entitychurch.org/entity-core-go/core/types"
)

// The bulk mode of disk-sync: HOST-FILESYSTEM proposal §15.3's case for
// candidate 1 (REVISION pull, the host carrying the bytes), measured to its
// terms: hundreds of file changes, files copied in and out, and a .git
// directory inside a root, and for each, the entities written, the time
// taken and what grows. A MEASUREMENT, never a conformance row.
//
// The counts are read from each peer's sqlite store, opened read-only beside
// the running peer: every kernel peer-manager starts with --storage sqlite
// keeps entities(hash, entity_type, data) and locations(path, hash). So the
// numbers are the same question asked of every kernel, and no peer is asked
// to report on itself.
//
// Each phase changes A's disk, waits for A's tree to settle on it, commits
// at A, has B pull, carries the bytes of every file that differs, and waits
// for B's disk to equal A's. Then both stores are let settle and counted.

// DiskSyncBulk is the bulk mode's shape.
type DiskSyncBulk struct {
	ADB, BDB string // each peer's sqlite store
	Files    int    // files copied in; zero is 300
	Rounds   int    // edit rounds after the case, for what grows; zero is 5
	NoGit    bool   // skip the .git phase
	Quiet    time.Duration
	// Candidate is §15.3's: 1 (zero) is REVISION pull, 2 a standing
	// subscription at A driving tree puts at B (disk_sync_link.go).
	Candidate int
	// TwoWay, under candidate 2, adds a second link from B to A after the
	// case, then a change made at B and one file edited at both ends.
	TwoWay bool
}

// DiskSyncStoreCount is what one store holds.
type DiskSyncStoreCount struct {
	Entities    int
	EntityBytes int64
	ByType      map[string]int
	Locations   int
	RootPaths   int   // bindings under the root's prefix
	FileBytes   int64 // the store's files on disk (db + wal), logical size
}

// DiskSyncPhase is one bulk phase.
type DiskSyncPhase struct {
	Name          string
	From, To      string // the sides' names: A and B, or B and A for a change made at B
	Changed       string // what the phase did to A's disk
	Steps         []DiskSyncStep
	OK            bool
	Carried       int // files whose bytes the host carried
	ABefore, AAft DiskSyncStoreCount
	BBefore, BAft DiskSyncStoreCount
}

// DiskSyncBulkReport is every phase, in order.
type DiskSyncBulkReport struct {
	APeer, BPeer string
	Candidate    int
	Link         []DiskSyncStep // candidate 2: installing the standing link
	LinkErr      error
	Phases       []DiskSyncPhase
}

// RunDiskSyncBulk runs the bulk phases against the two peers of cfg.
func RunDiskSyncBulk(ctx context.Context, cfg DiskSyncConfig, bulk DiskSyncBulk) (*DiskSyncBulkReport, error) {
	if cfg.Wait == 0 {
		cfg.Wait = 120 * time.Second
	}
	if bulk.Files == 0 {
		bulk.Files = 300
	}
	if bulk.Rounds == 0 {
		bulk.Rounds = 5
	}
	if bulk.Quiet == 0 {
		bulk.Quiet = 3 * time.Second
	}
	if bulk.Candidate == 0 {
		bulk.Candidate = 1
	}
	if bulk.Candidate != 1 && bulk.Candidate != 2 {
		return nil, fmt.Errorf("disk-sync bulk: candidate %d is not built (1 is pull, 2 a standing subscription)", bulk.Candidate)
	}
	if bulk.TwoWay && bulk.Candidate != 2 {
		return nil, errors.New("disk-sync bulk: two-way is candidate 2's (candidate 1's concurrent leg is the plain mode's)")
	}
	if cfg.Root == "" {
		return nil, errors.New("disk-sync bulk: no root name")
	}
	for _, db := range []string{bulk.ADB, bulk.BDB} {
		// A count that cannot be taken is never a zero: refuse to start.
		if _, err := dsCount(db, cfg.Root); err != nil {
			return nil, fmt.Errorf("disk-sync bulk: store %q cannot be counted: %w", db, err)
		}
	}
	cfg.OneHolder = bulk.Candidate == 2
	a, b, closeAll, err := dsSetup(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer closeAll()
	rep := &DiskSyncBulkReport{APeer: string(a.c.RemotePeerID()), BPeer: string(b.c.RemotePeerID()), Candidate: bulk.Candidate}
	prefix := "host/filesystem/" + cfg.Root + "/"
	r := &dsBulkRun{ctx: ctx, cfg: cfg, bulk: bulk, prefix: prefix, a: a, b: b}
	if bulk.Candidate == 2 {
		// A link that cannot be installed measures nothing: no phase runs.
		if rep.Link, rep.LinkErr = dsLink(ctx, a, b, prefix); rep.LinkErr != nil {
			return rep, nil
		}
	}

	n := bulk.Files
	body := func(i, gen int) []byte {
		return []byte(fmt.Sprintf("file %d, generation %d\n%s", i, gen, strings.Repeat("x", 200+i%700)))
	}
	name := func(i int) string { return fmt.Sprintf("bulk/d%02d/f%04d.txt", i%10, i) }

	rep.Phases = append(rep.Phases, r.phase("copy in", func(dir string) (string, []string, error) {
		var touched []string
		for i := 0; i < n; i++ {
			if err := dsWrite(dir, name(i), body(i, 0)); err != nil {
				return "", nil, err
			}
			touched = append(touched, name(i))
		}
		return fmt.Sprintf("%d new files in 10 directories", n), touched, nil
	}))
	rep.Phases = append(rep.Phases, r.phase("edit a third", func(dir string) (string, []string, error) {
		var touched []string
		for i := 0; i < n; i += 3 {
			if err := dsWrite(dir, name(i), body(i, 1)); err != nil {
				return "", nil, err
			}
			touched = append(touched, name(i))
		}
		return fmt.Sprintf("%d files rewritten with new bytes", len(touched)), touched, nil
	}))
	rep.Phases = append(rep.Phases, r.phase("touch a third, bytes unchanged", func(dir string) (string, []string, error) {
		c := 0
		for i := 1; i < n; i += 3 {
			b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name(i))))
			if err != nil {
				return "", nil, err
			}
			if err := dsWrite(dir, name(i), b); err != nil {
				return "", nil, err
			}
			c++
		}
		return fmt.Sprintf("%d files rewritten with the same bytes (only the disk's time moves)", c), nil, nil
	}))
	rep.Phases = append(rep.Phases, r.phase("copy out a directory", func(dir string) (string, []string, error) {
		out := filepath.Join(filepath.Dir(dir), filepath.Base(dir)+"-out")
		if err := os.MkdirAll(out, 0o755); err != nil {
			return "", nil, err
		}
		if err := os.Rename(filepath.Join(dir, "bulk", "d09"), filepath.Join(out, "d09")); err != nil {
			return "", nil, err
		}
		return "bulk/d09 moved out of the root", nil, nil
	}))
	if !bulk.NoGit {
		if _, err := exec.LookPath("git"); err != nil {
			return nil, errors.New("disk-sync bulk: the .git phase needs git on the host (-no-git skips it)")
		}
		rep.Phases = append(rep.Phases, r.phase("a git repository inside the root", func(dir string) (string, []string, error) {
			repo := filepath.Join(dir, "repo")
			if err := dsGit(repo, "init", "-q"); err != nil {
				return "", nil, err
			}
			for c := 0; c < 3; c++ {
				for i := 0; i < 20; i++ {
					if err := dsWrite(repo, fmt.Sprintf("src/m%02d.go", i), []byte(fmt.Sprintf("package m\n\n// commit %d\nconst N%d = %d\n", c, i, c*100+i))); err != nil {
						return "", nil, err
					}
				}
				if err := dsGit(repo, "add", "-A"); err != nil {
					return "", nil, err
				}
				if err := dsGit(repo, "commit", "-q", "-m", fmt.Sprintf("commit %d", c)); err != nil {
					return "", nil, err
				}
			}
			files, _ := dsFiles(filepath.Join(repo, ".git"))
			return fmt.Sprintf("git init, 20 files, 3 commits: %d files under .git", len(files)), nil, nil
		}))
	}
	for k := 0; k < bulk.Rounds; k++ {
		gen := 2 + k
		rep.Phases = append(rep.Phases, r.phase(fmt.Sprintf("edit round %d of %d", k+1, bulk.Rounds), func(dir string) (string, []string, error) {
			var touched []string
			for i := 0; i < n && len(touched) < 50; i += 5 { // i%10 is 0 or 5: never d09, which is out of the root
				if err := dsWrite(dir, name(i), body(i, gen)); err != nil {
					return "", nil, err
				}
				touched = append(touched, name(i))
			}
			return fmt.Sprintf("%d files rewritten with new bytes", len(touched)), touched, nil
		}))
	}
	if bulk.TwoWay {
		r.twoWay(rep)
	}
	return rep, nil
}

type dsBulkRun struct {
	ctx    context.Context
	cfg    DiskSyncConfig
	bulk   DiskSyncBulk
	prefix string
	a, b   *dsSide
}

// phase runs one bulk phase from A to B. A phase that fails records where,
// and the next starts from the disks as this one left them.
func (r *dsBulkRun) phase(name string, change func(dir string) (string, []string, error)) DiskSyncPhase {
	A, B := r.a.name, r.b.name
	ph := DiskSyncPhase{Name: name, From: A, To: B}
	step := func(n string, f func() (string, error)) bool {
		t0 := time.Now()
		d, err := f()
		ph.Steps = append(ph.Steps, DiskSyncStep{Name: n, Elapsed: time.Since(t0), Detail: d, Err: err})
		return err == nil
	}
	var err error
	if ph.ABefore, err = r.settled(r.bulk.ADB); err != nil {
		ph.Steps = append(ph.Steps, DiskSyncStep{Name: "count " + A + " before", Err: err})
		return ph
	}
	if ph.BBefore, err = r.settled(r.bulk.BDB); err != nil {
		ph.Steps = append(ph.Steps, DiskSyncStep{Name: "count " + B + " before", Err: err})
		return ph
	}
	beforeA, err := dsRootBindings(r.bulk.ADB, r.cfg.Root)
	if err != nil {
		ph.Steps = append(ph.Steps, DiskSyncStep{Name: A + "'s bindings before", Err: err})
		return ph
	}
	var touched []string
	if !step("change "+A+"'s disk", func() (string, error) {
		d, t, err := change(r.a.dir)
		ph.Changed, touched = d, t
		return d, err
	}) {
		return ph
	}
	if !step(A+"'s tree settles on its disk", func() (string, error) { return r.treeSettles(beforeA, touched) }) {
		return ph
	}
	if r.bulk.Candidate == 2 {
		if !step(B+"'s tree follows "+A+"'s (the standing link)", r.bFollowsA) {
			return ph
		}
	} else if !step(A+" commits", func() (string, error) {
		v, err := revCommit(r.ctx, r.a.c, r.prefix)
		return v.String(), err
	}) {
		return ph
	} else if !step(B+" pulls from "+A, func() (string, error) {
		resp, err := revCall(r.ctx, r.b.c, "pull", types.RevisionPullParamsData{Prefix: r.prefix, Remote: string(r.a.c.RemotePeerID()), RemotePrefix: r.prefix})
		if err != nil {
			return "", err
		}
		mr, err := revMergeResult(resp)
		if err != nil {
			return "", err
		}
		d := mr.Status
		if len(mr.Conflicts) > 0 {
			d += fmt.Sprintf(" conflicts=%d", len(mr.Conflicts))
		}
		return d, nil
	}) {
		return ph
	}
	if !step("host carries the bytes", func() (string, error) {
		n, bytesN, err := r.carryDiffering()
		ph.Carried = n
		return fmt.Sprintf("%d files, %d bytes", n, bytesN), err
	}) {
		return ph
	}
	if !step(B+"'s disk equals "+A+"'s", func() (string, error) {
		return pollUntil(r.ctx, r.cfg.Wait, func() (string, bool) {
			d, same := dsSameTree(r.a.dir, r.b.dir)
			return d, same
		})
	}) {
		return ph
	}
	if ph.AAft, err = r.settled(r.bulk.ADB); err != nil {
		ph.Steps = append(ph.Steps, DiskSyncStep{Name: "count " + A + " after", Err: err})
		return ph
	}
	if ph.BAft, err = r.settled(r.bulk.BDB); err != nil {
		ph.Steps = append(ph.Steps, DiskSyncStep{Name: "count " + B + " after", Err: err})
		return ph
	}
	ph.OK = true
	return ph
}

// settled counts a store once its bindings under the root have not moved for
// the quiet period: a watcher's flush and a reverse write's rebind land
// before the count, never after it.
func (r *dsBulkRun) settled(db string) (DiskSyncStoreCount, error) {
	deadline := time.Now().Add(r.cfg.Wait)
	last, err := dsRootBindings(db, r.cfg.Root)
	if err != nil {
		return DiskSyncStoreCount{}, err
	}
	since := time.Now()
	for time.Now().Before(deadline) {
		time.Sleep(250 * time.Millisecond)
		cur, err := dsRootBindings(db, r.cfg.Root)
		if err != nil {
			return DiskSyncStoreCount{}, err
		}
		if !dsSameBindings(cur, last) {
			last, since = cur, time.Now()
			continue
		}
		if time.Since(since) >= r.bulk.Quiet {
			return dsCount(db, r.cfg.Root)
		}
	}
	return DiskSyncStoreCount{}, fmt.Errorf("%s did not settle within %s", db, r.cfg.Wait)
}

// treeSettles waits until A's tree names every file on A's disk, every path
// the phase wrote new bytes at is bound to something new, nothing bound under
// the root is absent from the disk, and the bindings have held still for the
// quiet period.
func (r *dsBulkRun) treeSettles(before map[string]string, touched []string) (string, error) {
	deadline := time.Now().Add(r.cfg.Wait)
	var last map[string]string
	since := time.Now()
	why := ""
	for time.Now().Before(deadline) {
		time.Sleep(250 * time.Millisecond)
		cur, err := dsRootBindings(r.bulk.ADB, r.cfg.Root)
		if err != nil {
			return "", err
		}
		if last == nil || !dsSameBindings(cur, last) {
			last, since = cur, time.Now()
		}
		files, dirs := dsFiles(r.a.dir)
		why = ""
		for f := range files {
			if _, ok := cur[f]; !ok {
				why = "unbound: " + f
				break
			}
		}
		for p := range cur {
			if why != "" {
				break
			}
			if _, ok := files[p]; !ok && !dirs[p] {
				why = "bound but not on the disk: " + p
			}
		}
		for _, t := range touched {
			if why != "" {
				break
			}
			if cur[t] == before[t] {
				why = "not yet rebound: " + t
			}
		}
		if why == "" && time.Since(since) >= r.bulk.Quiet {
			return fmt.Sprintf("%d bindings under the root", len(cur)), nil
		}
	}
	return "", fmt.Errorf("A's tree did not settle within %s (%s)", r.cfg.Wait, why)
}

// carryDiffering carries, for every file on A's disk that B's disk does not
// hold byte for byte, the blob and chunks B's entry names (dsCarryBytes).
func (r *dsBulkRun) carryDiffering() (int, int64, error) {
	files, _ := dsFiles(r.a.dir)
	var paths []string
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	n, total := 0, int64(0)
	for _, p := range paths {
		want, err := os.ReadFile(filepath.Join(r.a.dir, filepath.FromSlash(p)))
		if err != nil {
			return n, total, err
		}
		if got, err := os.ReadFile(filepath.Join(r.b.dir, filepath.FromSlash(p))); err == nil && bytes.Equal(got, want) {
			continue
		}
		if _, err := dsCarryBytes(r.ctx, r.a.c, r.b.c, r.prefix+p); err != nil {
			return n, total, fmt.Errorf("%s: %w", p, err)
		}
		n++
		total += int64(len(want))
	}
	return n, total, nil
}

// dsReserved reports whether a slash-separated path beneath a root is a
// root's own state: a .entity/host-filesystem at any depth (A13-1), or a
// kernel's older name at the top (go's .entity-trash and .host-filesystem,
// rust's .host-filesystem-trash).
func dsReserved(rel string) bool {
	segs := strings.Split(rel, "/")
	if segs[0] == ".entity-trash" || strings.HasPrefix(segs[0], ".host-filesystem") {
		return true
	}
	for i := 1; i < len(segs); i++ {
		if segs[i] == "host-filesystem" && segs[i-1] == ".entity" {
			return true
		}
	}
	return false
}

// dsFiles walks a root's directory: its files (path → size) and its
// directories, slash-separated, the reserved directory left out.
func dsFiles(dir string) (map[string]int64, map[string]bool) {
	files, dirs := map[string]int64{}, map[string]bool{}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if dsReserved(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			dirs[rel] = true
			return nil
		}
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
			files[rel] = info.Size()
		}
		return nil
	})
	// A .entity that holds nothing but the reserved directory is that
	// directory's parent, made by the peer that moved a file to recovery: one
	// side's own state, not a directory the two disks must share.
	for d := range dirs {
		if path.Base(d) != ".entity" {
			continue
		}
		holds := false
		for k := range files {
			holds = holds || strings.HasPrefix(k, d+"/")
		}
		for k := range dirs {
			holds = holds || strings.HasPrefix(k, d+"/")
		}
		if !holds {
			delete(dirs, d)
		}
	}
	return files, dirs
}

// dsSameTree reports whether two roots hold the same files, byte for byte,
// and the same directories, empty ones included.
func dsSameTree(a, b string) (string, bool) {
	fa, da := dsFiles(a)
	fb, db := dsFiles(b)
	for p := range da {
		if !db[p] {
			return "a directory A holds is not at B: " + p, false
		}
	}
	for p := range db {
		if !da[p] {
			return "B holds a directory A does not: " + p, false
		}
	}
	for p := range fa {
		if _, ok := fb[p]; !ok {
			return fmt.Sprintf("%d of %d files at B; missing %s", len(fb), len(fa), p), false
		}
	}
	for p := range fb {
		if _, ok := fa[p]; !ok {
			return "B holds what A does not: " + p, false
		}
	}
	for p := range fa {
		x, _ := os.ReadFile(filepath.Join(a, filepath.FromSlash(p)))
		y, _ := os.ReadFile(filepath.Join(b, filepath.FromSlash(p)))
		if !bytes.Equal(x, y) {
			return "bytes differ: " + p, false
		}
	}
	return fmt.Sprintf("%d files, identical", len(fa)), true
}

func dsWrite(dir, rel string, body []byte) error {
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, body, 0o644)
}

// dsGit runs git in repo with no user or system configuration, so no hook,
// signing or template on this host changes what lands on the disk.
func dsGit(repo string, args ...string) error {
	if err := os.MkdirAll(repo, 0o755); err != nil {
		return err
	}
	cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=disk-sync", "-c", "user.email=disk-sync@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=master"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return nil
}

// dsOpen opens a peer's store read-only. The peer keeps writing it.
func dsOpen(db string) (*sql.DB, error) {
	if _, err := os.Stat(db); err != nil {
		return nil, err
	}
	return sql.Open("sqlite", "file:"+db+"?mode=ro&_pragma=busy_timeout(5000)")
}

// dsRootBindings is every binding under host/filesystem/{root}/, by the path
// below the root, to its hash in hex. A path is read peer-relative or
// peer-qualified, whichever the kernel stores.
func dsRootBindings(db, root string) (map[string]string, error) {
	d, err := dsOpen(db)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	marker := "host/filesystem/" + root + "/"
	rows, err := d.Query(`SELECT path, hex(hash) FROM locations WHERE instr(path, ?) > 0`, marker)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var p, h string
		if err := rows.Scan(&p, &h); err != nil {
			return nil, err
		}
		i := strings.Index(p, marker)
		lead := p[:i]
		if lead != "" && !(strings.HasPrefix(lead, "/") && strings.Count(lead, "/") == 2 && strings.HasSuffix(lead, "/")) {
			continue // another subtree that only mentions the root
		}
		out[p[i+len(marker):]] = h
	}
	return out, rows.Err()
}

func dsSameBindings(x, y map[string]string) bool {
	if len(x) != len(y) {
		return false
	}
	for k, v := range x {
		if y[k] != v {
			return false
		}
	}
	return true
}

// dsCount is what a store holds now.
func dsCount(db, root string) (DiskSyncStoreCount, error) {
	var c DiskSyncStoreCount
	d, err := dsOpen(db)
	if err != nil {
		return c, err
	}
	defer d.Close()
	rows, err := d.Query(`SELECT entity_type, count(*), coalesce(sum(length(data)), 0) FROM entities GROUP BY entity_type`)
	if err != nil {
		return c, err
	}
	c.ByType = map[string]int{}
	for rows.Next() {
		var t string
		var n int
		var b int64
		if err := rows.Scan(&t, &n, &b); err != nil {
			rows.Close()
			return c, err
		}
		c.ByType[t] = n
		c.Entities += n
		c.EntityBytes += b
	}
	rows.Close()
	if err := d.QueryRow(`SELECT count(*) FROM locations`).Scan(&c.Locations); err != nil {
		return c, err
	}
	rb, err := dsRootBindings(db, root)
	if err != nil {
		return c, err
	}
	c.RootPaths = len(rb)
	for _, f := range []string{db, db + "-wal"} {
		if st, err := os.Stat(f); err == nil {
			c.FileBytes += st.Size()
		}
	}
	return c, nil
}

// String is the report: each phase's steps, then what each store gained.
func (r *DiskSyncBulkReport) String() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "A %s\nB %s\ncandidate %d\n", r.APeer, r.BPeer, r.Candidate)
	if len(r.Link) > 0 {
		sb.WriteString("\nlink\n")
		for _, s := range r.Link {
			d := s.Detail
			if s.Err != nil {
				d = "ERROR " + s.Err.Error()
			}
			fmt.Fprintf(&sb, "      %7.2fs  %-30s %s\n", s.Elapsed.Seconds(), s.Name, d)
		}
	}
	for _, ph := range r.Phases {
		mark := "ok  "
		if !ph.OK {
			mark = "FAIL"
		}
		fmt.Fprintf(&sb, "\n%s %s — %s\n", mark, ph.Name, ph.Changed)
		for _, s := range ph.Steps {
			d := s.Detail
			if s.Err != nil {
				d = "ERROR " + s.Err.Error()
			}
			fmt.Fprintf(&sb, "      %7.2fs  %-30s %s\n", s.Elapsed.Seconds(), s.Name, d)
		}
		if ph.OK {
			for _, side := range []struct {
				n       string
				bef, af DiskSyncStoreCount
			}{{ph.From, ph.ABefore, ph.AAft}, {ph.To, ph.BBefore, ph.BAft}} {
				fmt.Fprintf(&sb, "      %s: +%d entities (+%d bytes), +%d bindings, store files %+d bytes; now %d entities, %d bindings under the root%s\n",
					side.n, side.af.Entities-side.bef.Entities, side.af.EntityBytes-side.bef.EntityBytes,
					side.af.Locations-side.bef.Locations, side.af.FileBytes-side.bef.FileBytes,
					side.af.Entities, side.af.RootPaths, dsTypeDelta(side.bef.ByType, side.af.ByType))
			}
		}
	}
	return sb.String()
}

// dsTypeDelta names the entity types a phase added, most first.
func dsTypeDelta(bef, af map[string]int) string {
	type td struct {
		t string
		n int
	}
	var ds []td
	for t, n := range af {
		if d := n - bef[t]; d != 0 {
			ds = append(ds, td{t, d})
		}
	}
	if len(ds) == 0 {
		return ""
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i].n > ds[j].n || (ds[i].n == ds[j].n && ds[i].t < ds[j].t) })
	var parts []string
	for _, d := range ds {
		parts = append(parts, fmt.Sprintf("%s %+d", d.t, d.n))
	}
	return "\n         by type: " + strings.Join(parts, ", ")
}

// AllOK reports whether every phase reached B's disk. A run with no phase,
// as when candidate 2's link could not be installed, is not OK.
func (r *DiskSyncBulkReport) AllOK() bool {
	if r.LinkErr != nil || len(r.Phases) == 0 {
		return false
	}
	for _, ph := range r.Phases {
		if !ph.OK {
			return false
		}
	}
	return len(r.Phases) > 0
}

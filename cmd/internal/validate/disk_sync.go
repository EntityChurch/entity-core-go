package validate

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/hostfilesystem"
)

// Disk-to-disk folder sync between two live peers, each serving a real
// directory as a host/filesystem root of the same name. A MEASUREMENT, not a
// conformance row: how a disk root is kept the same as another peer's is
// open (HOST-FILESYSTEM proposal §15.3, FILES A19-2), so nothing here is
// scored against the spec. It drives §15.3's first candidate, REVISION
// `pull` with `remote_prefix`, and records what reaches the other disk and
// how long each step took.
//
// Each leg: a change made on one disk (never through the tree), waited for
// in that peer's tree (its watcher), committed there, pulled by the other
// peer, and waited for on the other disk (its reverse write).

// DiskSyncPeer is one side: its address and the host path of its root.
type DiskSyncPeer struct {
	Addr string
	Dir  string
}

// DiskSyncConfig names the two sides and the shared root.
type DiskSyncConfig struct {
	A, B     DiskSyncPeer
	Root     string        // root name, the same at both: host/filesystem/{Root}/
	Identity string        // named identity, "" for a fresh one
	Wait     time.Duration // per wait; zero is 30 s
	Large    int           // bytes of the large-file leg; zero is 4 MiB
	NoWatch  bool          // do not start the watchers (a root left as its peer started it)
	// OneHolder connects to both peers as one fresh identity, the person
	// who holds both: candidate 2's subscriber at A must be in the chain
	// of the deliver token B's side mints (SUBSCRIPTION §1.2).
	OneHolder bool
}

// DiskSyncStep is one timed step of a leg.
type DiskSyncStep struct {
	Name    string
	Elapsed time.Duration
	Detail  string
	Err     error
}

// DiskSyncLeg is one change carried from one disk to the other.
type DiskSyncLeg struct {
	Name  string
	From  string // "A" or "B"
	Steps []DiskSyncStep
	OK    bool
	Note  string
}

// DiskSyncReport is every leg, in order, and the two peers' ids.
type DiskSyncReport struct {
	APeer, BPeer string
	Legs         []DiskSyncLeg
}

type dsSide struct {
	name string
	c    *PeerClient
	dir  string
}

// RunDiskSync connects to both peers, makes each reachable from the other,
// and runs the legs. A leg that fails does not stop the next: each starts
// from the disks as the last one left them, and says so.
func RunDiskSync(ctx context.Context, cfg DiskSyncConfig) (*DiskSyncReport, error) {
	if cfg.Wait == 0 {
		cfg.Wait = 30 * time.Second
	}
	if cfg.Large == 0 {
		cfg.Large = 4 << 20
	}
	if cfg.Root == "" {
		return nil, errors.New("disk-sync: no root name")
	}
	for _, p := range []DiskSyncPeer{cfg.A, cfg.B} {
		if p.Addr == "" || p.Dir == "" {
			return nil, errors.New("disk-sync: each side needs an address and a directory")
		}
		if st, err := os.Stat(p.Dir); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("disk-sync: %s is not a directory this host can read: %v", p.Dir, err)
		}
	}
	a, b, closeAll, err := dsSetup(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer closeAll()
	ca, cb := a.c, b.c
	rep := &DiskSyncReport{APeer: string(ca.RemotePeerID()), BPeer: string(cb.RemotePeerID())}
	prefix := "host/filesystem/" + cfg.Root + "/"
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())

	large := make([]byte, cfg.Large)
	if _, err := rand.Read(large); err != nil {
		return nil, err
	}

	type change func(dir string) error
	write := func(rel string, body []byte) change {
		return func(dir string) error {
			p := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return err
			}
			return os.WriteFile(p, body, 0o644)
		}
	}
	legs := []struct {
		name     string
		from, to *dsSide
		rel      string
		body     []byte // nil: the leg deletes rel
		make     change
	}{
		{"a new file", a, b, "hello-" + stamp + ".txt", []byte("hello from A\n"), nil},
		{"an edit at the other end", b, a, "hello-" + stamp + ".txt", []byte("edited at B\n"), nil},
		{"a new file two directories down", a, b, "sub-" + stamp + "/deep/n.txt", []byte("nested\n"), nil},
		{fmt.Sprintf("a %d-byte file", cfg.Large), a, b, "large-" + stamp + ".bin", large, nil},
		{"a new file the other way", b, a, "from-b-" + stamp + ".txt", []byte("hello from B\n"), nil},
		{"a deletion", a, b, "hello-" + stamp + ".txt", nil, nil},
	}
	for _, l := range legs {
		mk := l.make
		if mk == nil {
			if l.body != nil {
				mk = write(l.rel, l.body)
			} else {
				rel := l.rel
				mk = func(dir string) error { return os.Remove(filepath.Join(dir, filepath.FromSlash(rel))) }
			}
		}
		rep.Legs = append(rep.Legs, runDiskSyncLeg(ctx, cfg.Wait, prefix, l.name, l.from, l.to, l.rel, l.body, mk))
	}
	rep.Legs = append(rep.Legs, runDiskSyncConcurrent(ctx, cfg.Wait, prefix, a, b, "both-"+stamp+".txt"))
	return rep, nil
}

// dsSetup connects to both peers, makes each reachable from the other, and
// starts both roots' watchers unless cfg.NoWatch. closeAll closes both.
func dsSetup(ctx context.Context, cfg DiskSyncConfig) (*dsSide, *dsSide, func(), error) {
	var holder crypto.Keypair
	if cfg.OneHolder && cfg.Identity == "" {
		kp, err := crypto.Generate()
		if err != nil {
			return nil, nil, nil, err
		}
		holder = kp
	}
	dial := func(addr string) (*PeerClient, error) {
		var c *PeerClient
		var err error
		if cfg.Identity != "" {
			c, err = NewPeerClientWithIdentity(addr, cfg.Identity)
		} else if cfg.OneHolder {
			c, err = NewPeerClientWithKeypair(addr, holder)
		} else {
			c, err = NewPeerClient(addr)
		}
		if err != nil {
			return nil, err
		}
		if err := c.Connect(ctx); err != nil {
			return nil, fmt.Errorf("dial: %w", err)
		}
		for _, ch := range c.PerformHandshake(ctx) {
			if ch.Severity == Fail {
				c.Close()
				return nil, fmt.Errorf("handshake %s: %s", ch.Name, ch.Message)
			}
		}
		return c, nil
	}
	ca, err := dial(cfg.A.Addr)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("connect A: %w", err)
	}
	cb, err := dial(cfg.B.Addr)
	if err != nil {
		ca.Close()
		return nil, nil, nil, fmt.Errorf("connect B: %w", err)
	}
	closeAll := func() { ca.Close(); cb.Close() }
	if err := publishTransportProfile(ctx, cb, ca); err != nil {
		closeAll()
		return nil, nil, nil, fmt.Errorf("B learns A's address: %w", err)
	}
	if err := publishTransportProfile(ctx, ca, cb); err != nil {
		closeAll()
		return nil, nil, nil, fmt.Errorf("A learns B's address: %w", err)
	}

	// §4.5: a root's watcher is started through watch; starting one for a
	// root configured at startup is the implementation's choice (§6, "MAY
	// ... resume"), and go does while rust does not. Asked at both, so the
	// legs measure the same thing everywhere.
	for _, c := range []*PeerClient{ca, cb} {
		if cfg.NoWatch {
			break
		}
		params, err := hostfilesystem.WatchRequestData{Action: "start"}.ToEntity()
		if err != nil {
			closeAll()
			return nil, nil, nil, err
		}
		uri := fmt.Sprintf("entity://%s/host/filesystem", c.RemotePeerID())
		env, _, err := c.SendExecute(ctx, uri, "watch", params, &types.ResourceTarget{Targets: []string{"host/filesystem/" + cfg.Root}})
		if err != nil {
			closeAll()
			return nil, nil, nil, fmt.Errorf("watch start at %s: %w", c.RemotePeerID(), err)
		}
		if st, code, _, _ := extractStatusAndCode(env); st != 200 {
			closeAll()
			return nil, nil, nil, fmt.Errorf("watch start at %s answered %d %s", c.RemotePeerID(), st, code)
		}
	}

	return &dsSide{"A", ca, cfg.A.Dir}, &dsSide{"B", cb, cfg.B.Dir}, closeAll, nil
}

// runDiskSyncConcurrent is one file edited at both ends before either pulls:
// a base carried A to B, then each disk changes it, each commits, B pulls
// from A and A pulls from B. Nothing here is the spec's to judge yet (which
// side a disk ends on is the merge rule's), so the leg passes when both pulls
// answer and both disks end holding the same bytes, one side's or the other's,
// and it records the merge's answer and what each disk holds.
func runDiskSyncConcurrent(ctx context.Context, wait time.Duration, prefix string, a, b *dsSide, rel string) DiskSyncLeg {
	base := runDiskSyncLeg(ctx, wait, prefix, "base", a, b, rel, []byte("base\n"), func(dir string) error {
		return os.WriteFile(filepath.Join(dir, rel), []byte("base\n"), 0o644)
	})
	leg := DiskSyncLeg{Name: "an edit at both ends before either pulls", From: "A and B", Steps: base.Steps}
	if !base.OK {
		leg.Note = "the base did not reach B"
		return leg
	}
	step := func(n string, f func() (string, error)) bool {
		t0 := time.Now()
		d, err := f()
		leg.Steps = append(leg.Steps, DiskSyncStep{Name: n, Elapsed: time.Since(t0), Detail: d, Err: err})
		return err == nil
	}
	treePath := prefix + rel
	bodies := map[*dsSide][]byte{a: []byte("edited at A\n"), b: []byte("edited at B\n")}
	for _, s := range []*dsSide{a, b} {
		s := s
		before, _, _ := s.c.TreeGet(ctx, treePath)
		if !step("change "+s.name+"'s disk", func() (string, error) {
			return rel, os.WriteFile(filepath.Join(s.dir, rel), bodies[s], 0o644)
		}) {
			return leg
		}
		if !step(s.name+"'s tree sees it", func() (string, error) {
			return pollUntil(ctx, wait, func() (string, bool) {
				e, _, err := s.c.TreeGet(ctx, treePath)
				return e.ContentHash.String(), err == nil && e.ContentHash != before.ContentHash
			})
		}) {
			return leg
		}
		if !step(s.name+" commits", func() (string, error) {
			v, err := revCommit(ctx, s.c, prefix)
			return v.String(), err
		}) {
			return leg
		}
	}
	pull := func(to, from *dsSide) bool {
		return step(to.name+" pulls from "+from.name, func() (string, error) {
			resp, err := revCall(ctx, to.c, "pull", types.RevisionPullParamsData{Prefix: prefix, Remote: string(from.c.RemotePeerID()), RemotePrefix: prefix})
			if err != nil {
				return "", err
			}
			if resp.Status != 200 {
				return "", fmt.Errorf("answered %d %s", resp.Status, dsErrorText(resp))
			}
			mr, err := revMergeResult(resp)
			if err != nil {
				return "", err
			}
			if len(mr.Conflicts) > 0 {
				return fmt.Sprintf("%s conflicts=%v", mr.Status, mr.Conflicts), nil
			}
			return mr.Status, nil
		})
	}
	carry := func(to, from *dsSide) {
		e, _, err := to.c.TreeGet(ctx, treePath)
		if err != nil {
			return
		}
		f, _, _ := from.c.TreeGet(ctx, treePath)
		if e.ContentHash == f.ContentHash {
			step("host carries the bytes", func() (string, error) { return dsCarryBytes(ctx, from.c, to.c, treePath) })
		}
	}
	if !pull(b, a) {
		return leg
	}
	carry(b, a)
	record := func(s *dsSide) {
		step(s.name+"'s conflict record", func() (string, error) {
			e, _, err := s.c.TreeGet(ctx, prefix+".conflicts/"+rel)
			if err != nil {
				return "none", nil
			}
			d, _ := cbor.Diagnose(e.Data)
			return fmt.Sprintf("%s %s %s", e.Type, e.ContentHash, d), nil
		})
	}
	record(b)
	if !pull(a, b) {
		record(a)
		return leg
	}
	record(a)
	carry(a, b)
	var held [2]string
	step("both disks settle", func() (string, error) {
		return pollUntil(ctx, wait, func() (string, bool) {
			ga, ea := os.ReadFile(filepath.Join(a.dir, rel))
			gb, eb := os.ReadFile(filepath.Join(b.dir, rel))
			held = [2]string{strings.TrimSpace(string(ga)), strings.TrimSpace(string(gb))}
			d := fmt.Sprintf("A holds %q, B holds %q", held[0], held[1])
			return d, ea == nil && eb == nil && bytes.Equal(ga, gb)
		})
	})
	leg.OK = leg.Steps[len(leg.Steps)-1].Err == nil
	return leg
}

func runDiskSyncLeg(ctx context.Context, wait time.Duration, prefix, name string, from, to *dsSide, rel string, body []byte, mk func(string) error) DiskSyncLeg {
	leg := DiskSyncLeg{Name: name, From: from.name}
	step := func(n string, f func() (string, error)) bool {
		t0 := time.Now()
		d, err := f()
		leg.Steps = append(leg.Steps, DiskSyncStep{Name: n, Elapsed: time.Since(t0), Detail: d, Err: err})
		return err == nil
	}
	treePath := prefix + rel
	before, _, _ := from.c.TreeGet(ctx, treePath)

	if !step("change "+from.name+"'s disk", func() (string, error) { return rel, mk(from.dir) }) {
		return leg
	}
	if !step(from.name+"'s tree sees it", func() (string, error) {
		return pollUntil(ctx, wait, func() (string, bool) {
			e, _, err := from.c.TreeGet(ctx, treePath)
			if body == nil {
				return "unbound", err != nil
			}
			return e.ContentHash.String(), err == nil && e.ContentHash != before.ContentHash
		})
	}) {
		return leg
	}
	if !step(from.name+" commits", func() (string, error) {
		v, err := revCommit(ctx, from.c, prefix)
		return v.String(), err
	}) {
		return leg
	}
	if !step(to.name+" pulls from "+from.name, func() (string, error) {
		resp, err := revCall(ctx, to.c, "pull", types.RevisionPullParamsData{Prefix: prefix, Remote: string(from.c.RemotePeerID()), RemotePrefix: prefix})
		if err != nil {
			return "", err
		}
		if resp.Status != 200 {
			return "", fmt.Errorf("answered %d %s", resp.Status, dsErrorText(resp))
		}
		mr, err := revMergeResult(resp)
		if err != nil {
			return "", err
		}
		d := mr.Status
		if len(mr.Conflicts) > 0 {
			d += fmt.Sprintf(" conflicts=%v", mr.Conflicts)
		}
		return d, nil
	}) {
		return leg
	}
	if !step(to.name+"'s tree has it", func() (string, error) {
		return pollUntil(ctx, wait, func() (string, bool) {
			e, _, err := to.c.TreeGet(ctx, treePath)
			if body == nil {
				return "unbound", err != nil
			}
			return e.ContentHash.String(), err == nil
		})
	}) {
		return leg
	}
	if body != nil && !step("host carries the bytes", func() (string, error) {
		return dsCarryBytes(ctx, from.c, to.c, treePath)
	}) {
		return leg
	}
	target := filepath.Join(to.dir, filepath.FromSlash(rel))
	if !step(to.name+"'s disk has it", func() (string, error) {
		return pollUntil(ctx, wait, func() (string, bool) {
			got, err := os.ReadFile(target)
			if body == nil {
				if errors.Is(err, os.ErrNotExist) {
					return "gone from its place" + trashNote(to.dir, rel), true
				}
				return "still there", false
			}
			if err != nil {
				return err.Error(), false
			}
			if !bytes.Equal(got, body) {
				return fmt.Sprintf("%d bytes, not the %d written", len(got), len(body)), false
			}
			return fmt.Sprintf("%d bytes, identical", len(got)), true
		})
	}) {
		return leg
	}
	leg.OK = true
	return leg
}

// trashNote says whether the deleted file reached the root's recovery
// directory (HOST-FILESYSTEM Am. 7 18.3: a deletion from elsewhere never
// unlinks), at the one location Am. 13 A13-1 names for every host.
func trashNote(dir, rel string) string {
	trash := filepath.Join(dir, filepath.FromSlash(hostfilesystem.RecoveryDirName))
	entries, err := os.ReadDir(trash)
	if err != nil {
		return ", no " + hostfilesystem.RecoveryDirName
	}
	for _, e := range entries {
		if _, err := os.Stat(filepath.Join(trash, e.Name(), filepath.FromSlash(rel))); err == nil {
			return ", kept in " + hostfilesystem.RecoveryDirName
		}
	}
	return ", not in " + hostfilesystem.RecoveryDirName
}

// pollUntil re-reads until done or wait passes; an error names the last state.
func pollUntil(ctx context.Context, wait time.Duration, f func() (string, bool)) (string, error) {
	deadline := time.Now().Add(wait)
	for {
		d, ok := f()
		if ok {
			return d, nil
		}
		if time.Now().After(deadline) {
			return d, fmt.Errorf("not within %s (last: %s)", wait, d)
		}
		select {
		case <-ctx.Done():
			return d, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// String renders the report as a table, one row per step.
func (r *DiskSyncReport) String() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "A %s\nB %s\n\n", r.APeer, r.BPeer)
	pass := 0
	for _, l := range r.Legs {
		mark := "FAIL"
		if l.OK {
			mark = "ok"
			pass++
		}
		fmt.Fprintf(&sb, "%-4s %s (from %s)\n", mark, l.Name, l.From)
		for _, s := range l.Steps {
			res := s.Detail
			if s.Err != nil {
				res = "ERROR " + s.Err.Error()
			}
			fmt.Fprintf(&sb, "       %8.2fs  %-26s %s\n", s.Elapsed.Seconds(), s.Name, res)
		}
	}
	fmt.Fprintf(&sb, "\n%d of %d legs reached the other disk\n", pass, len(r.Legs))
	return sb.String()
}

// AllOK is whether every leg reached the other disk.
func (r *DiskSyncReport) AllOK() bool {
	for _, l := range r.Legs {
		if !l.OK {
			return false
		}
	}
	return len(r.Legs) > 0
}

// dsCarryBytes is the host's part, which no kernel does (HOST-FILESYSTEM
// A10-4: the kernel need not fetch; FILES A10-1: the kept files a pull left
// lacking are asked for after it). It reads the content the receiver's
// entry names, asks the sender's host/filesystem get-request for the blob
// and every chunk, and ingests them at the receiver. Whether the receiver's
// pending write then lands is the next step's question.
func dsCarryBytes(ctx context.Context, from, to *PeerClient, treePath string) (string, error) {
	ent, _, err := to.TreeGet(ctx, treePath)
	if err != nil {
		return "", fmt.Errorf("receiver's entry: %w", err)
	}
	var named struct {
		Content hash.Hash `cbor:"content"`
	}
	if err := ecf.Decode(ent.Data, &named); err != nil || named.Content.IsZero() {
		return "", fmt.Errorf("receiver's entry %s names no content (%v)", ent.Type, err)
	}
	blobEnt, err := dsGetBlob(ctx, from, treePath, named.Content)
	if err != nil {
		return "", err
	}
	var blob types.ContentBlobData
	if err := ecf.Decode(blobEnt.Data, &blob); err != nil {
		return "", fmt.Errorf("decode blob: %w", err)
	}
	chunks, msg := ocFetchChunks(ctx, from, treePath, named.Content, blob)
	if msg != "" {
		return "", fmt.Errorf("sender's chunks: %s", msg)
	}
	envBytes, err := ecf.Encode(entity.NewEnvelope(blobEnt, chunks))
	if err != nil {
		return "", err
	}
	raw := cbor.RawMessage(envBytes)
	req, err := (types.ContentIngestRequestData{Envelope: &raw}).ToEntity()
	if err != nil {
		return "", err
	}
	uri := fmt.Sprintf("entity://%s/system/content", to.RemotePeerID())
	ienv, _, err := to.SendExecute(ctx, uri, "ingest", req, &types.ResourceTarget{Targets: []string{"system/content"}})
	if err != nil {
		return "", fmt.Errorf("receiver's ingest: %w", err)
	}
	ir, err := types.ExecuteResponseDataFromEntity(ienv.Root)
	if err != nil || ir.Status != 200 {
		return "", fmt.Errorf("receiver's ingest answered %d %s (%v)", ir.Status, errorCodeOf(ir), err)
	}
	return fmt.Sprintf("blob + %d chunks, %d bytes", len(chunks), blob.TotalSize), nil
}

// dsGetBlob reads the file at the sender through host/filesystem read, which
// always includes the blob it answers (CONTENT §4.3 inline-include).
// system/content get cannot: the watcher's blob is held and bound nowhere,
// and a held hash is readable to no one (core -L Am. 5).
func dsGetBlob(ctx context.Context, from *PeerClient, treePath string, blob hash.Hash) (entity.Entity, error) {
	_, env, err := localFilesExecuteSimple(ctx, from, "read", treePath)
	if err != nil {
		return entity.Entity{}, fmt.Errorf("sender's read: %w", err)
	}
	st, code, _, _ := extractStatusAndCode(env)
	if st != 200 {
		return entity.Entity{}, fmt.Errorf("sender's read answered %d %s", st, code)
	}
	e, ok := env.Included[blob]
	if !ok {
		return entity.Entity{}, errors.New("sender's read did not include the blob the receiver's entry names (the disk changed since the commit?)")
	}
	return e, nil
}

// dsErrorText is an error answer's code and message.
func dsErrorText(resp types.ExecuteResponseData) string {
	var res entity.Entity
	if err := ecf.Decode(resp.Result, &res); err != nil {
		return "(undecodable)"
	}
	d, err := types.ErrorDataFromEntity(res)
	if err != nil {
		return "(" + res.Type + ")"
	}
	return d.Code + ": " + d.Message
}

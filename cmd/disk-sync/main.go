// Command disk-sync carries changes between two peers' real directories and
// reports what reached the other disk, and how long each step took.
//
// Each peer serves its directory as a host/filesystem root of the same name
// (peer-manager start --files NAME:DIR). A change is made on one disk, seen by
// that peer's watcher, committed, pulled by the other peer with REVISION's
// pull, and waited for on the other disk. This is a measurement, not a
// conformance score: the mechanism that keeps two disk roots the same is not
// yet chosen by the spec, and this drives one candidate.
//
//	go run ./cmd/disk-sync -a host:port -a-dir DIR -b host:port -b-dir DIR [-root docs]
//
// scripts/test-disk-sync.sh starts the two peers and runs it. Exit 0 only
// when every leg reached the other disk; 1 when one did not; 2 on setup.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"go.entitychurch.org/entity-core-go/cmd/internal/validate"
)

func main() {
	aAddr := flag.String("a", "", "peer A's address (host:port)")
	aDir := flag.String("a-dir", "", "the host directory A serves as the root")
	bAddr := flag.String("b", "", "peer B's address (host:port)")
	bDir := flag.String("b-dir", "", "the host directory B serves as the root")
	root := flag.String("root", "docs", "the root's name, the same at both peers")
	identity := flag.String("identity", "", "named identity to connect as (default: a fresh one)")
	wait := flag.Duration("wait", 30*time.Second, "how long each wait may take")
	large := flag.Int("large", 4<<20, "bytes in the large-file leg")
	noWatch := flag.Bool("no-watch", false, "do not start the roots' watchers through watch (each root as its peer started it)")
	channel := flag.String("channel", "ecs", validate.ChannelUsage)
	bulk := flag.Bool("bulk", false, "the bulk mode: HOST-FILESYSTEM §15.3's case (hundreds of changes, files copied in and out, a .git directory), counting each store; needs -a-db and -b-db")
	aDB := flag.String("a-db", "", "bulk: A's sqlite store (peer-manager --storage sqlite)")
	bDB := flag.String("b-db", "", "bulk: B's sqlite store")
	files := flag.Int("files", 300, "bulk: files copied in")
	rounds := flag.Int("rounds", 5, "bulk: edit rounds after the case, for what grows")
	noGit := flag.Bool("no-git", false, "bulk: skip the .git phase")
	twoWay := flag.Bool("two-way", false, "bulk, candidate 2: after the case, link B to A as well, then a change made at B and one file edited at both ends")
	candidate := flag.Int("candidate", 1, "bulk: HOST-FILESYSTEM §15.3's candidate, 1 (REVISION pull) or 2 (a standing subscription at A driving tree puts at B)")
	hfs26 := flag.Bool("hfs26", false, "HFS-26 (HOST-FILESYSTEM Am. 14 A14-2): a baseline in small pulls, then one pull of every file with B started on a small --files-event-buffer, B's watcher rescanned; needs -a-db and -b-db")
	batch := flag.Int("batch", 20, "hfs26: baseline files per pull")
	flag.Parse()
	if err := validate.UseChannel(*channel); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	limit := 20 * time.Minute
	if *bulk || *hfs26 {
		limit = 90 * time.Minute // every phase may wait out -wait more than once
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cfg := validate.DiskSyncConfig{
		A:        validate.DiskSyncPeer{Addr: *aAddr, Dir: *aDir},
		B:        validate.DiskSyncPeer{Addr: *bAddr, Dir: *bDir},
		Root:     *root,
		Identity: *identity,
		Wait:     *wait,
		Large:    *large,
		NoWatch:  *noWatch,
	}
	if *hfs26 {
		rep, err := validate.RunDiskSyncHFS26(ctx, cfg, validate.DiskSyncHFS26{ADB: *aDB, BDB: *bDB, Files: *files, Batch: *batch})
		if err != nil {
			fmt.Fprintln(os.Stderr, "disk-sync:", err)
			os.Exit(2)
		}
		fmt.Print(rep.String())
		if !rep.OK {
			os.Exit(1)
		}
		return
	}
	if *bulk {
		rep, err := validate.RunDiskSyncBulk(ctx, cfg, validate.DiskSyncBulk{ADB: *aDB, BDB: *bDB, Files: *files, Rounds: *rounds, NoGit: *noGit, Candidate: *candidate, TwoWay: *twoWay})
		if err != nil {
			fmt.Fprintln(os.Stderr, "disk-sync:", err)
			os.Exit(2)
		}
		fmt.Print(rep.String())
		if !rep.AllOK() {
			os.Exit(1)
		}
		return
	}
	rep, err := validate.RunDiskSync(ctx, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "disk-sync:", err)
		os.Exit(2)
	}
	fmt.Print(rep.String())
	if !rep.AllOK() {
		os.Exit(1)
	}
}

package validate

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/ext/content"
)

// DOMAIN-LOCAL-FILES 1.7 draft (DRAFT 4; retargeted from 1.6 at the CONTENT 3.9 fold) §11a L-1 and L-2, as
// APP-CONVENTION-FILES Amendment 14 amends F-2 and F-3. A `write` RESULT keeps
// v1.5's host/filesystem/file shape; these rows read what the write BOUND, which
// is the entry that travels to every replica of the folder.
const (
	rowBoundRecordIsBundleEntry = "bound_record_is_a_file_bundle_entry"
	rowUnchangedBytesNotRebound = "unchanged_bytes_not_rebound"
)

const lfL1Declaration = "APP-CONVENTION-FILES Amendment 14 A14-1, with PROPOSAL-APP-CONVENTION-SOFTWARE-TREE §2 (the file-bundle entries; W2, W6), amending DOMAIN-LOCAL-FILES §4.3 as PROPOSAL-A-READ-DOES-NOT-COPY-THE-FILE-A-FOLDER-S-BYTES-ARE-READ-THROUGH-THE-FOLDER-AND-THE-DISK-CAN-REFUSE-WHAT-A-GRANT-ALLOWED §11a L-1 has it: after a bytes-mode write with no media_type to <root>/validate-write.txt, a tree get of the path is an app/file-bundle/file whose members are within {content, executable}, whose executable, if present, is true, and whose content names a canonical blob (chunking 1, chunk_size 1 MiB). A time, a size and a media type are not members: a declaration sits beside the entry (A14-2), and an extension guess is not one"

const lfL2Declaration = "EXTENSION-HOST-FILESYSTEM §4.3 as amended by PROPOSAL-A-READ-DOES-NOT-COPY-THE-FILE-A-FOLDER-S-BYTES-ARE-READ-THROUGH-THE-FOLDER-AND-THE-DISK-CAN-REFUSE-WHAT-A-GRANT-ALLOWED §11a L-2, with APP-CONVENTION-FILES F-3: a second bytes-mode write of the same bytes to <root>/validate-write.txt, at least one second later, leaves the binding at the path unchanged. Control: a write of different bytes changes it"

var bundleFileMembers = map[string]bool{"content": true, "executable": true}

func boundRecordIsBundleEntry(ctx context.Context, client *PeerClient, path string, body []byte) CheckOutcome {
	ent, _, err := client.TreeGet(ctx, path)
	if err != nil {
		return FailCheck(fmt.Sprintf("tree get %s after the write: %v", path, err))
	}
	if ent.Type != "app/file-bundle/file" {
		return FailCheck(fmt.Sprintf("the write bound a %q at the path; FILES A14-1 binds app/file-bundle/file (app/files/file retired; host/filesystem/file is the result shape only)", ent.Type))
	}
	var members map[string]cbor.RawMessage
	if err := ecf.Decode(ent.Data, &members); err != nil {
		return FailCheck("decode the bound entry: " + err.Error())
	}
	var extra []string
	for k := range members {
		if !bundleFileMembers[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		return FailCheck("the bound entry carries members the file-bundle file does not have (W2): " + strings.Join(extra, ", "))
	}
	if x, ok := members["executable"]; ok && (len(x) != 1 || x[0] != 0xf5) {
		return FailCheck("the bound entry writes executable as something other than true (W2: written only when true)")
	}
	raw, ok := members["content"]
	if !ok {
		return FailCheck("the bound entry has no content")
	}
	var blobHash hash.Hash
	if err := ecf.Decode(raw, &blobHash); err != nil {
		return FailCheck("the bound entry's content is not a hash: " + err.Error())
	}
	want, err := content.CanonicalBlobHashIn(blobHash.Algorithm, body)
	if err != nil {
		return FailCheck("derive the canonical blob of the written bytes: " + err.Error())
	}
	if blobHash != want {
		return FailCheck(fmt.Sprintf("the entry's content %s is not the canonical blob of the written bytes %s (W6: chunking 1 at 1 MiB, the chunks CONTENT §3.6.3 yields)", blobHash, want))
	}
	return PassCheck("the write bound an app/file-bundle/file with content alone (or executable: true), naming the canonical blob of the written bytes")
}

func unchangedBytesNotRebound(ctx context.Context, client *PeerClient, path string, body []byte) CheckOutcome {
	before, _, err := client.TreeGet(ctx, path)
	if err != nil {
		return FailCheck(fmt.Sprintf("tree get %s: %v", path, err))
	}
	// A whole second, so a disk with coarse mtimes stamps the rewrite with a
	// different time: a peer that rebinds on a save is then seen to.
	time.Sleep(1100 * time.Millisecond)
	if resp, _, err := localFilesExecuteWrite(ctx, client, body, nil, false, path); err != nil || resp.Status != 200 {
		return FailCheck(fmt.Sprintf("the second write of the same bytes: status %d, %v", resp.Status, err))
	}
	after, _, err := client.TreeGet(ctx, path)
	if err != nil {
		return FailCheck(fmt.Sprintf("tree get %s after the second write: %v", path, err))
	}
	if after.ContentHash != before.ContentHash {
		return FailCheck(fmt.Sprintf("a save of unchanged bytes rebound the path: %s → %s", before.ContentHash, after.ContentHash))
	}
	changed := append(append([]byte{}, body...), " (changed)"...)
	if resp, _, err := localFilesExecuteWrite(ctx, client, changed, nil, false, path); err != nil || resp.Status != 200 {
		return FailCheck(fmt.Sprintf("control: the write of changed bytes: status %d, %v", resp.Status, err))
	}
	moved, _, err := client.TreeGet(ctx, path)
	defer localFilesExecuteWrite(ctx, client, body, nil, false, path)
	if err != nil || moved.ContentHash == before.ContentHash {
		return FailCheck(fmt.Sprintf("control: a write of changed bytes left the binding unchanged (%v) — the row cannot tell a skipped rebind from no rebind", err))
	}
	return PassCheck("a save of unchanged bytes bound nothing; a save of changed bytes rebound the path")
}

package validate

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
)

// DOMAIN-LOCAL-FILES 1.7 draft (DRAFT 4; retargeted from 1.6 at the CONTENT 3.9 fold) §11a L-1 and L-2, with APP-CONVENTION-FILES
// F-2 and F-3. A `write` RESULT keeps v1.5's local/files/file shape; these
// rows read what the write BOUND, which is the record that travels to every
// replica of the folder.
const (
	rowBoundRecordIsAppFile     = "bound_record_is_app_files_file"
	rowUnchangedBytesNotRebound = "unchanged_bytes_not_rebound"
)

const lfL1Declaration = "DOMAIN-LOCAL-FILES §4.3 as amended by PROPOSAL-A-READ-DOES-NOT-COPY-THE-FILE-A-FOLDER-S-BYTES-ARE-READ-THROUGH-THE-FOLDER-AND-THE-DISK-CAN-REFUSE-WHAT-A-GRANT-ALLOWED §11a L-1, with APP-CONVENTION-FILES F-2: after a bytes-mode write with no media_type to <root>/validate-write.txt, a tree get of the path is an app/files/file whose members are within {content, size, media_type, modified_at} and which carries no media_type (none was declared; an extension guess is not a declaration)"

const lfL2Declaration = "DOMAIN-LOCAL-FILES §4.3 as amended by PROPOSAL-A-READ-DOES-NOT-COPY-THE-FILE-A-FOLDER-S-BYTES-ARE-READ-THROUGH-THE-FOLDER-AND-THE-DISK-CAN-REFUSE-WHAT-A-GRANT-ALLOWED §11a L-2, with APP-CONVENTION-FILES F-3: a second bytes-mode write of the same bytes to <root>/validate-write.txt, at least one second later, leaves the binding at the path unchanged. Control: a write of different bytes changes it"

var appFileMembers = map[string]bool{"content": true, "size": true, "media_type": true, "modified_at": true}

func boundRecordIsAppFile(ctx context.Context, client *PeerClient, path string) CheckOutcome {
	ent, _, err := client.TreeGet(ctx, path)
	if err != nil {
		return FailCheck(fmt.Sprintf("tree get %s after the write: %v", path, err))
	}
	if ent.Type != "app/files/file" {
		return FailCheck(fmt.Sprintf("the write bound a %q at the path; L-1 binds app/files/file (local/files/file is the result shape only)", ent.Type))
	}
	var members map[string]any
	if err := ecf.Decode(ent.Data, &members); err != nil {
		return FailCheck("decode the bound record: " + err.Error())
	}
	var extra []string
	for k := range members {
		if !appFileMembers[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		return FailCheck("the bound record carries members F-2 does not have: " + strings.Join(extra, ", "))
	}
	if _, guessed := members["media_type"]; guessed {
		return FailCheck("the bound record carries a media_type the write did not declare")
	}
	if _, ok := members["content"]; !ok {
		return FailCheck("the bound record has no content")
	}
	return PassCheck("the write bound an app/files/file with F-2's members and no undeclared media_type")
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

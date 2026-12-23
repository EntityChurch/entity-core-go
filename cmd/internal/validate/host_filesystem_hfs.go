package validate

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/hostfilesystem"
)

// The rows EXTENSION-HOST-FILESYSTEM §10.5 adds over local/files: HFS-1 (no
// root answers root_mapping_not_found), HFS-2 and HFS-8 as the HOST-FILESYSTEM
// proposal's Amendment 3 (14.6) states them: the grant is read as the core
// reads it, and watch is scoped at its root. HFS-5 is a local test (a root's
// name is configured by the owner, not over the wire); HFS-4 is the §8.3 rows;
// HFS-7 needs a posture of its own (the store inside the served root).

const (
	rowHFS1  = "hfs_1_a_path_under_no_root_is_root_mapping_not_found"
	rowHFS2  = "hfs_2_a_grant_reaches_it_as_the_core_reads_it"
	rowHFS8  = "hfs_8_watch_is_scoped_at_its_root"
	rowHFS11 = "hfs_11_list_pages_nfc_names_in_byte_order_by_cursor"
)

func declareHFSRows(r *CheckRunner, rootOK bool) {
	r.Declare(rowHFS1, "EXTENSION-HOST-FILESYSTEM §10.5")
	if rootOK {
		r.Declare(rowHFS2, "EXTENSION-HOST-FILESYSTEM §7.1")
		r.Declare(rowHFS8, "EXTENSION-HOST-FILESYSTEM §4.5")
		r.Declare(rowHFS11, "EXTENSION-HOST-FILESYSTEM §4.2")
	}
}

func runHFSRows(ctx context.Context, r *CheckRunner, client *PeerClient, base string, rootOK bool) {
	r.Run(rowHFS1, func() CheckOutcome {
		// HFS-1 needs a caller whose grant covers the whole namespace: a
		// second identity W, granted it by this peer through a policy entry
		// (the validator's own grant may name its roots only).
		stamp := strings.ToLower(hpStamp()[:12])
		paths := []string{"host/filesystem/r" + stamp + "/x.txt", "host/filesystem/R" + stamp + "/x.txt"}
		wkp, wpat, err := pIdentity()
		if err != nil {
			return FailCheck("generate W: " + err.Error())
		}
		defer func() { _ = pConfigure(ctx, client, wpat, []types.GrantEntry{}, nil) }()
		whole := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"host/filesystem"}},
			Resources:  types.CapabilityScope{Include: []string{"host/filesystem", "host/filesystem/*"}},
			Operations: types.CapabilityScope{Include: []string{"read", "list", "delete"}},
		}
		if err := pConfigure(ctx, client, wpat, []types.GrantEntry{whole}, nil); err != nil {
			return FailCheck("configure W's entry: " + err.Error())
		}
		w, err := connectAsKeypair(ctx, client.addr, wkp)
		if err != nil {
			return FailCheck("authenticate W: " + err.Error())
		}
		defer w.Close()
		for _, p := range paths {
			for _, op := range []string{"read", "list", "delete"} {
				_, env, err := localFilesExecuteSimple(ctx, w, op, p)
				if err != nil {
					return FailCheck(fmt.Sprintf("%s %s: %v", op, p, err))
				}
				st, code, _, err := extractStatusAndCode(env)
				if err != nil || st != 404 || code != "root_mapping_not_found" {
					return FailCheck(fmt.Sprintf("W, granted the whole namespace: %s %s answered %d %q (%v), want 404 root_mapping_not_found (HFS-1; a name §2.5 refuses is no root)", op, p, st, code, err))
				}
			}
		}
		return PassCheck("under a grant over the whole namespace, read, list and delete under a root nobody configured, and under a name §2.5 refuses, answer 404 root_mapping_not_found")
	})
	if !rootOK {
		return
	}
	r.Run(rowHFS2, func() CheckOutcome {
		if out, ok := r.Require("read_setup_write"); !ok {
			return out
		}
		target := base + "validate-read.txt"
		peer := string(client.RemotePeerID())
		root := strings.TrimSuffix(base, "/")
		wkp, wpat, err := pIdentity()
		if err != nil {
			return FailCheck("generate W: " + err.Error())
		}
		wid, _ := wkp.IdentityEntity()
		defer func() { _ = pConfigure(ctx, client, wpat, []types.GrantEntry{}, nil) }()
		literal := func(resources ...string) types.GrantEntry {
			return types.GrantEntry{
				Handlers:   types.CapabilityScope{Include: []string{"host/filesystem"}},
				Resources:  types.CapabilityScope{Include: resources},
				Operations: types.CapabilityScope{Include: []string{"read"}},
			}
		}
		wildcard := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"*"}},
			Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
			Operations: types.CapabilityScope{Include: []string{"*"}},
		}
		// read is W under a token this peer issued from g, presenting it, or
		// (leaf non-nil) a leaf W delegates itself under it carrying leaf.
		// The leaf is what narrows: the posture may give every connection a
		// wildcard (peer-manager's open access), and a grant means what it
		// says, so only a presented attenuation can refuse here.
		read := func(g types.GrantEntry, leaf *types.GrantEntry) (uint, string, error) {
			if err := pConfigure(ctx, client, wpat, []types.GrantEntry{g}, nil); err != nil {
				return 0, "", fmt.Errorf("configure W's entry: %w", err)
			}
			cl, err := connectAsKeypair(ctx, client.addr, wkp)
			if err != nil {
				return 0, "", fmt.Errorf("authenticate W: %w", err)
			}
			defer cl.Close()
			raw, _ := ecf.Encode(map[string]interface{}{})
			p, _ := entity.NewEntity("primitive/map", cbor.RawMessage(raw))
			uri := "entity://" + peer + "/host/filesystem"
			res := &types.ResourceTarget{Targets: []string{target}}
			var env entity.Envelope
			if leaf != nil {
				link, err := hpDelegate(holdToken(cl), wkp, wid, wid.ContentHash, []types.GrantEntry{*leaf})
				if err != nil {
					return 0, "", fmt.Errorf("W delegates itself a leaf: %w", err)
				}
				env, _, err = cl.SendExecuteWithCap(ctx, uri, "read", p, res, link.cap, link.sig, link.inc)
				if err != nil {
					return 0, "", err
				}
			} else if env, _, err = cl.SendExecute(ctx, uri, "read", p, res); err != nil {
				return 0, "", err
			}
			st, code, _, err := extractStatusAndCode(env)
			return st, code, err
		}
		abs := func(p string) string { return "/" + peer + "/" + p }
		other := "host/filesystem/r" + strings.ToLower(hpStamp()[:12])
		theFile := literal(abs(strings.TrimPrefix(target, "/")))
		otherRoot := literal(abs(other), abs(other)+"/*")
		for _, c := range []struct {
			name string
			g    types.GrantEntry
			leaf *types.GrantEntry
			want uint
		}{
			{"a wildcard token", wildcard, nil, 200},
			{"a literal leaf W delegated itself under a wildcard parent", wildcard, &theFile, 200},
			{"a token naming the root", literal(root, root+"/*"), nil, 200},
			{"control: a leaf naming another root only, under a wildcard parent", wildcard, &otherRoot, 403},
		} {
			st, code, err := read(c.g, c.leaf)
			if err != nil {
				return FailCheck(c.name + ": " + err.Error())
			}
			if st != c.want || (c.want == 403 && code != "capability_denied") {
				return FailCheck(fmt.Sprintf("%s: read answered %d %q, want %d (a grant reaches this extension as the core reads it, Am. 3 14.1)", c.name, st, code, c.want))
			}
		}
		return PassCheck("a wildcard token, a literal leaf under it, and a token naming the root read; a presented leaf naming another root only is refused 403 capability_denied")
	})
	r.Run(rowHFS8, func() CheckOutcome {
		peer := string(client.RemotePeerID())
		root := strings.TrimSuffix(base, "/")
		other := "host/filesystem/r" + strings.ToLower(hpStamp()[:12])
		wkp, wpat, err := pIdentity()
		if err != nil {
			return FailCheck("generate W: " + err.Error())
		}
		defer func() { _ = pConfigure(ctx, client, wpat, []types.GrantEntry{}, nil) }()
		wid, _ := wkp.IdentityEntity()
		// W is configured a token over the whole namespace and presents a leaf
		// naming one root for watch: the leaf is what the core judges, so the
		// row holds whatever the posture gives every connection.
		whole := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"host/filesystem"}},
			Resources:  types.CapabilityScope{Include: []string{"host/filesystem", "host/filesystem/*"}},
			Operations: types.CapabilityScope{Include: []string{"watch"}},
		}
		watchOne := types.GrantEntry{
			Handlers:   types.CapabilityScope{Include: []string{"host/filesystem"}},
			Resources:  types.CapabilityScope{Include: []string{"/" + peer + "/" + root}},
			Operations: types.CapabilityScope{Include: []string{"watch"}},
		}
		if err := pConfigure(ctx, client, wpat, []types.GrantEntry{whole}, nil); err != nil {
			return FailCheck("configure W's entry: " + err.Error())
		}
		w, err := connectAsKeypair(ctx, client.addr, wkp)
		if err != nil {
			return FailCheck("authenticate W: " + err.Error())
		}
		defer w.Close()
		link, err := hpDelegate(holdToken(w), wkp, wid, wid.ContentHash, []types.GrantEntry{watchOne})
		if err != nil {
			return FailCheck("W delegates itself watch on one root: " + err.Error())
		}
		raw, _ := ecf.Encode(map[string]interface{}{"action": "start"})
		p, _ := entity.NewEntity("host/filesystem/watch-request", cbor.RawMessage(raw))
		uri := "entity://" + peer + "/host/filesystem"
		// §10.1: watch is MUST-iff-declared. A peer whose manifest omits it
		// is conformant, and the row reads §10.1's consequence instead: the
		// same presented watch on the root is 501 unsupported_operation
		// (HOST-FILESYSTEM 0.5 A10-5). Never an F for the omission, never a
		// skip: something is still read at that peer.
		if out, ok := r.Require("handler_manifest_decode"); !ok {
			return out
		}
		if _, declared := r.Load("handler_data").(types.HandlerInterfaceData).Operations["watch"]; !declared {
			env, _, err := w.SendExecuteWithCap(ctx, uri, "watch", p, &types.ResourceTarget{Targets: []string{root}}, link.cap, link.sig, link.inc)
			if err != nil {
				return FailCheck(fmt.Sprintf("watch %s: %v", root, err))
			}
			st, code, _, err := extractStatusAndCode(env)
			if err != nil || st != 501 || code != "unsupported_operation" {
				return FailCheck(fmt.Sprintf("the manifest omits watch, and watch %s answered %d %q (%v), want 501 unsupported_operation (§10.1, A10-5)", root, st, code, err))
			}
			return PassCheck("the manifest omits watch, and a presented watch on the root is 501 unsupported_operation (§10.1, A10-5)")
		}
		for _, c := range []struct {
			target string
			want   uint
		}{{root, 200}, {other, 403}} {
			env, _, err := w.SendExecuteWithCap(ctx, uri, "watch", p, &types.ResourceTarget{Targets: []string{c.target}}, link.cap, link.sig, link.inc)
			if err != nil {
				return FailCheck(fmt.Sprintf("watch %s: %v", c.target, err))
			}
			st, code, _, err := extractStatusAndCode(env)
			if err != nil || st != c.want || (c.want == 403 && code != "capability_denied") {
				return FailCheck(fmt.Sprintf("W, presenting watch on %s only: watch %s answered %d %q (%v), want %d (§4.5: watch's resource is its root)", root, c.target, st, code, err, c.want))
			}
		}
		return PassCheck("a presented grant whose resource is one root admits watch on it and is refused 403 capability_denied on another root")
	})
	r.Run(rowHFS11, func() CheckOutcome {
		return hfs11ListPages(ctx, client, base)
	})

}

// hfs11Names are NFC names whose byte order is not the order a sort by case,
// by code point class, or by a locale would give: digits, upper before lower,
// punctuation between, then two-, three- and four-byte UTF-8.
var hfs11Names = []string{
	"zeta.txt", "Zeta.txt", "_under.txt", "0.txt", "a.txt",
	"\u00e9clair.txt", "\u00c4rger.txt", "\u03a9mega.txt", "\u4e2d.txt", "\U0001f600.txt",
}

// hfs11ListPages is HFS-11 (§4.2): one directory of NFC names, paged at a
// limit below its size, returns every entry once, ascending by the bytes of
// its name, with total on every page, each cursor the name of the page's last
// entry and none on the last; and a cursor naming an entry since deleted is
// compared, never resolved, so the next page is the same.
func hfs11ListPages(ctx context.Context, client *PeerClient, base string) CheckOutcome {
	dir := base + "hfs11-" + strings.ToLower(hpStamp()[:12]) + "/"
	for _, n := range hfs11Names {
		resp, _, err := localFilesExecuteWrite(ctx, client, []byte(n), nil, true, dir+n)
		if err != nil || resp.Status != 200 {
			return FailCheck(fmt.Sprintf("setup: write %q: %v (status %d)", n, err, resp.Status))
		}
	}
	defer func() {
		for _, n := range hfs11Names {
			_, _, _ = localFilesExecuteSimple(ctx, client, "delete", dir+n)
		}
	}()
	want := append([]string(nil), hfs11Names...)
	sort.Strings(want) // Go orders strings by their bytes: the normative order.

	page := func(cursor *string, limit uint64) (hostfilesystem.DirectoryData, error) {
		raw, _ := ecf.Encode(hostfilesystem.ListRequestData{Cursor: cursor, Limit: &limit})
		p, _ := entity.NewEntity("host/filesystem/list-request", cbor.RawMessage(raw))
		uri := fmt.Sprintf("entity://%s/host/filesystem", client.RemotePeerID())
		env, _, err := client.SendExecute(ctx, uri, "list", p, &types.ResourceTarget{Targets: []string{dir}})
		if err != nil {
			return hostfilesystem.DirectoryData{}, err
		}
		resp, err := types.ExecuteResponseDataFromEntity(env.Root)
		if err != nil {
			return hostfilesystem.DirectoryData{}, err
		}
		if resp.Status != 200 {
			return hostfilesystem.DirectoryData{}, fmt.Errorf("list answered %d %q", resp.Status, errorCodeOf(resp))
		}
		ent, err := decodeResultEntity(resp.Result)
		if err != nil {
			return hostfilesystem.DirectoryData{}, err
		}
		var d hostfilesystem.DirectoryData
		if err := ecf.Decode(ent.Data, &d); err != nil {
			return hostfilesystem.DirectoryData{}, err
		}
		return d, nil
	}

	const limit = 3
	var got []string
	var cursor *string
	var cursors []string
	for i := 0; ; i++ {
		if i > len(want) {
			return FailCheck("list never ended: a cursor on every page")
		}
		d, err := page(cursor, limit)
		if err != nil {
			return FailCheck(fmt.Sprintf("page %d: %v", i+1, err))
		}
		if d.Total == nil || *d.Total != uint64(len(want)) {
			return FailCheck(fmt.Sprintf("page %d: total %v, want %d (every page carries the admitted count)", i+1, d.Total, len(want)))
		}
		if len(d.Children) > limit || len(d.Children) == 0 {
			return FailCheck(fmt.Sprintf("page %d: %d entries at limit %d", i+1, len(d.Children), limit))
		}
		for _, c := range d.Children {
			got = append(got, c.Name)
		}
		if d.Cursor == nil {
			break
		}
		if last := d.Children[len(d.Children)-1].Name; *d.Cursor != last {
			return FailCheck(fmt.Sprintf("page %d: cursor %q, want the name of the page's last entry %q", i+1, *d.Cursor, last))
		}
		cursors = append(cursors, *d.Cursor)
		cursor = d.Cursor
	}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		return FailCheck(fmt.Sprintf("the pages list %q, want every name once ascending by its bytes %q", got, want))
	}

	// A cursor naming an entry that has since gone: the same next page.
	if len(cursors) == 0 {
		return FailCheck("no page carried a cursor at a limit below the directory's size")
	}
	gone := cursors[0]
	before, err := page(&gone, limit)
	if err != nil {
		return FailCheck("the second page again: " + err.Error())
	}
	if resp, _, err := localFilesExecuteSimple(ctx, client, "delete", dir+gone); err != nil || resp.Status != 200 {
		return FailCheck(fmt.Sprintf("delete %q: %v (status %d)", gone, err, resp.Status))
	}
	after, err := page(&gone, limit)
	if err != nil {
		return FailCheck(fmt.Sprintf("a cursor naming %q, since deleted: %v (a cursor is compared, never resolved)", gone, err))
	}
	if len(after.Children) != len(before.Children) {
		return FailCheck(fmt.Sprintf("a cursor naming a deleted entry returned %d entries, the same cursor before it %d", len(after.Children), len(before.Children)))
	}
	for i := range after.Children {
		if after.Children[i].Name != before.Children[i].Name {
			return FailCheck(fmt.Sprintf("a cursor naming a deleted entry: entry %d is %q, before the delete %q", i, after.Children[i].Name, before.Children[i].Name))
		}
	}
	return PassCheck(fmt.Sprintf("%d NFC names over %d pages of %d: each once, ascending by bytes, total on every page, the cursor the last name; a cursor naming a deleted entry returns the same page", len(want), len(cursors)+1, limit))
}

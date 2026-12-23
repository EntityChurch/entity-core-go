package validate

import (
	"context"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

const (
	rowResolveReachesAutoVersion  = "rev_resolve_reaches_auto_version"
	resolveReachesAutoVersionDecl = "EXTENSION-REVISION §4.4.5 (post-resolution commit) and §6.1: under auto_version true, the tree.put from resolve triggers auto-version, so the resolved state is captured with no commit; resolve itself creates no version (§4.4.5 item 6), so under auto_version false the head does not move. Driven with resolved null, the one in-prefix write being resolve's own unbind"
)

// addResolveReachesAutoVersionRow: a resolution is a tree write like any
// other, and auto-version sees it. py's resolve bound the path bare, so no
// subscriber saw it and a resolution was never versioned (py -17-a §5);
// rust's was the same until its -17-c. go's writes through bind.
//
// resolved is null so that resolve's own unbind is the only write in the
// prefix: a resolution put first by the caller would version on its own and
// prove nothing about resolve. Control: the same resolve with auto_version
// off moves no head.
func addResolveReachesAutoVersionRow(ctx context.Context, client *PeerClient, r *CheckRunner) {
	r.Declare(rowResolveReachesAutoVersion, resolveReachesAutoVersionDecl)
	r.Run(rowResolveReachesAutoVersion, func() CheckOutcome {
		const row = "REV-RESOLVE-REACHES-AUTO-VERSION"
		// conflicted diverges doc on both sides, merges, and returns the prefix
		// with one open conflict at doc.
		conflicted := func(tag string) (string, error) {
			nonce := fmt.Sprintf("%d", time.Now().UnixNano())
			doc := func(c string) *entity.Entity {
				e := mustCreateEntity("test/auto-version-doc", map[string]string{"content": c, "nonce": nonce})
				return &e
			}
			h, err := diverge(ctx, client, tag, map[string]entity.Entity{"doc": *doc("base")},
				d2Side{"doc": doc("local")}, d2Side{"doc": doc("remote")})
			if err != nil {
				return "", err
			}
			mr, _, err := mergeHeads(ctx, client, h, types.RevisionMergeParamsData{})
			if err != nil {
				return "", fmt.Errorf("merge: %w", err)
			}
			if len(mr.Conflicts) != 1 || mr.Conflicts[0] != "doc" {
				return "", fmt.Errorf("merge left conflicts %v, want [doc]", mr.Conflicts)
			}
			return h.prefix, nil
		}
		// settled is the prefix's head once two reads 300 ms apart agree.
		settled := func(pfx string) (hash.Hash, error) {
			prev, err := revHead(ctx, client, pfx)
			for i := 0; err == nil && i < 20; i++ {
				time.Sleep(300 * time.Millisecond)
				var cur hash.Hash
				if cur, err = revHead(ctx, client, pfx); err == nil && cur == prev {
					return cur, nil
				}
				prev = cur
			}
			if err == nil {
				err = fmt.Errorf("head still moving after 6 s")
			}
			return prev, err
		}
		resolve := func(pfx string) error {
			resp, err := revCall(ctx, client, "resolve", types.RevisionResolveParamsData{Prefix: pfx, Path: "doc"})
			if err != nil {
				return err
			}
			if resp.Status != 200 {
				return fmt.Errorf("resolve doc (resolved null) answered %d %s", resp.Status, revisionErrorCode(resp))
			}
			return nil
		}

		// Control: auto_version off, resolve creates no version.
		off, err := conflicted("resolveavoff")
		if err != nil {
			return FailCheck(row + " fixture: " + err.Error())
		}
		before, err := revHead(ctx, client, off)
		if err != nil {
			return FailCheck(row + " fixture: " + err.Error())
		}
		if err := resolve(off); err != nil {
			return FailCheck(row + " control: " + err.Error())
		}
		if after, err := settled(off); err != nil || after != before {
			return FailCheck(fmt.Sprintf("%s control FAIL: with auto_version off, resolve moved the head %s -> %s (%v); resolve creates no version (section 4.4.5 item 6)", row, before, after, err))
		}

		// auto_version on: resolve's unbind is versioned.
		on, err := conflicted("resolveavon")
		if err != nil {
			return FailCheck(row + " fixture: " + err.Error())
		}
		if err := writeRevisionConfig(ctx, client, on, true, nil); err != nil {
			return FailCheck(row + " fixture: enable auto_version: " + err.Error())
		}
		defer writeRevisionConfig(ctx, client, on, false, nil) //nolint:errcheck // best-effort cleanup
		before, err = settled(on)
		if err != nil {
			return FailCheck(row + " fixture: " + err.Error())
		}
		if err := resolve(on); err != nil {
			return FailCheck(row + ": " + err.Error())
		}
		if live, bound, err := treeBoundAt(ctx, client, on+"doc"); err != nil || bound {
			return FailCheck(fmt.Sprintf("%s FAIL: resolve with resolved null answered 200 and doc is still bound (%s, %v): resolve unbinds the original path when resolved is null (section 4.4.5 item 3)", row, live, err))
		}
		after, err := settled(on)
		if err != nil {
			return FailCheck(row + ": " + err.Error())
		}
		if after == before {
			return FailCheck(fmt.Sprintf("%s FAIL: under auto_version true, resolve unbound doc and the head stayed at %s: the resolution was never versioned. The tree.put from resolve triggers auto-version (section 4.4.5, post-resolution commit); a resolve that writes the tree past the pathway its subscribers read is invisible to auto-version", row, before))
		}
		ve, ok := revVersionEntity(ctx, client, on, after)
		if !ok {
			return FailCheck(fmt.Sprintf("%s: the new head %s is not in the prefix's history", row, after))
		}
		ved, err := types.RevisionEntryDataFromEntity(ve)
		if err != nil {
			return FailCheck(row + ": " + err.Error())
		}
		bindings, err := revTrieBindings(ctx, client, on, ved.Root)
		if err != nil {
			return FailCheck(row + ": read the new head's trie: " + err.Error())
		}
		prevVe, ok := revVersionEntity(ctx, client, on, before)
		if !ok {
			return FailCheck(fmt.Sprintf("%s: the head before resolve %s is not in the prefix's history", row, before))
		}
		pved, _ := types.RevisionEntryDataFromEntity(prevVe)
		prevBindings, err := revTrieBindings(ctx, client, on, pved.Root)
		if err != nil {
			return FailCheck(row + ": read the previous head's trie: " + err.Error())
		}
		if bindings["doc"] == prevBindings["doc"] {
			return FailCheck(fmt.Sprintf("%s FAIL: after resolve unbound doc, auto-version made %s, which binds doc as before (%s): the version did not capture the resolution", row, after, bindings["doc"]))
		}
		return PassCheck("resolve with resolved null under auto_version true is versioned with no commit (doc no longer bound as before); with auto_version off the same resolve moves no head")
	})
}

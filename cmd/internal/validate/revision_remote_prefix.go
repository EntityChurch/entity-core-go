package validate

import (
	"context"
	"fmt"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/ext/revision"
)

// REV-REMOTE-PREFIX-AS-GIVEN (EXTENSION-REVISION 3.23 §4.4.6, §11.2a): a
// client-mode fetch with no remote_prefix sends prefix as the caller gave it,
// and the remote resolves it in its own frame.
const rowRevRemotePrefixAsGiven = "rev_remote_prefix_as_given"

const revRemotePrefixAsGivenDecl = "EXTENSION-REVISION 3.23 §4.4.6 (The remote's prefix), §11.2a, its row REV-REMOTE-PREFIX-AS-GIVEN: A fetches from B in client mode with no remote_prefix. Given prefix peer-relative p/, the fetch's head and A's remote pointer name the head of B's own /{B}/p/, never B's copy of A's /{A}/p/, which B also holds; given prefix absolute /{A}/q/, they name B's head of /{A}/q/. Red when the caller resolves prefix before sending"

// revRemotePrefixAsGiven drives both forms; a is the caller, b the remote.
func revRemotePrefixAsGiven(ctx context.Context, a, b *PeerClient) CheckOutcome {
	if err := publishTransportProfile(ctx, a, b); err != nil {
		return FailCheck("publish B's transport at A: " + err.Error())
	}
	aPID, bPID := string(a.RemotePeerID()), string(b.RemotePeerID())
	d := newD2Run()
	doc := func(who string) entity.Entity {
		return mustCreateEntity("test/revision-remote-prefix-doc", map[string]string{"who": who, "nonce": d.nonce})
	}
	commitAt := func(c *PeerClient, prefix, who string) (hash.Hash, error) {
		if _, err := c.TreePut(ctx, prefix+"doc", doc(who)); err != nil {
			return hash.Hash{}, fmt.Errorf("put %sdoc: %w", prefix, err)
		}
		return revCommit(ctx, c, prefix)
	}
	fetch := func(prefix string) (hash.Hash, hash.Hash, string) {
		resp, err := revCall(ctx, a, "fetch", types.RevisionFetchParamsData{Prefix: prefix, Remote: bPID})
		if err != nil || resp.Status != 200 {
			return hash.Hash{}, hash.Hash{}, fmt.Sprintf("A's client-mode fetch of %s from B answered %d %s (%v)", prefix, resp.Status, revisionErrorCode(resp), err)
		}
		var fr types.RevisionFetchResultData
		if _, err := decodeRevisionResult(resp, &fr); err != nil {
			return hash.Hash{}, hash.Hash{}, "decode the fetch: " + err.Error()
		}
		abs := prefix
		if abs[0] != '/' {
			abs = "/" + aPID + "/" + prefix
		}
		ptr, _, err := treeBoundAt(ctx, a, "system/revision/"+revision.PrefixHash(abs)+"/remotes/"+bPID)
		if err != nil {
			return hash.Hash{}, hash.Hash{}, "read A's remote pointer: " + err.Error()
		}
		return fr.Head, ptr, ""
	}

	// Peer-relative: B holds its own p/ and a copy of A's /{A}/p/.
	rel := revisionTestPrefix("rpag-rel-" + d.id)
	own, err := commitAt(b, rel, "B's own")
	if err != nil {
		return FailCheck("rig: B's own " + rel + ": " + err.Error())
	}
	copyOfA, err := commitAt(b, "/"+aPID+"/"+rel, "B's copy of A's")
	if err != nil {
		return FailCheck("rig: B's copy of /{A}/" + rel + ": " + err.Error())
	}
	if _, err := commitAt(a, rel, "A's own"); err != nil {
		return FailCheck("rig: A's own " + rel + ": " + err.Error())
	}
	head, ptr, msg := fetch(rel)
	if msg != "" {
		return FailCheck(msg)
	}
	if head != own || ptr != own {
		which := "neither"
		if head == copyOfA || ptr == copyOfA {
			which = "B's copy of A's /{A}/" + rel + ": A resolved prefix before sending"
		}
		return FailCheck(fmt.Sprintf("peer-relative %s: the fetch named head %s and A's remote pointer %s, want B's own head %s; they name %s (%s)", rel, head, ptr, own, which, revRemotePrefixAsGivenDecl))
	}

	// Absolute: /{A}/q/ names B's copy of it.
	q := "/" + aPID + "/" + revisionTestPrefix("rpag-abs-"+d.id)
	atB, err := commitAt(b, q, "B's copy of A's q")
	if err != nil {
		return FailCheck("rig: B's " + q + ": " + err.Error())
	}
	if _, err := commitAt(a, q, "A's own q"); err != nil {
		return FailCheck("rig: A's " + q + ": " + err.Error())
	}
	head, ptr, msg = fetch(q)
	if msg != "" {
		return FailCheck(msg)
	}
	if head != atB || ptr != atB {
		return FailCheck(fmt.Sprintf("absolute %s: the fetch named head %s and A's remote pointer %s, want B's head of that path %s (%s)", q, head, ptr, atB, revRemotePrefixAsGivenDecl))
	}
	return PassCheck("a peer-relative prefix names the remote's own subtree, not its copy of the caller's; an absolute one names that path as the remote holds it")
}

package revision

import (
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/tree"
)

// REV-FOREIGN-PREFIX-FIRES (EXTENSION-REVISION 3.18 §11.2a; §6.1, §6.3): a
// config on /{other}/data/; a write sync delivers under it produces a
// version at the tracking peer's own head. Here the write lands at the
// absolute path, as a sync's delivery binds it. Control: a write under the
// local data/ (a different prefix) produces none at the foreign prefix's
// head. Mutation: match an absolute prefix against the bare
// (peer-relative) event path → no version; red.
func TestREV_FOREIGN_PREFIX_FIRES(t *testing.T) {
	f := newAutoVersionFixture(t)
	other, err := crypto.Generate()
	if err != nil {
		t.Fatal(err)
	}
	prefix := "/" + string(other.PeerID()) + "/data/"
	f.enableTracking(t, prefix)
	f.enableAutoVersion(t, prefix, nil)

	f.putEntity(t, "data/local", "test/doc", map[string]string{"v": "local"})
	if _, ok := f.head(prefix); ok {
		t.Fatal("control: a write under the local data/ produced a version at the foreign prefix's head")
	}

	f.putEntity(t, prefix+"note", "test/doc", map[string]string{"v": "1"})
	h, ok := f.head(prefix)
	if !ok {
		t.Fatal("REV-FOREIGN-PREFIX-FIRES: a write under /{other}/data/ produced no version at this peer's head")
	}
	v := f.loadVersion(t, h)
	if _, found, err := tree.TrieGet(f.cs, v.Root, "note"); err != nil || !found {
		t.Errorf("REV-FOREIGN-PREFIX-FIRES: the version's trie does not bind note (%v)", err)
	}
}

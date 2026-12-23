package tree

import (
	"errors"
	"fmt"
	"testing"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// Roots of formatFixture(n), captured from BuildTrie BEFORE the format-naming
// variants existed (workbench-go CG-08j-1), each under a process whose home
// format was the row's. They pin that BuildTrie's output did not move, and
// they are the answer BuildTrieFormat must reach from the OTHER home.
var formatGoldenRoots = map[byte]map[int]string{
	hash.AlgorithmSHA256: {
		0:   "006a22fe736e2fc785166138fc5694b508f1df0c0db87746e9e89a62253ac94997",
		1:   "005ab80d6f4e3652140d26c2abfd8468a1238831b3469296834732f58f246611e7",
		200: "0044afea65c3387cce81bf0d6cbd8e31cfa7ed4a07fcadc811958baae59362e22c",
	},
	hash.AlgorithmSHA384: {
		0:   "0140ab15805aa600fc0b9a7d904571623ec4575adae8b71fbf8807f1b7fbbfccc6af54d9133402deee7b3488e94a1bf3c5",
		1:   "017ea993802a7c376b2c9a95664d82651511b2bacc48cbea62ddc72604406ac6aa9589b3e196df9e77e673d9b007c717e2",
		200: "01fc548e8f5ec34660a7dfdbf66385d61d1f6f19ae683ff336aade25bf0fcfa15d2457ac761e3ff3e6507f637aeacd8981",
	},
}

// formatFixture is n bindings k000… whose values are SHA-256 hashes of fixed
// bytes. The values are the caller's leaves and stay SHA-256 in every trie
// format: the builder does not re-derive them. n=200 forces bucket promotion,
// so interior nodes and link hashes are exercised.
func formatFixture(t *testing.T, n int) []Binding {
	t.Helper()
	out := make([]Binding, 0, n)
	for i := 0; i < n; i++ {
		h, err := hash.OfBytes(hash.AlgorithmSHA256, []byte(fmt.Sprintf("leaf-%03d", i)))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, Binding{Path: fmt.Sprintf("k%03d", i), Hash: h})
	}
	return out
}

// withHome sets the process's authoring format for the rest of the test.
// No test in this package runs in parallel.
func withHome(t *testing.T, alg byte) {
	t.Helper()
	prev := entity.DefaultHashAlgorithm()
	entity.SetDefaultHashAlgorithm(alg)
	t.Cleanup(func() { entity.SetDefaultHashAlgorithm(prev) })
}

func otherFormat(alg byte) byte {
	if alg == hash.AlgorithmSHA256 {
		return hash.AlgorithmSHA384
	}
	return hash.AlgorithmSHA256
}

func formatName(alg byte) string {
	if alg == hash.AlgorithmSHA256 {
		return "sha256"
	}
	return "sha384"
}

// recordingStore records the hash of every entity Put, so a test sees every
// node a build authored — intermediate nodes no longer reachable from the
// final root included.
type recordingStore struct {
	*store.MemoryContentStore
	puts []entity.Entity
}

func newRecordingStore() *recordingStore {
	return &recordingStore{MemoryContentStore: store.NewMemoryContentStore()}
}

func (s *recordingStore) Put(e entity.Entity) (hash.Hash, error) {
	h, err := s.MemoryContentStore.Put(e)
	if err == nil {
		e.ContentHash = h
		s.puts = append(s.puts, e)
	}
	return h, err
}

// requireAllNodesIn fails unless every entity the build Put is a trie node in
// alg, and every node reachable from root (by link) is in alg. Returns the
// number of links followed, so a caller can require interior nodes.
func requireAllNodesIn(t *testing.T, cs *recordingStore, root hash.Hash, alg byte) int {
	t.Helper()
	if len(cs.puts) == 0 {
		t.Fatal("no node was stored")
	}
	for _, e := range cs.puts {
		if e.Type != types.TypeTreeSnapshotNode {
			t.Fatalf("stored a %q; a trie build stores only nodes", e.Type)
		}
		if e.ContentHash.Algorithm != alg {
			t.Fatalf("stored node %s is format 0x%02x, want 0x%02x", e.ContentHash, e.ContentHash.Algorithm, alg)
		}
	}
	links := 0
	var walk func(h hash.Hash)
	walk = func(h hash.Hash) {
		if h.Algorithm != alg {
			t.Fatalf("reachable node %s is format 0x%02x, want 0x%02x", h, h.Algorithm, alg)
		}
		node, ok := LoadTrieNode(cs, h)
		if !ok {
			t.Fatalf("reachable node %s does not load", h)
		}
		for _, entry := range node.Data {
			if entry.IsLink() {
				links++
				walk(*entry.Link)
			}
		}
	}
	walk(root)
	return links
}

// TestBuildTrieAtTheHomeFormatIsUnchanged: BuildTrie still authors in the
// process's home format and reaches the roots it reached before the
// format-naming variants existed.
func TestBuildTrieAtTheHomeFormatIsUnchanged(t *testing.T) {
	for _, home := range []byte{hash.AlgorithmSHA256, hash.AlgorithmSHA384} {
		for _, n := range []int{0, 1, 200} {
			t.Run(fmt.Sprintf("home=%s/n=%d", formatName(home), n), func(t *testing.T) {
				withHome(t, home)
				cs := newRecordingStore()
				root, err := BuildTrie(cs, formatFixture(t, n))
				if err != nil {
					t.Fatal(err)
				}
				if got, want := fmt.Sprintf("%x", root.Bytes()), formatGoldenRoots[home][n]; got != want {
					t.Fatalf("BuildTrie root moved:\n got  %s\n want %s", got, want)
				}
				requireAllNodesIn(t, cs, root, home)
			})
		}
	}
}

// TestBuildTrieFormatIgnoresTheHomeFormat is CG-08j-1: a peer whose home is
// one format builds the root another format's home would build, with every
// node it stores — and every link inside them — in the named format. The
// value hashes come back exactly as given: they are the caller's.
func TestBuildTrieFormatIgnoresTheHomeFormat(t *testing.T) {
	for _, named := range []byte{hash.AlgorithmSHA256, hash.AlgorithmSHA384} {
		for _, n := range []int{0, 1, 200} {
			home := otherFormat(named)
			t.Run(fmt.Sprintf("named=%s/home=%s/n=%d", formatName(named), formatName(home), n), func(t *testing.T) {
				withHome(t, home)
				cs := newRecordingStore()
				bindings := formatFixture(t, n)
				root, err := BuildTrieFormat(cs, bindings, named)
				if err != nil {
					t.Fatal(err)
				}
				if got, want := fmt.Sprintf("%x", root.Bytes()), formatGoldenRoots[named][n]; got != want {
					t.Fatalf("BuildTrieFormat root is not the %s-home root:\n got  %s\n want %s", formatName(named), got, want)
				}
				links := requireAllNodesIn(t, cs, root, named)
				if n == 200 && links == 0 {
					t.Fatal("n=200 produced no interior node; the fixture no longer exercises links")
				}
				got, err := CollectAllBindings(cs, root, "")
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != len(bindings) {
					t.Fatalf("read back %d bindings, built %d", len(got), len(bindings))
				}
				for _, b := range bindings {
					if got[b.Path] != b.Hash {
						t.Fatalf("binding %q: read back %s, built %s (values are not re-derived)", b.Path, got[b.Path], b.Hash)
					}
				}
				if entity.DefaultHashAlgorithm() != home {
					t.Fatal("BuildTrieFormat changed the process's home format")
				}
			})
		}
	}
}

// TestBuildTrieForPrefixFormatIgnoresTheHomeFormat: the location-index entry
// point carries the named format through to BuildTrieFormat.
func TestBuildTrieForPrefixFormatIgnoresTheHomeFormat(t *testing.T) {
	for _, named := range []byte{hash.AlgorithmSHA256, hash.AlgorithmSHA384} {
		t.Run(formatName(named), func(t *testing.T) {
			withHome(t, otherFormat(named))
			kp, _ := crypto.Generate()
			li := store.NewNamespacedIndex(store.NewMemoryLocationIndex(), string(kp.PeerID()))
			const prefix = "bundle/"
			for _, b := range formatFixture(t, 200) {
				if err := li.Set(prefix+b.Path, b.Hash); err != nil {
					t.Fatal(err)
				}
			}
			cs := newRecordingStore()
			root, err := BuildTrieForPrefixFormat(cs, li, kp.PeerID(), prefix, named)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := fmt.Sprintf("%x", root.Bytes()), formatGoldenRoots[named][200]; got != want {
				t.Fatalf("BuildTrieForPrefixFormat root:\n got  %s\n want %s", got, want)
			}
			requireAllNodesIn(t, cs, root, named)
		})
	}
}

// TestTriePutRemoveFormatIgnoreTheHomeFormat: the incremental pair in a named
// format reaches BuildTrieFormat's root for the surviving set — through
// promotions on put and CHAMP collapses on remove — authoring only that format.
func TestTriePutRemoveFormatIgnoreTheHomeFormat(t *testing.T) {
	for _, named := range []byte{hash.AlgorithmSHA256, hash.AlgorithmSHA384} {
		t.Run(formatName(named), func(t *testing.T) {
			withHome(t, otherFormat(named))
			cs := newRecordingStore()
			all := formatFixture(t, 200)
			var root hash.Hash
			var err error
			for _, b := range all {
				if root, err = TriePutFormat(cs, root, b.Path, b.Hash, named); err != nil {
					t.Fatal(err)
				}
			}
			for _, b := range all[:150] {
				if root, err = TrieRemoveFormat(cs, root, b.Path, named); err != nil {
					t.Fatal(err)
				}
			}
			requireAllNodesIn(t, cs, root, named)
			want, err := BuildTrieFormat(store.NewMemoryContentStore(), all[150:], named)
			if err != nil {
				t.Fatal(err)
			}
			if root != want {
				t.Fatalf("put 200, remove 150: root %s, BuildTrieFormat of the 50 = %s", root, want)
			}
		})
	}
}

// TestTrieFormatRefusesARootInAnotherFormat: an incremental update in a named
// format does not build on a root in another one — that would give a root in
// the named format over sub-nodes in the other. Nothing is stored.
func TestTrieFormatRefusesARootInAnotherFormat(t *testing.T) {
	withHome(t, hash.AlgorithmSHA256)
	cs := newRecordingStore()
	root384, err := BuildTrieFormat(cs, formatFixture(t, 200), hash.AlgorithmSHA384)
	if err != nil {
		t.Fatal(err)
	}
	before := cs.Len()
	cases := []struct {
		name string
		op   func() (hash.Hash, error)
	}{
		{"put", func() (hash.Hash, error) {
			return TriePutFormat(cs, root384, "new", root384, hash.AlgorithmSHA256)
		}},
		{"remove", func() (hash.Hash, error) {
			return TrieRemoveFormat(cs, root384, "k000", hash.AlgorithmSHA256)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.op()
			if !errors.Is(err, ErrTrieFormatMismatch) {
				t.Fatalf("err = %v, want ErrTrieFormatMismatch", err)
			}
			if !got.IsZero() {
				t.Fatalf("returned root %s alongside the refusal", got)
			}
			if cs.Len() != before {
				t.Fatalf("store grew %d → %d on a refused update", before, cs.Len())
			}
		})
	}
}

// TestBuildTrieFormatRefusesAFormatItDoesNotRun: a format code this build
// does not run is an error, never a trie in some other format. Nothing is
// stored.
func TestBuildTrieFormatRefusesAFormatItDoesNotRun(t *testing.T) {
	cs := newRecordingStore()
	root, err := BuildTrieFormat(cs, formatFixture(t, 5), 0x7f)
	if err == nil {
		t.Fatalf("BuildTrieFormat(0x7f) = %s, want an error", root)
	}
	if cs.Len() != 0 {
		t.Fatalf("stored %d entities for an unrunnable format", cs.Len())
	}
}

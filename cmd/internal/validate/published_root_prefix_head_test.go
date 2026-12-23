package validate

import "testing"

// v9 samples served keys by stride, so it reaches the publisher's own head
// path whenever the key count puts the stride there. That one binding is
// always an earlier head, so v9 must not compare its hash; every other path,
// including the head path in another peer's namespace, still is compared.
func TestPublishersOwnHeadIsOnlyThePublishersHeadPath(t *testing.T) {
	const pub, other = "PubPeer", "OtherPeer"
	cases := []struct {
		peer, path string
		want       bool
	}{
		{pub, "system/peer/published-root", true},
		{other, "system/peer/published-root", false},
		{pub, "system/peer/published-root/x", false},
		{pub, "system/signature/00ab", false},
		{pub, "app/data", false},
	}
	for _, c := range cases {
		if got := publishersOwnHead(c.peer, c.path, pub); got != c.want {
			t.Errorf("publishersOwnHead(%q, %q) = %v, want %v", c.peer, c.path, got, c.want)
		}
	}
}

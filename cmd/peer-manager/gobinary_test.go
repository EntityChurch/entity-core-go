package main

import "testing"

// A per-file start (GOFLAGS=-tags=spike_perfile) builds into its own
// directory, never over the default binary a running peer of the same tree
// was started from; the default keys as the tree alone, as before.
func TestGoBinaryKey_GOFLAGSIsPartOfTheKey(t *testing.T) {
	const tree = "/home/x/entity-core-go"
	def, pf := goBinaryKey(tree, ""), goBinaryKey(tree, "-tags=spike_perfile")
	if def == pf {
		t.Fatalf("the default and the per-file build share %s: one rebuilds the other's binary", def)
	}
	if goBinaryKey(tree, "") != def || goBinaryKey("/other/tree", "") == def {
		t.Fatal("the key is not a function of the tree")
	}
}

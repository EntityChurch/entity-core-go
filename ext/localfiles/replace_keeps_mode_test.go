package localfiles

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// TestAReplacingWriteKeepsTheFilesMode is workbench -08-e CG-08e-1: both
// write paths into a mount replace the file by temp-write and rename, and
// each set a literal 0644 after it, so a 0755 file lost its executable bit
// on every sync write. The replaced file's mode now carries; a new file
// takes 0644.
func TestAReplacingWriteKeepsTheFilesMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	chunk, err := types.ContentChunkData{Payload: []byte("#!/bin/sh\necho two\n")}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := types.ContentBlobData{TotalSize: uint64(len("#!/bin/sh\necho two\n")), ChunkSize: 1 << 20, Chunks: []hash.Hash{chunk.ContentHash}}.ToEntity()
	if err != nil {
		t.Fatal(err)
	}
	get := func(h hash.Hash) (entity.Entity, bool) { return chunk, h == chunk.ContentHash }

	for _, tc := range []struct {
		name  string
		write func(string) error
	}{
		{"atomicWriteFile", func(p string) error { return atomicWriteFile(p, []byte("#!/bin/sh\necho two\n")) }},
		{"streamReassembleToFile", func(p string) error { return streamReassembleToFile(get, blob, p) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			exe := filepath.Join(dir, "run.sh")
			if err := os.WriteFile(exe, []byte("#!/bin/sh\necho one\n"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(exe, 0755); err != nil {
				t.Fatal(err)
			}
			if err := tc.write(exe); err != nil {
				t.Fatal(err)
			}
			if info, _ := os.Stat(exe); info.Mode().Perm() != 0755 {
				t.Fatalf("a 0755 file after a replacing write: %v, want 0755 (CG-08e-1)", info.Mode().Perm())
			}
			fresh := filepath.Join(dir, "new.txt")
			if err := tc.write(fresh); err != nil {
				t.Fatal(err)
			}
			if info, _ := os.Stat(fresh); info.Mode().Perm() != 0644 {
				t.Fatalf("a new file: %v, want 0644", info.Mode().Perm())
			}
		})
	}
}

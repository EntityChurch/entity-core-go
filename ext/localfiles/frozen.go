// Frozen 2026-12-13. DOMAIN-LOCAL-FILES is superseded by
// EXTENSION-HOST-FILESYSTEM; the live code is ext/hostfilesystem, and
// entity-peer serves host/filesystem only. This package stays, unchanged, so
// entity-workbench-go (which builds against this tree) keeps its disk-backed
// folder running, as arch -13-p asks, until HOST-FILESYSTEM DRAFT 2 names how
// a folder and a root are kept the same (proposal Am. 4 §15.3). Nothing new is
// built here; a fix that matters goes to ext/hostfilesystem first. Taken
// since: watchedWalk (a directory copied in lost its first files).

package localfiles

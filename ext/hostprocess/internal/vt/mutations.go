package vt

// Mutations, each switched on by its build tag (mut_*.go) so a row can be
// shown red under it. §23.4 names the three.
var (
	// mutPrivateSequences: the screen written in sequences outside §23.1's
	// set (the alternate buffer by 1047, the cursor by a C1 CSI).
	mutPrivateSequences bool
	// mutWholePenErase: an erase carries the whole pen, not the background
	// alone (§23.2).
	mutWholePenErase bool
	// mutDropPendingWrap: the screen places a cursor waiting to wrap at the
	// last column and does not make it wait (§23.1, §23.3).
	mutDropPendingWrap bool
	// mutNoNewLineMode: the screen does not write SM 20 while new-line mode
	// is on (Am. 13 §24).
	mutNoNewLineMode bool
)

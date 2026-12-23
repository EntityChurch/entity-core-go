package hostprocess

// Mutations, each switched on by its build tag (mut_*.go), so the rows of
// Am. 11 §22.10 can be shown red under the defect each names.
var (
	// mutNoResizeItem: a resize is applied and no item is logged (PROC-29).
	mutNoResizeItem bool
	// mutSameSizeLogged: a resize to the size in effect is applied and
	// logged (PROC-29).
	mutSameSizeLogged bool
	// mutNoAnswer: the bridge answers none of the program's questions
	// (PROC-30).
	mutNoAnswer bool
	// mutNoScreenAtDrop: no screen is bound before oldest rises (PROC-31).
	mutNoScreenAtDrop bool
	// mutNoScreenAtEnd: no screen is bound when the log ends (PROC-32).
	mutNoScreenAtEnd bool
	// mutScreenAfterHead: at a drop the head is bound before the screen,
	// so a reader can find the screen below the oldest it read (22.4 ①).
	mutScreenAfterHead bool
	// mutPageOverCut: a read is one item however long, so a page can pass
	// cut.max_bytes (append log Am. 2 §10.1).
	mutPageOverCut bool
)

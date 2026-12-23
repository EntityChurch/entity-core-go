package localfiles

import "log"

// testHandler is NewHandler for a test peer, which keeps no state on disk:
// its own state is declared empty (SetOwnState), so roots can be configured.
func testHandler(logger *log.Logger) *Handler {
	h := NewHandler(logger)
	if err := h.SetOwnState(); err != nil {
		panic(err)
	}
	return h
}

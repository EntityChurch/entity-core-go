package hostfilesystem

import "log"

// testHandler is NewHandler for a test peer, which keeps no state on disk:
// its own state is declared empty (SetExclusions), so roots can be configured.
func testHandler(logger *log.Logger) *Handler {
	h := NewHandler(logger)
	if err := h.SetExclusions(); err != nil {
		panic(err)
	}
	return h
}

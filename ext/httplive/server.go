// Package httplive implements the §5 / §4.x http live transport — POST
// EXECUTE → EXECUTE-RESPONSE over HTTP, half-duplex, no server-push.
// Per PROPOSAL-EXTENSION-NETWORK-TRANSPORT-FAMILY §5 + cohort handoff
// §10 (Chunk D) + EXTENSION-NETWORK v1.4 Amendment 3 §6.5.2c
// (arch ruling, commit 4583a65).
//
// Wire shape (per Amendment 3): a POST request body carries ONE bare
// ECF-encoded envelope — NO inner 4-byte length prefix. HTTP's own
// Content-Length / chunked framing delimits the body. The TCP wire
// codec's length prefix MUST NOT be applied here. This matches
// V7 §1.6: "the 4-byte length prefix is the default TCP framing;
// other transports define their own framing and limits." HTTP
// already frames the body; an inner prefix gives two disagreeing
// length authorities AND breaks fetch/curl/CDN/proxy composition —
// which is the entire reason this transport exists.
//
// ⛔ Live `http` is FENCED (arch ROUTING-2026-11-16-h §2, G-16f-2). Core
// §4.0 runs every session over a channel binding whose transport is an
// ordered byte stream, and NETWORK §6.5.2c does not say how the binding's
// flights cross separate POSTs, so landed text gives this attachment no
// handshake. Until NETWORK's redesign every POST is answered with an
// envelope carrying 501 unsupported_operation, whatever its operation —
// the same behaviour at go, rust and py. This server used to run the
// pre-0.8.3.26 hello → nonce → authenticate across POSTs correlated by an
// X-Entity-Session header; that handshake is retired, and so is the
// session store it needed. http-poll (§6.5.3) has no session and is
// untouched: a poll handler mounted beside this one still serves.

package httplive

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

// Server wraps the existing protocol.Dispatcher with an HTTP POST
// surface. One server can be Handler-mounted at any URL path; the
// path is operator choice per cohort handoff §10.1 G1.
type Server struct{}

// NewServer constructs the fenced live endpoint. The dispatcher is not
// consulted: no request on this attachment reaches it (see the package
// doc). It is kept in the signature so the endpoint's wiring does not move
// when NETWORK's redesign gives it a session again.
func NewServer(_ *protocol.Dispatcher) *Server {
	return &Server{}
}

// fenceMessage is the refusal's message, saying why and where to go.
const fenceMessage = "this peer's live `http` attachment cannot run the §4.0 session exchange: §4.0 requires an ordered reliable byte stream and EXTENSION-NETWORK §6.5.2c does not define how the binding's flights cross separate POSTs. Dial over tcp or websocket; http-poll is unaffected."

// ServeHTTP implements http.Handler. POST-only — every other method
// returns 405 per §5.2 ("Every execute is a point-in-time live ask;
// lookups aren't safe to cache as fresh. GET is not a verb of EXECUTE
// — it belongs to http-poll").
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Read the request body as a bare ECF envelope per Amendment 3 —
	// HTTP's Content-Length / chunked framing delimits it; NO inner
	// 4-byte length prefix.
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	// wire.DecodeFrame is the receive boundary every other attachment runs:
	// well-formed, then canonical over the WHOLE envelope, then the decode.
	// A response names only an envelope that passed it (carried-request
	// DRAFT 6 §3a): ecf.Decode alone admitted a non-canonical wrapper, and
	// DispatchEnvelope would have named it.
	reqEnv, err := wire.DecodeFrame(body)
	if err != nil {
		http.Error(w, "decode envelope: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := reqEnv.ValidateAll(); err != nil {
		http.Error(w, "validate envelope: "+err.Error(), http.StatusBadRequest)
		return
	}

	// The fence: every POST that passed the receive boundary is refused
	// 501 unsupported_operation in an envelope, naming the request_id it
	// read, or "" when it read none (§3.3, 0.8.3.29 D-8).
	respEnv, err := refusal(reqEnv)
	if err != nil {
		http.Error(w, "encode refusal: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Encode the response envelope as a bare ECF body per Amendment 3.
	respBytes, err := ecf.Encode(respEnv)
	if err != nil {
		http.Error(w, "encode response: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/cbor")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}

// refusal is the fence's EXECUTE-RESPONSE: 501 unsupported_operation,
// carrying the request's request_id if its root is an EXECUTE that has one.
func refusal(req entity.Envelope) (entity.Envelope, error) {
	requestID := ""
	if req.Root.Type == types.TypeExecute {
		if d, err := types.ExecuteDataFromEntity(req.Root); err == nil {
			requestID = d.RequestID
		}
	}
	errEnt, err := types.ErrorData{Code: "unsupported_operation", Message: fenceMessage}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	resultRaw, err := ecf.Encode(errEnt)
	if err != nil {
		return entity.Envelope{}, err
	}
	resp, err := types.ExecuteResponseData{RequestID: requestID, Status: 501, Result: resultRaw}.ToEntity()
	if err != nil {
		return entity.Envelope{}, err
	}
	return entity.NewEnvelope(resp, nil), nil
}

// ListenAndServe binds to addr and serves the §5 surface at urlPath.
// Blocks until ctx is canceled or the listener returns. Operators
// typically run this in a goroutine alongside the peer's TCP listener.
func (s *Server) ListenAndServe(ctx context.Context, addr, urlPath string) error {
	if urlPath == "" {
		urlPath = "/entity"
	}
	mux := http.NewServeMux()
	mux.Handle(urlPath, s)
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return ctx.Err()
	case err := <-errCh:
		if err == http.ErrServerClosed {
			return nil
		}
		return fmt.Errorf("http listener: %w", err)
	}
}

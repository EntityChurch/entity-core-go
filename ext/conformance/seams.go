package conformance

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/types"
)

// The declared seams (core post-0.8.3.25 rev 6 §7, GUIDE-CONFORMANCE §7a at
// the fold; rev 7 R-3). Like echo and dispatch-outbound they are registered
// only in conformance mode, so with the mode off every operation under
// system/validate/ is 404 handler_not_found. With it on they are authorized
// like any other handler, by a capability covering system/validate/* — which
// the floor and the `default` entry never confer (the dispatcher's mint
// strips it) — and they run over state the instance is prepared to discard:
// the harness ends the instance by restarting it from clean state.
const (
	// PatternClock — system/validate/clock: read, step, elapse, discard.
	PatternClock = "system/validate/clock"
	// PatternDiscoveryDial — system/validate/discovery-dial: dial.
	PatternDiscoveryDial = "system/validate/discovery-dial"
)

// ClockSeam is what system/validate/clock drives: the peer's F, R and D.
type ClockSeam interface {
	SeamRead() (f, r, d uint64)
	SeamStep(deltaMs int64)
	SeamElapse(ms uint64)
	SeamDiscard() (discarded int, r uint64)
}

// ClockHandler implements system/validate/clock. K-21 and K-24 are driven
// through its four operations and a restart, and through nothing else.
type ClockHandler struct {
	seam func() ClockSeam
}

// NewClockHandler returns the clock seam over the ClockSeam seam() returns
// (resolved per call, so it can be wired after the peer is built).
func NewClockHandler(seam func() ClockSeam) *ClockHandler { return &ClockHandler{seam: seam} }

func (*ClockHandler) Name() string { return "validate/clock" }

func (*ClockHandler) Manifest() types.HandlerManifestData {
	any := types.HandlerOperationSpec{InputType: "primitive/any", OutputType: "primitive/any"}
	return types.HandlerManifestData{
		Pattern: PatternClock,
		Name:    "validate/clock",
		Operations: map[string]types.HandlerOperationSpec{
			"read": any, "step": any, "elapse": any, "discard": any,
		},
	}
}

// ClockRead is `read`'s result, and the clock part of the others'.
type ClockRead struct {
	F uint64 `cbor:"f"`
	R uint64 `cbor:"r"`
	D uint64 `cbor:"d"`
}

// ClockDiscardResult is `discard`'s result.
type ClockDiscardResult struct {
	Discarded uint64 `cbor:"discarded"`
	R         uint64 `cbor:"r"`
}

func (h *ClockHandler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	seam := h.seam()
	if seam == nil {
		return handler.NewErrorResponse(503, "service_unavailable", "system/validate/clock: no clock is wired")
	}
	var p map[string]cbor.RawMessage
	if len(req.Params.Data) > 0 {
		if err := ecf.Decode(req.Params.Data, &p); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "system/validate/clock: params must be a map: "+err.Error())
		}
	}
	read := func() (*handler.Response, error) {
		f, r, d := seam.SeamRead()
		return handler.NewResponse(200, "primitive/any", ClockRead{F: f, R: r, D: d})
	}
	switch req.Operation {
	case "read":
		return read()
	case "step":
		var delta int64
		if err := cbor.Unmarshal(p["delta_ms"], &delta); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "step: delta_ms must be a signed integer")
		}
		seam.SeamStep(delta)
		return read()
	case "elapse":
		var ms uint64
		if err := cbor.Unmarshal(p["ms"], &ms); err != nil {
			return handler.NewErrorResponse(400, "invalid_params", "elapse: ms must be an unsigned integer")
		}
		seam.SeamElapse(ms)
		return read()
	case "discard":
		n, r := seam.SeamDiscard()
		return handler.NewResponse(200, "primitive/any", ClockDiscardResult{Discarded: uint64(n), R: r})
	}
	return handler.NewErrorResponse(501, "unsupported_operation",
		fmt.Sprintf("system/validate/clock: operation %q not supported", req.Operation))
}

// DiscoveryDialer makes one discovery dial to address and decides it with
// decide on the received peer_id (core rev 6 #6). It reports the peer_id the
// responder proved and whether the dial was accepted.
type DiscoveryDialer func(ctx context.Context, address string, decide func(crypto.PeerID) bool) (crypto.PeerID, bool, error)

// DiscoveryDialHandler implements system/validate/discovery-dial: `dial
// {address, accept}` makes the peer dial address as a discovery dial, with
// the decision "accept iff the received peer_id is in accept", and answers
// {peer_id, accepted}. The check set's responder at address observes whether
// authenticate arrives (K-17). It is an outbound dial aimed by its caller —
// the class of dispatch-outbound — so it is never reachable on the floor.
type DiscoveryDialHandler struct {
	dial DiscoveryDialer
}

// NewDiscoveryDialHandler returns the discovery-dial seam over dial.
func NewDiscoveryDialHandler(dial DiscoveryDialer) *DiscoveryDialHandler {
	return &DiscoveryDialHandler{dial: dial}
}

func (*DiscoveryDialHandler) Name() string { return "validate/discovery-dial" }

func (*DiscoveryDialHandler) Manifest() types.HandlerManifestData {
	return types.HandlerManifestData{
		Pattern: PatternDiscoveryDial,
		Name:    "validate/discovery-dial",
		Operations: map[string]types.HandlerOperationSpec{
			"dial": {InputType: "primitive/any", OutputType: "primitive/any"},
		},
	}
}

// DiscoveryDialParams is `dial`'s input.
type DiscoveryDialParams struct {
	Address string   `cbor:"address"`
	Accept  []string `cbor:"accept"`
}

// DiscoveryDialResult is `dial`'s result.
type DiscoveryDialResult struct {
	PeerID   string `cbor:"peer_id"`
	Accepted bool   `cbor:"accepted"`
}

func (h *DiscoveryDialHandler) Handle(ctx context.Context, req *handler.Request) (*handler.Response, error) {
	if req.Operation != "dial" {
		return handler.NewErrorResponse(501, "unsupported_operation",
			fmt.Sprintf("system/validate/discovery-dial: operation %q not supported", req.Operation))
	}
	if h.dial == nil {
		return handler.NewErrorResponse(503, "service_unavailable", "system/validate/discovery-dial: no dialer is wired")
	}
	var p DiscoveryDialParams
	if err := ecf.Decode(req.Params.Data, &p); err != nil || p.Address == "" {
		return handler.NewErrorResponse(400, "invalid_params", "dial: {address, accept} required")
	}
	if _, _, err := net.SplitHostPort(p.Address); err != nil {
		return handler.NewErrorResponse(400, "invalid_params", "dial: address must be host:port")
	}
	accept := make(map[string]bool, len(p.Accept))
	for _, a := range p.Accept {
		accept[a] = true
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	pid, accepted, err := h.dial(dctx, p.Address, func(pid crypto.PeerID) bool { return accept[string(pid)] })
	if err != nil && pid == "" {
		return handler.NewErrorResponse(502, "bad_gateway", "dial: "+err.Error())
	}
	return handler.NewResponse(200, "primitive/any", DiscoveryDialResult{PeerID: string(pid), Accepted: accepted})
}

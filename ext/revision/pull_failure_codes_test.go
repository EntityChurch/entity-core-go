package revision

// H-14 (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-
// NAMES-ITS-PREFIX §3k.1, §3n.2): a failed pull says which party failed and
// how. One row per remedy; on every one no reference is written. go answered
// every row but the last 502 remote_fetch_failed, and the last 502
// incomplete_fetch, until 2026-12-10.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/handler"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

func pullErr(t *testing.T, p *revPair) (uint, types.ErrorData) {
	t.Helper()
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	ed, _ := types.ErrorDataFromEntity(resp.Result)
	if _, ok := p.remoteRef(t); ok {
		t.Error("a failed pull wrote a reference")
	}
	return resp.Status, ed
}

func remoteWithOneVersion(t *testing.T) (*revPair, hash.Hash) {
	t.Helper()
	p := newRevPair(t)
	storeEntity(t, p.remote, "data/a", "test/document", map[string]string{"k": "1"})
	return p, p.commitRemote(t)
}

// REV-PULL-REFUSED: the remote refuses this peer's fetch 403
// capability_denied. 502 remote_refused carries the remote's status and code,
// and never its message. Control: the same remote serving everything merges.
func TestPullFailure_RemoteRefusedCarriesItsStatusAndCode(t *testing.T) {
	p, _ := remoteWithOneVersion(t)
	const theirs = "the remote's own words"
	p.wrap = func(op string, _ entity.Entity, resp *handler.Response) *handler.Response {
		if op != "fetch" {
			return resp
		}
		r, _ := handler.NewErrorResponse(403, "capability_denied", theirs)
		return r
	}
	st, ed := pullErr(t, p)
	if st != 502 || ed.Code != "remote_refused" || ed.RemoteStatus == nil || *ed.RemoteStatus != 403 || ed.RemoteCode != "capability_denied" {
		t.Fatalf("refused: %d %+v, want 502 remote_refused {remote_status: 403, remote_code: capability_denied}", st, ed)
	}
	if strings.Contains(ed.Message, theirs) {
		t.Errorf("remote_refused passed on the remote's message: %q", ed.Message)
	}

	p.wrap = nil
	resp := p.do(t, p.h, p.local, "pull", types.RevisionPullParamsData{Prefix: "data/", Remote: p.remoteID()})
	if resp.Status != 200 {
		t.Fatalf("control: the same remote serving everything answered %d %s", resp.Status, errCode(t, resp))
	}
}

// REV-PULL-UNREACHABLE: no answer. The transport's code passes through as
// itself, status and code unchanged, for a request that was sent; a dial that
// reached no responder sent nothing and answers 503 service_unavailable
// (kept-version §3o.1, the first edge). Before §3o.1 go answered it
// connection_broken, which says a session was open and broke.
func TestPullFailure_NoAnswerIsTheTransportsCode(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{&handler.TransportError{Code: handler.CodeRecvTimeout, Err: errors.New("deadline")}, handler.CodeRecvTimeout},
		{&handler.TransportError{Code: handler.CodeConnectionBroken, Err: errors.New("closed")}, handler.CodeConnectionBroken},
		{errors.New("remote connection to x: dial tcp: connection refused"), "service_unavailable"},
	} {
		p, _ := remoteWithOneVersion(t)
		p.local.Execute = func(context.Context, string, string, entity.Entity, ...handler.ExecuteOption) (*handler.Response, error) {
			return nil, c.err
		}
		if st, ed := pullErr(t, p); st != 503 || ed.Code != c.want {
			t.Errorf("%v: %d %s, want 503 %s", c.err, st, ed.Code, c.want)
		}
	}
}

// Not attempted: a dial-only pull with nothing open answers 503
// no_open_connection, as itself, never a failed pull.
func TestPullFailure_NotAttemptedIsItself(t *testing.T) {
	p, _ := remoteWithOneVersion(t)
	p.local.Execute = func(context.Context, string, string, entity.Entity, ...handler.ExecuteOption) (*handler.Response, error) {
		return handler.NewErrorResponse(503, handler.CodeNoOpenConnection, "dial-only")
	}
	if st, ed := pullErr(t, p); st != 503 || ed.Code != handler.CodeNoOpenConnection || ed.RemoteStatus != nil {
		t.Fatalf("not attempted: %d %+v, want 503 no_open_connection", st, ed)
	}
}

// The remote answered, malformed: a fetch answer that is not the declared
// envelope, and an error answer with no code, are §6.12's protocol_error.
func TestPullFailure_AMalformedAnswerIsProtocolError(t *testing.T) {
	raw, _ := ecf.Encode(map[string]any{"x": 1})
	notEnvelope, _ := entity.NewEntity("primitive/any", cbor.RawMessage(raw))
	for name, answer := range map[string]*handler.Response{
		"not the envelope":      {Status: 200, Result: notEnvelope},
		"an error with no code": {Status: 403, Result: notEnvelope},
	} {
		p, _ := remoteWithOneVersion(t)
		a := answer
		p.wrap = func(op string, _ entity.Entity, resp *handler.Response) *handler.Response {
			if op != "fetch" {
				return resp
			}
			return a
		}
		if st, ed := pullErr(t, p); st != 502 || ed.Code != "protocol_error" {
			t.Errorf("%s: %d %s, want 502 protocol_error", name, st, ed.Code)
		}
	}
}

// REV-PULL-WITHHELD: the remote answers fetch-entities and serves none of
// what its own version declares. 502 incomplete_walk naming the first hash
// withheld and the trie node that declared it.
func TestPullFailure_WithheldIsIncompleteWalk(t *testing.T) {
	p, v := remoteWithOneVersion(t)
	rv, _ := loadVersion(p.remote, v)
	leaf, _ := p.remote.LocationIndex.Get("data/a")
	p.wrap = func(op string, _ entity.Entity, resp *handler.Response) *handler.Response {
		if op != "fetch-entities" {
			return resp
		}
		r, _ := types.RevisionFetchEntitiesResultData{}.ToEntity()
		env, _ := entity.Envelope{Root: r}.ToEntity()
		return &handler.Response{Status: 200, Result: env}
	}
	st, ed := pullErr(t, p)
	if st != 502 || ed.Code != "incomplete_walk" || ed.MissingHash != leaf || ed.DeclaredBy != rv.Root {
		t.Fatalf("withheld: %d %+v, want 502 incomplete_walk missing %s declared by %s", st, ed, leaf, rv.Root)
	}
}

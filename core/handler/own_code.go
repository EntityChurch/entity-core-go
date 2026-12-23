package handler

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/store"
	"go.entitychurch.org/entity-core-go/core/types"
)

// ErrOwnCodeWriteDenied is a write a handler's own code made that its grant
// does not cover (core -C Amendment 8 §14). Nothing was written.
var ErrOwnCodeWriteDenied = errors.New("own_code_write_denied: the handler's grant does not cover this write")

// GrantPath is where a handler's own grant is bound (core/peer
// createHandlerGrants).
func GrantPath(pattern string) string { return "system/capability/grants/" + pattern }

// OwnCodeContext is the context a handler's own code writes through when it
// runs with no dispatch: a hook, a sweep, a timer, a recovery (core -C
// Amendment 8 §14; §6.8 *Autonomous writes*). It is never the peer's own act:
// only the peer's own code is peer-level, and code a handler runs is that
// handler's, whether or not it dispatches.
//
// Its authority is the handler's grant, read now from GrantPath(pattern). Every
// write and removal through its LocationIndex is judged against that grant as
// system/tree put on the path, before it binds: one not covered is
// ErrOwnCodeWriteDenied and nothing is written. A handler with no grant (it
// declared no scope) writes nothing. A grant that does not cover what a hook
// must write is a finding about the grant (arch B-515), declared in the
// handler's manifest, never a reason to mark the write as the peer's.
//
// One write no grant makes legitimate for own code: under
// system/capability/revocations/ it binds a marker at an unbound path and
// never unbinds or replaces one. A marker is the only revocation authority
// (core §5.1), so unbinding one restores what it revoked, and core §6.2
// *Writing policy entries* rates authority over that prefix as
// administration. No extension's text has a hook un-revoke anything, and
// the grants IDENTITY's and ROLE's hooks need cover the whole prefix
// (go -10-g), so the grant alone would not stop one.
//
// The context carries no caller capability, and it is not OriginPeer, so a
// caller-serving check it reaches refuses (NoAuthority); ActAuthority is the
// grant, and every write is attributed to it.
//
// localIdentity is this peer's system/peer hash: the grant is verified as
// dispatch verifies it (capability.VerifyHandlerGrant), so a grant written at
// the path that this peer did not sign authorizes nothing. Zero only in a test
// context with no identity wired, where dispatch skips it too.
func OwnCodeContext(cs store.ContentStore, li store.LocationIndex, local crypto.PeerID, localIdentity hash.Hash, pattern string) *HandlerContext {
	grant := loadOwnGrant(cs, li, localIdentity, pattern)
	return &HandlerContext{
		Origin:            OriginRequest,
		Store:             cs,
		LocationIndex:     &ownCodeIndex{inner: li, judge: ownCodeJudge(grant, local)},
		LocalPeerID:       local,
		LocalIdentityHash: localIdentity,
		HandlerPattern:    pattern,
		HandlerGrant:      grant,
		SubDispatchGrant:  grant,
	}
}

// IsOwnCodeContext reports a context OwnCodeContext built.
func IsOwnCodeContext(hctx *HandlerContext) bool {
	if hctx == nil {
		return false
	}
	_, ok := hctx.LocationIndex.(*ownCodeIndex)
	return ok
}

func loadOwnGrant(cs store.ContentStore, li store.LocationIndex, localIdentity hash.Hash, pattern string) entity.Entity {
	if cs == nil || li == nil {
		return entity.Entity{}
	}
	h, ok := store.DurableIndex(li).Get(GrantPath(pattern))
	if !ok {
		return entity.Entity{}
	}
	dcs, dli := store.DurableContent(cs), store.DurableIndex(li)
	ent, ok := dcs.Get(h)
	if !ok {
		return entity.Entity{}
	}
	if !localIdentity.IsZero() {
		if err := capability.VerifyHandlerGrant(ent, types.LocalSignaturePath(ent.ContentHash), localIdentity, dcs, dli); err != nil {
			return entity.Entity{}
		}
	}
	return ent
}

// ownCodeJudge is the one test every own-code write passes: the grant, read
// in the local frame (a handler grant is this peer's root), covers system/tree
// put on path. A marker bound through RevokeCapability (operation
// capability.RevokeTreeOperation) is a revoke, and a grant covering
// system/capability revoke on its path covers it too: that is the least grant
// an extension that only ever adds markers declares (EXTENSION-ROLE draft R4;
// arch -10-s G-10g-1), and tree put there is administration (core §6.2). An
// absent or undecodable grant covers nothing.
func ownCodeJudge(grant entity.Entity, local crypto.PeerID) func(path, op string) error {
	deny := func(path, _ string) error {
		return fmt.Errorf("%w: %s", ErrOwnCodeWriteDenied, path)
	}
	if grant.ContentHash.IsZero() {
		return deny
	}
	capData, err := types.CapabilityTokenDataFromEntity(grant)
	if err != nil {
		return deny
	}
	return func(path, op string) error {
		if capability.CheckPathPermission("put", path, capData, "system/tree", local, local) {
			return nil
		}
		if op == capability.RevokeTreeOperation && isRevocationMarkerPath(path) &&
			capability.CheckPathPermission("revoke", path, capData, "system/capability", local, local) {
			return nil
		}
		return deny(path, op)
	}
}

// ownCodeIndex judges every write before it reaches inner; reads pass
// through, with their error channels.
type ownCodeIndex struct {
	inner store.LocationIndex
	judge func(path, op string) error
}

// opOf is the operation a write's mutation context names, "" with none.
func opOf(ctx *store.MutationContext) string {
	if ctx == nil {
		return ""
	}
	return ctx.Operation
}

// isRevocationMarkerPath reports a path under system/capability/revocations/,
// in any namespace.
func isRevocationMarkerPath(path string) bool {
	_, bare := store.SplitNamespace(path)
	return strings.HasPrefix(bare, capability.RevocationsRoot+"/")
}

// judgeBind is judge plus the marker rule for a write that binds h at path:
// a marker path may be bound only while unbound (or to the hash it already
// binds). A read that fails cannot say, and refuses.
func (x *ownCodeIndex) judgeBind(path, op string, h hash.Hash) error {
	if err := x.judge(path, op); err != nil {
		return err
	}
	if !isRevocationMarkerPath(path) {
		return nil
	}
	cur, ok, err := store.GetChecked(x.inner, path)
	if err != nil {
		return fmt.Errorf("%w: %s: the marker's current binding could not be read: %v", ErrOwnCodeWriteDenied, path, err)
	}
	if ok && cur != h {
		return fmt.Errorf("%w: %s: a handler's own code never replaces a revocation marker", ErrOwnCodeWriteDenied, path)
	}
	return nil
}

// judgeUnbind is judge plus the marker rule for a write that unbinds path:
// own code never unbinds a revocation marker.
func (x *ownCodeIndex) judgeUnbind(path, op string) error {
	if err := x.judge(path, op); err != nil {
		return err
	}
	if isRevocationMarkerPath(path) {
		return fmt.Errorf("%w: %s: a handler's own code never unbinds a revocation marker", ErrOwnCodeWriteDenied, path)
	}
	return nil
}

func (x *ownCodeIndex) Set(path string, h hash.Hash) error {
	if err := x.judgeBind(path, "", h); err != nil {
		return err
	}
	return x.inner.Set(path, h)
}

func (x *ownCodeIndex) Remove(path string) (hash.Hash, bool, error) {
	if err := x.judgeUnbind(path, ""); err != nil {
		return hash.Hash{}, false, err
	}
	return x.inner.Remove(path)
}

func (x *ownCodeIndex) CompareAndSwap(path string, expected, h hash.Hash) error {
	if err := x.judgeBind(path, "", h); err != nil {
		return err
	}
	return x.inner.CompareAndSwap(path, expected, h)
}

func (x *ownCodeIndex) CompareAndRemove(path string, expected hash.Hash) error {
	if err := x.judgeUnbind(path, ""); err != nil {
		return err
	}
	return x.inner.CompareAndRemove(path, expected)
}

func (x *ownCodeIndex) SetWithContext(path string, h hash.Hash, ctx *store.MutationContext) (*store.CascadeResult, error) {
	if err := x.judgeBind(path, opOf(ctx), h); err != nil {
		return nil, err
	}
	if cw, ok := x.inner.(store.ContextualWriter); ok {
		return cw.SetWithContext(path, h, ctx)
	}
	return nil, x.inner.Set(path, h)
}

func (x *ownCodeIndex) RemoveWithContext(path string, ctx *store.MutationContext) (hash.Hash, bool, *store.CascadeResult, error) {
	if err := x.judgeUnbind(path, opOf(ctx)); err != nil {
		return hash.Hash{}, false, nil, err
	}
	if cw, ok := x.inner.(store.ContextualWriter); ok {
		return cw.RemoveWithContext(path, ctx)
	}
	h, ok, err := x.inner.Remove(path)
	return h, ok, nil, err
}

func (x *ownCodeIndex) SetIfWithContext(path string, expected, h hash.Hash, ctx *store.MutationContext) (*store.CascadeResult, error) {
	if err := x.judgeBind(path, opOf(ctx), h); err != nil {
		return nil, err
	}
	if cw, ok := x.inner.(store.ConditionalWriter); ok {
		return cw.SetIfWithContext(path, expected, h, ctx)
	}
	return nil, store.ErrConditionalUnsupported
}

func (x *ownCodeIndex) RemoveIfWithContext(path string, expected hash.Hash, ctx *store.MutationContext) (*store.CascadeResult, error) {
	if err := x.judgeUnbind(path, opOf(ctx)); err != nil {
		return nil, err
	}
	if cw, ok := x.inner.(store.ConditionalWriter); ok {
		return cw.RemoveIfWithContext(path, expected, ctx)
	}
	return nil, store.ErrConditionalUnsupported
}

func (x *ownCodeIndex) Get(path string) (hash.Hash, bool)        { return x.inner.Get(path) }
func (x *ownCodeIndex) Has(path string) bool                     { return x.inner.Has(path) }
func (x *ownCodeIndex) List(prefix string) []store.LocationEntry { return x.inner.List(prefix) }
func (x *ownCodeIndex) LenPrefix(prefix string) int              { return x.inner.LenPrefix(prefix) }

func (x *ownCodeIndex) GetErr(path string) (hash.Hash, bool, error) {
	return store.GetChecked(x.inner, path)
}

func (x *ownCodeIndex) ListErr(prefix string) ([]store.LocationEntry, error) {
	return store.ListChecked(x.inner, prefix)
}

func (x *ownCodeIndex) PathsBinding(h hash.Hash) ([]string, error) {
	return store.PathsBinding(x.inner, h)
}

func (x *ownCodeIndex) BindsHash(h hash.Hash) (bool, error) { return store.BindsHash(x.inner, h) }

// OwnCode is OwnCodeContext for a hook that runs on every write (CLOCK's
// advancement, HISTORY's recorder): it keeps the context it built and builds
// a new one only when the hash bound at GrantPath(pattern) changes, so a
// write costs one index read rather than a signature verification. It judges
// exactly what a fresh OwnCodeContext would: the grant is read from the same
// path and verified the same way when it is first seen.
type OwnCode struct {
	cs            store.ContentStore
	li            store.LocationIndex
	local         crypto.PeerID
	localIdentity hash.Hash
	pattern       string

	mu    sync.Mutex
	bound hash.Hash
	has   bool
	ctx   *HandlerContext
}

// NewOwnCode is an OwnCode over li for the handler at pattern.
func NewOwnCode(cs store.ContentStore, li store.LocationIndex, local crypto.PeerID, localIdentity hash.Hash, pattern string) *OwnCode {
	return &OwnCode{cs: cs, li: li, local: local, localIdentity: localIdentity, pattern: pattern}
}

// Context is the own-code context for the grant bound now.
func (o *OwnCode) Context() *HandlerContext {
	var bound hash.Hash
	var has bool
	if o.li != nil {
		bound, has = store.DurableIndex(o.li).Get(GrantPath(o.pattern))
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ctx == nil || has != o.has || bound != o.bound {
		o.ctx = OwnCodeContext(o.cs, o.li, o.local, o.localIdentity, o.pattern)
		o.bound, o.has = bound, has
	}
	return o.ctx
}

// Index is Context().LocationIndex: the index every own-code write goes through.
func (o *OwnCode) Index() store.LocationIndex { return o.Context().LocationIndex }

// OwnGrantCovers reports whether the grant bound for the handler at pattern,
// read and verified exactly as OwnCodeContext reads it, covers every entry of
// want in the local frame (a handler grant is this peer's root; §6.2's subset
// relation, as `request` uses it). nil when it does. An absent, unverifiable
// or undecodable grant covers nothing, and says so: a handler that serves
// a surface only where its own grant reaches asks this before serving it
// (DOMAIN-LOCAL-FILES LF-2: a root its grant does not cover is not mounted).
func OwnGrantCovers(cs store.ContentStore, li store.LocationIndex, local crypto.PeerID, localIdentity hash.Hash, pattern string, want []types.GrantEntry) error {
	grant := loadOwnGrant(cs, li, localIdentity, pattern)
	if grant.ContentHash.IsZero() {
		return fmt.Errorf("%w: no verified grant is bound at %s", ErrOwnCodeWriteDenied, GrantPath(pattern))
	}
	if err := capability.WithinCaller(want, grant, local, local); err != nil {
		return fmt.Errorf("%w: the grant at %s does not cover it", ErrOwnCodeWriteDenied, GrantPath(pattern))
	}
	return nil
}

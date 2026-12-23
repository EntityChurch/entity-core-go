# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

A **tag is a release** ([ADR-0015]) — a docs or `AGENTS.md` change does not get
one. Conformance, not the version number, is the contract ([ADR-0012]): every
number below is pinned to the commit it was measured at.

## Versioning — three numbers, three jobs

Read this before writing a version anywhere in this repo.

| Number | What it is | Where it lives |
|---|---|---|
| **`0.y.z`** | **This module's own release.** 3-field SemVer, forward-only from the published `v0.8.0`. | the git tag, the headings below, `ext/go.mod`, `cmd/go.mod`, README §Module paths |
| **`v7.NN`** | **The protocol revision we implement.** Carried out-of-band, never in the version. | README, `--profile core`, flag help, `docs/STATUS.md` |
| **`N · 0F · 0S · 0W @ <commit>`** | **What we measured.** Conformance is the contract, not the version ([ADR-0012]). | `docs/STATUS.md`, README |

[ADR-0002] (accepted ecosystem-wide 2026-06-16) chose 3-field SemVer and put the
spec/conformance level out-of-band **specifically so these cannot be conflated**:
a version that encodes the spec level confuses *which spec level an implementation
targets* with *the implementation's own release*. So:

- **We do not adopt another repo's number.** `entity-core-protocol` cuts its own
  releases; those are the spec's version, not ours. Our repos share a fleet cut
  *date*, not a fleet *number*, and the numbers are expected to diverge.
- **There is no 4th digit.** Go enforces this for us — the module resolver parses
  `vMAJOR.MINOR.PATCH` and nothing else, so `v0.8.2.1` is not a resolvable module
  version at all.
- **A cut is one edit across every site**, because a `replace` hides a stale
  `require` from us and from nobody else: an external consumer resolves
  `.../cmd@vX` and gets its `require` lines *without* its `replace` lines, so a
  `cmd` cut that still requires the previous `core` publishes a build that only
  works inside this workspace. `cmd/internal/hygiene/version_test.go` gates both
  halves — the SemVer shape, and lockstep between the newest heading here and
  every module declaration.

**Why each cut picked its field, on the record rather than in someone's head.**
Pre-1.0 SemVer puts breaking changes in the MINOR field, so every release so far
has moved the MINOR: `0.9.0` because the §5.4 matcher stopped self-matching a bare
prefix, `assoc` began answering `index_out_of_range` where it answered
`type_mismatch`, `fold` gained an error accumulator instead of short-circuiting,
the default per-handler self-grant widened to the peer-wildcard form, and `ext/`
grew from 8 packages to 28; `0.10.0` and `0.11.0` for the reasons their own
sections state.
A PATCH would claim backward-compatible fixes only, which in each case is false.
(`entity-core-py` independently reached `0.9.0` for an unrelated reason — a fourth
workspace package. Same number, different derivation; do not read either as a
fleet version. The fleet shares a cut **date**, never a number.)

## [Unreleased]

Development lands on `dev`; `master` carries the last release.

## [0.12.0] — 2026-12-21

Implements `ENTITY-CORE-PROTOCOL` 0.8.5.

### Changed in ways that can break an existing caller

- **`system/revision` implements `EXTENSION-REVISION` 4.2: each path merges
  by its own frontier, and an open conflict is a record inside the versioned
  prefix.** An open conflict at `p` is bound at `.conflicts/{p}` within the
  prefix, so it travels in every version and every peer holding the version
  holds it. `system/revision/conflict` is `{path, frontier, shown}`: each
  frontier write names the version that wrote `p` and the entity it bound
  (absent for a delete), and `shown` is what the display binds at `p`. The
  0.11.0 record, with its `caller_side`, and the peer-local conflict store
  are gone: which write is the reader's own is computed. A conflict closes on
  any write to its unit (the path, its record, or a kept copy), and `resolve`
  does that in one act. The merge rule is read from the state
  (`.merge-rule`), never from a merge base, and neither a per-call value nor
  peer-local configuration decides a path a sync merge decided. The
  `merge_order` configuration member is retired: a config carrying it is not
  refused, and it is not read. At a prefix's top level, `.conflicts` and
  `.merge-rule` are reserved.

- **`system/revision/conflict` publishes `frontier` as an array of
  `primitive/any`.** A frontier write is a CBOR map inside the record, not an
  entity type, so the type's hash matches the other implementations.
  (`ext/revision`.)

- **A failed `system/revision` `pull` says which party failed and how;
  `502 remote_fetch_failed` and `502 incomplete_fetch` are retired.** No
  answer from the remote is the transport's own code (`503 recv_timeout`,
  `503 connection_broken`); a pull that never reached it is
  `503 no_open_connection`. A remote that answered an error is
  `502 remote_refused`, carrying `remote_status` and `remote_code`
  (`types.ErrorData.RemoteStatus`, `RemoteCode`), never the remote's message.
  An error with no code, or an answer that is not the envelope the operation
  declares, is `502 protocol_error`. A remote that did not serve what its own
  history declares is `502 incomplete_walk`, with `missing_hash` and
  `declared_by`.

- **`system/revision` `fetch`, `pull` and `push` take a remote only as a
  canonical peer id**, and refuse anything else `400 invalid_params` before
  anything is dialed or bound. Before, `fetch` and `pull` admitted another
  spelling of a peer id, which could never be proven by the responder and
  failed at the dial, and `push` bound any string, separators and dot
  segments included.

- **A three-way field merge reads a key one side removed as absent, never as
  `null`.** Before, such a key merged as `key: null`, and a side setting a key
  to `null` that the other removed merged silently instead of conflicting.
  Each side's values are kept as its own bytes, data that is not a CBOR map
  gets no field merge, and a dry run stores nothing.

- **An inbound EXECUTE whose `chain_depth` is past the ceiling is refused
  `429 bounds_exceeded`**, after authorization and before the handler runs.
  Before, the ceiling was applied only to sub-dispatches this peer made, so
  such a request was served.

- **`system/compute` stores a closure or entity that an array binding holds
  by its bare hash, never inline.** A stored `compute/scope` is the
  environment of every closure over it, so its hash changes for any scope
  with such an array, and with it the environment those closures name. Before,
  go put the whole entity in the scope, and named an environment no other
  implementation computes.

- **`system/role` `define` under a chain whose delegation caveats deny is
  refused `403 capability_denied` before it writes anything**, with or
  without assignees. Before, the definition was written and the cascade that
  re-derives assignees' tokens was skipped, which left every assignee on the
  old definition's token indefinitely.

- **A handler's own writes, made outside any request (a hook, a sweep, a
  timer, a recovery), are judged against that handler's grant before they
  bind** (`handler.NewOwnCode`). A write the grant does not cover, as
  `system/tree` `put` on the path, is refused with
  `handler.ErrOwnCodeWriteDenied` and nothing is written. Before, such writes
  were checked against nothing, and in the identity, role, revision and peer
  code several of them were made as the peer's own act, often on data another
  party had sent.

- **`peer.WithSeedPolicyFromFile` refuses a file whose grant carries
  `allowances` or `constraints`**, by panicking with the entry and key named,
  as it does for a file it cannot read. A `null` value is read as absent.
  Before, the file was parsed without error and both keys were dropped, so a
  grant meant to be narrowed started the peer without its limits.
  `peer.WithSeedPolicy` is unchanged.

- **`system/revision` `fetch` and `pull` take `since` as a list of versions,
  and `types.RevisionFetchParamsData.Since` and
  `types.RevisionPullParamsData.Since` are now `types.SinceList`.** A version
  is behind `since` when it is behind any member, and a member the responder
  cannot place is dropped alone. A pull passes the commits under the head it
  last took from that remote, not the head itself. When that head joined two
  heads with the same files, and the remote has since moved to a version
  joining more, the old one is an ancestor of nothing there, and the remote
  served its whole history again. A request carrying one hash, as earlier
  releases send it, is read as a one-member list. Requests are sent as a list.

- **`system/revision` reads `behind` and `ahead` by the commits under each
  head.** A head that joins commits with the same files is behind a head
  holding all of those commits, so a `merge` or `pull` from it fast-forwards
  where it used to commit a merge.

- **`host/filesystem` binds every file name in Unicode NFC, and refuses a
  request naming a path that is not NFC** with `400 malformed_resource`. A
  file the disk stores under another form of its name (`e` followed by a
  combining accent, say) is bound, listed, read and written under the NFC
  form, and a write reaches the file already there rather than creating a
  second one. A file name that is not valid UTF-8 is not bound. When two
  files on the disk have names with the same NFC form, the name stays bound
  to the file indexed first, neither file is changed, and a request that
  would reach the other answers `409 conflict`. Unbound names and
  collisions are kept in the root's disk-state record and logged, and a
  collision keeps the same file across a restart.

- **`system/revision` `merge` of two versions with the same files answers
  `converged_identical`, naming the version head moved to.** When the two
  heads have diverged but hold identical files, the merge no longer commits a
  new version joining the two heads. Head moves to the one version named by
  the commits that actually changed files under both heads: a commit already
  held when one covers the other, otherwise a version whose parents are those
  commits, which any peer covering the same commits computes identically.
  Nothing in the folder is rewritten. Two peers that follow each other now
  stop making versions once they hold the same commits; before, a burst of
  writes on both sides could leave them making versions without end. Every
  commit under either head stays in the history. `dry_run` answers the same
  and moves nothing.

- **`system/revision` `merge` no longer answers `oscillation_detected`, and a
  revision config's `oscillation_depth` is ignored.** The check could never
  fire: a merge's result names the local head as a parent, so it cannot be
  any version that came before that head. A config carrying
  `oscillation_depth` still decodes; a value below 2 is no longer refused
  (`config/oscillation-depth-below-minimum` is gone). A merge whose result
  has an earlier version's content and different parents is committed as a
  new version, as before.

- **`host/filesystem` `list` refuses params that are not a
  `host/filesystem/list-request`** with `400 invalid_params`. Send no params,
  or a `list-request`, for the first page. Before, `list` read no params, so a
  caller sending a placeholder (an empty map) was answered; now it is refused,
  so a paging cursor sent under the wrong type cannot silently return the
  first page again.

- **A deletion that arrives from another peer no longer deletes a file from
  disk.** It is moved, and only when the disk still holds what was deleted:
  `host/filesystem` moves it to `.entity/host-filesystem/recovery/` at the top
  of its root, `local/files` to `.entity-trash/`. Each keeps it 30 days by
  default (`SetTrashRetention`). A file changed on disk since it was bound is
  left in place and bound again. Before this, an unmounted share or a replaced
  folder on one peer could delete every replica's files with nothing kept.

- **`host/filesystem` never serves, lists, watches or writes a
  `.entity/host-filesystem/` directory, at any depth of a root**, whoever put
  it there: it is a root's own state. The rest of a `.entity/` directory, such
  as a project's `.entity/build.toml`, is served like any other file. A root
  holding a recovery directory from an earlier build (`.entity-trash/` or
  `.host-filesystem/trash/`) has it moved into the new one when it is
  configured, if the root is writable; until then the old name is not served.

- **`system/handler` `register` under a chain whose delegation caveats deny
  is clamped by that chain's `max_delegation_ttl` even when its grant scope is
  empty.** An empty scope is still admitted, as before, but the grant it
  stores now expires no later than the mint time plus the chain's least
  `max_delegation_ttl`, and a chain whose least `max_delegation_ttl` is 0
  refuses it `403 capability_expired`. Before, a denial dropped the bound and
  the grant had none.

- **After a restart, `host/filesystem` unbinds a file deleted from the disk
  while the peer was down**, at the root's next rescan, when the entity bound
  there is the one the peer last saw on that disk. A deletion of more than
  `max_unbind_fraction` of the root is still held for the owner. Before, a
  start knew nothing of what the disk had held, and such a file stayed bound
  until it was deleted again.
- **A capability grants what each of its entries grants, in any order.** An
  entry that covers a request and grants less for it no longer refuses or
  narrows an access a later entry grants: a `run` of a program only the
  second entry names is admitted, a query reaches the entry whose limit or
  type scope admits it, and a holder is admitted everything it could delegate.
  One entry still authorizes each access, and its terms apply whole. A grant
  whose earlier entry was meant to cap a later one no longer caps it; write
  the cap on the entry it caps.
- **`host/process` starts a process under a prefix its caller names, and
  its output has a subtree of its own.** `run` and `spawn` take as resource
  `host/process/` or a path under it ending in `/`; the record is created at
  `host/process/{prefix}{id}`, so a grant over `host/process/bob/*` reaches
  exactly the processes started there. A prefix at or under a record's path
  is `400 invalid_request`, and a repeated `idempotency_key` naming another
  prefix is `400 invalid_params`. The output log moves from
  `host/process/{id}/output` to `host/process-output/{prefix}{id}/output`, and
  the `log` an answer carries says so: a grant of `get` over `host/process/*`
  now lists processes without reading any terminal. The record's `id` stays
  the id the peer minted.
- **A terminal's output log records each resize, and a terminal has a
  screen.** `resize` puts an item `{channel: "resize", cols, rows}` in the
  log where the size took effect: bytes read before it precede the item, and
  bytes read after follow it. A resize to the size already in effect adds
  nothing. A reader of a terminal's bytes must accept an item with no
  `bytes` (`hostprocess.OutputItem.IsResize`). The record's `terminal`
  stays the size the process started at. `resize` now refuses `cols` or
  `rows` outside 1..65535 with `400 invalid_params`, as `spawn` already
  did. The peer keeps an emulator for each terminal and answers the
  program's questions to it itself, once: device attributes (`CSI c`,
  `CSI > c`), the status report (`CSI 5 n`) and the cursor position report
  (`CSI 6 n`, relative to the scroll region in origin mode). A client sends
  no automatic reply. Before the log drops a page, and when it ends, the
  peer binds `host/process-output/{prefix}{id}/screen` (type
  `host/process/screen`, `hostprocess.Screen`). It is the state after a
  named item of a named page, as VT bytes that rebuild it in a fresh
  terminal: the cells and up to 1000 lines of scrollback, the alternate
  screen and the normal one beneath it, the cursor with a pending wrap, the
  saved cursor, the pen, the scroll region, the modes, mouse reporting,
  bracketed paste, charsets, tab stops and the title, new-line mode among the
  modes. The bytes are 7-bit
  control functions from a small named set that terminals read alike, and
  an erase is written as filling with the background colour alone. A client
  attaching late writes the screen's bytes, then the log's items after its
  position.
- **A query names its scope.** `system/query/expression` gains `scope`:
  `"tree"` (absent) or `"content_store"` (any other value is
  `400 invalid_scope`). An entry carrying `allowances.scope: "content_store"`
  no longer makes a query that names no scope a content-store query: that
  query is a tree query, answered with tree-bound results. A client that wants
  content-store results names `scope: "content_store"`, and is refused
  `403 scope_not_authorized` when no entry allows it.
- **An evaluation is bounded at what it asks.** `eval` gains
  `params.max_depth`. An entry granting more than the peer's default
  operations or depth no longer raises an evaluation that does not ask for
  more: a caller that wants the larger depth names `max_depth`, and the
  larger budget `params.budget` and `bounds.budget`. An entry granting less
  no longer caps an evaluation another entry of the same capability admits.
- **Asking for more than a peer gives is read as asking for what it gives.**
  An `eval` whose budget or `max_depth` is above the peer's default, or a
  query whose `limit` is above the most a query returns, is now answered
  under the entry that grants that much, whichever order the capability
  lists its entries in. Before, no entry admitted such an ask, and the first
  entry applied: a capability listing a ten-step entry before an unlimited
  one ran the evaluation for ten steps.
- **A query whose `type_filter` names a type the entry's `type_scope`
  excludes is refused**, not filtered: `type_filter: "app/*"` under a
  `type_scope` that includes `app/*` and excludes `app/secret` is
  `403 type_not_authorized`. A query naming no `type_filter` is still
  filtered by the entry's `type_scope`.
- **`local/files` never reaches the peer's own state through a root, and a
  root is configured only once the peer has said where that state is.** A
  root may contain the peer's key material, store or configuration (a home
  directory, a data disk, `/`). A path that resolves to that state, or beneath
  it, is now refused by every operation as a path outside the root is
  (`403 path_traversal_rejected`, in the same words), whether named directly
  or through a link. A listing omits it, and a watch neither watches nor
  reports it. An embedder of `ext/localfiles` calls `Handler.SetOwnState`
  before `AddRoot` or `Load`, with every path the peer (or another peer on the
  host) reads or writes as itself, or with none for a peer that keeps no state
  on disk. Until it does, `AddRoot` and `Load` configure no root and return
  `ErrOwnStateUnknown`. `entity-peer` declares `~/.entity` and, under
  `--storage sqlite`, the database with its journal, write-ahead log and
  shared-memory files.
- **A mounted path binds a file-bundle entry, not `app/files/file`**
  (`APP-CONVENTION-FILES` Amendment 14). The local-files bridge binds a file
  as `app/file-bundle/file` `{content, ? executable: true}`, a link as
  `app/file-bundle/link` `{target}`, stored as written and never followed, and
  an empty directory as `app/file-bundle/directory` `{}`. `executable` is the
  owner-execute bit, read by a fresh stat where the file system was probed and
  keeps modes; elsewhere the flag already bound is kept. A file's size is its
  blob's `total_size`, and its time and media type are no longer in what is
  bound. Inside a person's folder (`files/{id}/`) they sit beside a new entry,
  once, as an `app/files/declaration` at
  `files/{id}/.folder/declared/{entry_hex}/{declaration_hex}`. Both keys are
  floor-format hex, so peers of different home formats name one path. A
  content-mode `write` naming a blob chunked otherwise binds the canonical
  blob of the same bytes; its result still names the caller's. A flag-only
  change is a write, and a re-save of the same bytes is not. The reverse write
  writes all three kinds: it applies the flag, creates the link and makes the
  directory.

  **What a reader must change:** code that reads a mounted path's binding as
  `app/files/file` reads nothing at a path this release binds. `AppFileData`
  is still read, from a peer that has not made this change and from records
  stored before it, and a stored `app/files/file` whose bytes are unchanged
  on the disk is rebound once as an entry on its next index, carrying its
  media type and time into the declaration. `read` and `write` results keep
  the `local/files/file` shape.

  Inside a person's folder, nothing at or below `.folder`, and no
  `.merge-rule` at the folder's top, is a file. The bridge never indexes
  either from the disk or writes either to it, and `read`, `write` and
  `delete` answer them `400 invalid_params`.
- **The peer's own act ends at the root** (`ENTITY-CORE-PROTOCOL` §6.8 row 3,
  §5.2 state (b)). A dispatch made with `LocalExecuteRequest.PeerOwnAct` and no
  capability now reaches its handler unchecked, as the peer's own act; it was
  refused `403`. Every sub-dispatch that handler makes is judged under the
  capability it supplies, else its own grant, and is no longer the peer's own
  act: a handler the peer started that sub-dispatches beyond its grant is
  refused `403 capability_denied`, where it passed every check before.
- **`system/tree:extract` has no `since`** (`EXTENSION-TREE` 4.19 §6.1; the
  parameter was withdrawn in 3.15). Extract filters by `paths` only;
  incremental transport is REVISION `fetch-diff`. A request that still carries
  `since` is answered as the same request without it, and the answers `404
  since_not_found`, `404 no_local_state`, `400 conflicting_filters` and `400
  scope_mismatch` are gone. In the Go API, `types.ExtractRequestData.Since` is
  removed.
- **`system/attestation:supersede` no longer tells a caller which attestations
  this peer holds** (`ENTITY-CORE-PROTOCOL` §6.8). `previous_hash` is admitted
  only when the previous attestation is carried in the request's `included`,
  or is bound at the request's resource path where the caller may `get` it;
  otherwise the answer is exactly the one for an attestation not held (`404
  previous_not_found`). A supplied previous attestation is accepted even when
  this peer never held it.
- **ROLE `assign` and `re-derive` are judged as a delegation from the caller's
  presented capability.** Where its delegation caveats forbid a child, `403
  capability_denied`, before any token is minted; otherwise the role-derived
  token sits as a child of the caller's leaf, carries the depth the chain
  leaves, and lives within its `max_delegation_ttl`. The role handler's grant
  bounds the token's lifetime only. IDENTITY controller caps minted at a
  caller's request are clamped the same way at their own mint; a re-applied
  `configure` reuses such a cap and never clamps it again.
- **A CONTINUATION `install` or `resume` whose `deliver_to` names another
  peer's inbox is `400 missing_deliver_token`**, before anything is stored or
  consumed (CONTINUATION §3.6a: the host mints only for an inbox it owns). At
  `resume` it is judged with the request, so a path holding no entry answers
  it too; `install` stored a continuation that could never deliver. `resume`
  refuses `400 not_suspended` an entry that does not satisfy
  `system/continuation/suspended`'s type, one with no `chain_id` included, and
  leaves it bound; such an entry was resumed on a newly generated `chain_id`.
  A result `deliver_token` is bounded by the delegation caveats of the
  capability it is minted at the request of: where they forbid a child, `403
  capability_denied`; otherwise the token carries the depth that remains and
  lives within the least `max_delegation_ttl`.
- **`system/type:validate` descends exactly 64 levels, and checks `map_of`
  keys.** A level is an `extends` link followed or a `type_ref` followed into a
  nested record; array, map and union steps are not levels. Past 64 the value
  is `valid: false` under the top-level member. Each array element and record
  member counted as a level, so values about half as deep were refused. A
  `map_of` key is checked against its `key_type` (`primitive/string` when none
  is declared), and a key of the wrong type is a violation (was `valid: true`).

- **A handler that resolves but cannot run here answers `501
  unsupported_operation`, after the caller's permission and the handler's own
  grant, and a dispatch to a path with no handler is `404 handler_not_found` on
  every road** (`ENTITY-CORE-PROTOCOL` §6.1 *No runnable body*, §6.8, §3.3).
  Three cases are one rule: no body bound and no `expression_path`; an
  `expression_path` bound to nothing; an expression this peer cannot evaluate.
  A caller whose capability does not cover the handler is refused `403
  capability_denied` first and learns nothing of its body. What changed on the
  wire: a handler with no body, no `expression_path`, no `internal_scope` and no
  grant answered `403 permission_denied`, and answers `501` (its absent grant
  admits nothing); one that declares an `internal_scope` and has no grant is
  still `403 permission_denied`. A recorded expression that is not an
  expression this peer evaluates answered `400 invalid_expression`, and answers
  `501`. An `expression_path` bound to nothing is judged before the evaluator
  runs, so a `deliver_to` request to such a handler is answered `501` rather
  than acknowledged. An in-process dispatch (`Dispatcher.DispatchLocalExecute`,
  a handler's `HandlerContext.Execute`) to a path with no handler answered `404
  not_found`, and answers `404 handler_not_found`, as the wire does.

- **`local/files` answers a target under no root mapping `404
  root_mapping_not_found` at every operation** (`DOMAIN-LOCAL-FILES` v1.4,
  Appendix A). `read`, `write`, `list`, `delete` and `get-request` answered
  `404 no_root_mapping`, a spelling the specification withdrew and no code set
  defines; `watch` already answered `root_mapping_not_found`. A `write` naming
  both `bytes` and `content` is `400 ambiguous_input`, and one naming neither is
  `400 missing_input`; both were `400 invalid_params`. A `bytes` member holding
  an empty byte string is present, and writes an empty file.

- **Every content blob is produced one way, so the same bytes are one blob
  whoever wrote them:** FastCDC at a 1 MiB target (`chunking: 1`), and empty
  content is `chunks: []`. Fixed-size production and the size tiers are gone,
  so every blob hash this peer produces changes once. **A blob carries
  `sizes`**, the length of each chunk in order, and a reader can seek by it. A
  blob whose `sizes` is missing, does not have one entry per chunk, or does not
  sum to `total_size`, or a chunk whose length is not its size, is malformed: a
  content-mode `local/files` write of one is `400 invalid_params`, and nothing
  is written. In the Go API, `types.ContentBlobData` gains `Sizes`, producers
  go through `content.BuildCanonical` / `StoreCanonical`, and readers through
  `content.DecodeWellFormed`; `content.ChunksCovering` selects the chunks a
  byte range needs. `types.MinChunkSize` and `types.MaxChunkSize` are gone, as
  their constants left EXTENSION-CONTENT 3.9 §10.1; the 64 KiB inline-include
  boundary, unchanged in value, is `types.InlineThreshold` (§10.1's
  `INLINE_THRESHOLD`).

- **An in-process sub-dispatch is judged under its own authority, never the
  capability of the caller that reached the dispatching handler.** Every check
  the child runs (path checks, `request`'s subset test, `revoke`, `configure`,
  `register`, the tree, history, query, subscription, compute, content, role,
  identity) reads the authority the sub-dispatch was made under: the capability
  the dispatching handler supplied, else its own grant. A handler whose grant is
  narrower than its caller's can no longer act on the caller's authority by
  sub-dispatching. The caller's capability is kept for attribution only
  (history's `caller_capability`). In the Go API, a child `HandlerContext`'s
  `CallerCapability` is that authority; the initiator is
  `PropagatedCallerCapability`, read through `AttributionCapability()`; and
  `ActAuthority` returns `SubDispatchGrant` before `CallerCapability`.
- **A capability minted at a caller's request passes on no more than the
  presented capability could delegate.** `system/capability:request`,
  `configure`, `system/handler:register`, the grant `authenticate` and `renew`
  deliver, and IDENTITY `configure` judge the mint as a delegation from the
  presented leaf: where its delegation caveats forbid a child, `403
  capability_denied`. A minted token carries the delegation depth the chain
  leaves, and `request`'s and `register`'s lifetimes are clamped within the
  least remaining lifetime of the chain. A `configure` whose `grants` is empty
  is never refused.
- **A COMPUTE closure runs with authority only if it reached the evaluation by
  a road with authority**: built from a lambda in a frame with authority,
  reached by hash in the supplied graph, or restored by `load_scope` from a
  binding that held it so. Its content hash confers nothing, so a closure that
  code without authority reproduces byte for byte runs with none. A captured
  environment is restored as it was bound, never decoded again from the stored
  scope, and an environment that is held but not admitted answers
  `scope_unreachable`, as one that is not held does.
- **A CONTINUATION `resume` is judged before it consumes the suspended entry.**
  A malformed request is `400 invalid_params` before the entry is read, and
  every refusal leaves the entry bound. A `resolution` (or suspended `params`)
  that is not a map is `400 invalid_params` (was `400 invalid_resolution`, a
  code no specification defines); maps merge with the resolution's keys
  winning. The resumed dispatch carries the suspended entry's `chain_id`, and
  each absent `bounds` member takes this peer's default. A `deliver_to` is
  given its delivery token before the entry is deleted; one this peer cannot
  mint for is refused and the entry kept.
- **`resume` and `abandon` name their target by the request's resource:** none
  is `400 path_required` (was `400 invalid_params`), two are `400
  ambiguous_resource` (`resume` consumed the first), and a pattern is `400
  malformed_resource` (was `404 not_found`).
- **`system/type:validate` descends every declared member type and fails
  closed.** A member whose type this peer does not hold is `valid: false`, a
  `structural` violation under the top-level member's name (was `valid:
  true`). A type that only extends a primitive validates as that primitive; a
  named type with no fields holds a bare record. A failure inside no member
  names `field: ""` (was `"data"` or `"type"`), and a narrowing violation names
  `field: "fields"`.
- **A refusal judged before dispatch, and a `503 session_closing`, to a
  request whose author is not the session's peer carry this peer's
  `system/peer`**, as the dispatch's own responses already did.
- **At the dialing end, `renew` counts against the session's peer** for the
  per-source limit; it counted every dialed session against one source. Either
  end of a session can send `renew`.
- **A sub-dispatch with no authority at all is `403 capability_denied`** (was
  `missing_handler_grant`, a code no specification defines).

- **A response to a request whose author is not the session's peer, or that
  carries `deliver_to`, carries this peer's `system/peer` in `included`**, so
  its reader can verify the response without the session.
- **`system/tree:put` answers the hash now bound at the path**, as a
  `system/hash` entity: the written entity's content hash, or the zero hash
  after a removal. It answered a `system/tree/put-result` map
  (`{content_hash}`, or `{removed: true}`). The value is the one a following
  conditional `put` names in `expected_hash`.
- **`system/type:validate` checks a member whose declared type is a record
  type against that type's fields**, and the elements of arrays and maps of
  one. A nested member of the wrong type, a missing required member inside it,
  or a value that is not a record where one is declared now answers
  `valid: false`, reported under the top-level member's name. These answered
  `valid: true`.
- **A request whose `params` hash is under a format this peer does not run is
  `400 unsupported_content_hash_format`** (was `400 invalid_request`), after
  every other member's type is judged: a request with another malformed member
  is still `400 invalid_request`.
- **A capability token that does not fully decode is refused in the chain
  step's passes, not before them.** Collecting a chain reads only each link's
  `parent`, and the request's leaf is read only for its `grantee` before the
  chain step. A link whose `expires_at`, `not_before` or `created_at` is not an
  unsigned integer is refused in the structural pass, so a `parent` under a
  format this peer does not run is now reported first: `400
  unsupported_content_hash_format` (was `403 capability_denied`). A link whose
  single-signature `granter` does not decode as a hash is refused where its
  granter is looked up, so an address elsewhere in the chain under a format
  this peer does not run is reported first: `400
  unsupported_content_hash_format` (was `403 capability_denied`).
- **Eight published type definitions change their content hash.**
  `system/handler` now publishes `expression` (`system/hash`, optional), the
  content hash `register` recorded. `system/deletion-marker` and
  `system/continuation/abandon-request` publish `fields: {}`, as their
  definitions write it, where the member was dropped. The attestation create
  and supersede requests, IDENTITY's three create and supersede requests and
  QUORUM's create request now describe the members their data carries; they
  published no fields. In the Go API, `types.TypeDefinition.Fields` encodes an
  empty map as `{}` and only a nil map as absent, and
  `TypeRegistry.ReflectType` inlines an untagged embedded struct's members,
  as the encoder does.
- **A capability chain is tested in §5.5's passes, in order.** Every link's
  structural tests (its type, M3, a scope pattern that canonicalizes to
  `NEVER_MATCH`) run before any link's address format is tested. The root's
  trust is tested before any link's signature, grantee or delegation. A chain
  with faults in two passes now answers the earlier pass's code: a structural
  fault anywhere with an unrun-format address elsewhere is `403
  capability_denied` (was `400 unsupported_content_hash_format`), and an
  untrusted root is `403 capability_denied` before a link's unresolvable
  grantee is reported.
- **A request is not the peer's own act because this peer authored it.** At
  `system/capability:configure`, IDENTITY `configure`, `system/signature:keep`,
  and the `deliver_to` of continuation `install` and `resume`, the peer's own
  act is the dispatch's explicit state, never the author. A request authored by
  this peer's identity that presents a capability is bounded by that capability
  like any caller's. An in-process dispatch that is neither the peer's own act
  nor carries a capability runs under the dispatching handler's own grant, and
  with neither is refused `403 capability_denied`. At `keep`, such a request
  takes the caller's road: a signer other than the author is `400
  invalid_params`. In the Go API, `capability.AtCallersRequest` is removed;
  `handler.HandlerContext.ActAuthority` and `AuthorityFrame` are added.
- **A delegation caveat restricts delegation from the link that carries it,
  not that link's own use.** A presented capability whose `delegation_caveats`
  carry a key this peer does not know, are not a map, or carry a known key of
  the wrong type is admitted for its own grants. Any link delegated from it is
  refused `403 capability_denied`. It was refused itself. In the Go API,
  `types.DelegationCaveats` decodes such a value without error and records what
  it could not read in its new `Unread` field. A value with `Unread` set does
  not encode.
- **Code a compute evaluation reads from the tree runs with no authority.** An
  expression reached through `compute/lookup/tree` is evaluated with no
  capability, no content-store allowance and no sealed set, and in an empty
  scope; a closure runs with the evaluation's authority only if this
  evaluation built it from supplied code or reached it by hash. A literal read
  from the tree still yields its value. Recursion through a tree path stops
  working: apply a lambda to itself, or reference it by hash.
- **Code without authority no longer resolves, by hash, what code with
  authority produced in the same evaluation.** Such code resolves by hash only
  what code without authority put into the content store. A scope captured
  under the evaluation's authority answers `not_found` to it, even though
  anyone who can guess its contents can compute its hash. A closure built under
  authority and passed to it as a value keeps its own bindings.
- **An installed compute subgraph runs the expression `install` audited.** A
  root path rebound to another expression is not run: the result path receives
  `compute/error{root_expression_changed}` and the subgraph freezes until it is
  re-installed.
- **An entity-native handler runs the expression `register` recorded.**
  `register` records the hash bound at `expression_path`; a dispatch that finds
  another binding there, or a binding where none was recorded, is refused `403
  permission_denied` without evaluating. Changing a handler's body is a
  `register`. A dispatch to an entity-native handler whose `expression_path` is
  unbound answers `501 unsupported_operation` (was `404 not_found`).
- **`install` admits a `compute/lookup/hash` with no path hint** when the grant
  entry that authorized the install carries `content_store_access: true` (the
  boolean `true` only). It answered `400 no_authorization_path`.
- **A frame cut by the sender's `CLOSE` ends the session with no byte.** It was
  answered with a signed `400 invalid_request`. A frame cut by the transport
  ending, with no `CLOSE`, is still answered `400 invalid_request`.
- **`system/handler/manifest` is published with no `extends`**, as its
  definition is written.
- **A remote dispatch whose send fails reports the transport's code.** The
  error a remote `Execute` returns when the session closes under the request,
  or the frame cannot be written, is a `*handler.TransportError` with code
  `connection_broken`; when the per-request deadline fires first, `recv_timeout`
  (ENTITY-CORE-PROTOCOL §6.12). `handler.TransportErrorCode` reads it.
  Its text now begins with the code. The outcome is unknown, and nothing
  resends the request.
- **`system/validate/dispatch-outbound` answers a sub-dispatch whose send
  failed with that send's code**, `503 connection_broken` or `503
  recv_timeout`, where it answered `502 reentry_dispatch_failed`.
- **A handshake mint revokes nothing.** When `authenticate`, `connect:renew` or
  the dialing end's grant mints a fresh token for a remote identity, every
  earlier token of that identity stays valid until it expires or is revoked; its
  issuance record is kept. A peer at 0.11.0 revoked the earlier token at the
  fresh mint, which ended it on every session using it, and ended what had been
  delegated from it, registered under it, or configured under it. A request
  under such a token, refused `403 capability_revoked` at 0.11.0, is admitted.
  To withdraw a remote, write its policy entry and then revoke every root
  `Peer.IssuedRootsFor` names for it.
- **`protocol.ReusableHandshakeToken` returns three values**, not four: the
  token, its signature, and whether it may be handed back. It no longer reports
  the token a fresh mint would replace.
- **`protocol.RevokeReplacedHandshakeToken` is removed.** Nothing revokes at a
  mint.
- **`system/type:validate` takes `type_name`**, not `type_path`. Absent, the
  entity's own type is used; with neither, the answer is `400 invalid_request`.
- **`system/capability:request` and `delegate` refuse an empty validity
  interval.** A mint whose `expires_at` would not be later than its `created_at`
  (`ttl_ms: 0`, or a presented capability already past its end) is `403
  capability_expired`, and nothing is stored. It minted an empty token before.
- **A resource-requiring operation refuses a single target ending in `/`** with
  `400 malformed_resource`: a trailing `/` names a listing, never a binding.
  `system/tree:put`, `register` and `unregister` among them; `system/tree:get`,
  which serves listings, is unchanged.
- **A listing shows a `system/deletion-marker` bound at a path** like any other
  binding. The live tree reads no entity's type; deletion is `put` with a null
  entity.
- **Refusal codes at the chain step.** A link whose granter's signature does not
  verify is `403 capability_denied` (it was `401 authentication_failed`). A
  signature that must be verified under a key type this peer does not verify,
  the author's or a link granter's, is `400 unsupported_key_type` (it was `401`).
- **The validity order.** A capability whose `created_at` is later than now plus
  the skew is `capability_not_yet_valid` whatever its interval; it was
  `capability_expired` when its interval was also empty or expired.
- **Every link of a capability chain must be a `system/capability/token`.** A
  presented capability, or any parent link its chain reaches, whose entity type
  is anything else is `403 capability_denied` at the chain step, before any
  signature is read, whatever its fields say. It was honored when its fields
  read as a token's and its signature verified, so a document or message a
  holder signed for another purpose could be presented as a delegation from
  them. The same holds for the chain a grant minted at a caller's request rests
  on: a handler whose stored chain has such a link is refused `403
  permission_denied` at dispatch.
- **A policy entry that does not decode grants nothing and suppresses
  `default`.** An entity bound at `system/capability/policy/{pattern}` that is
  not a `system/capability/policy-entry`, does not decode as one (its
  `minted_under` included), or is not held, still matches its pattern; it
  grants nothing beyond the floor. It was read as absent, so the identity fell
  back to `default`, which may grant more. Its `ttl_ms` still sets the floor
  token's lifetime when it decodes as an unsigned integer on an entity of the
  policy-entry type; any other `ttl_ms` is absent. `minted_under: null` is
  absent, and such an entry is live.
- **In-process dispatch hands a handler the grant entry dispatch matched.**
  `Dispatcher.DispatchLocalExecute` and every sub-dispatch a handler makes now
  set `HandlerContext.MatchingGrant` to the first entry of the capability's
  `grants` that passed the dispatch check, as a request received on the wire
  does, and that check reads the target handler's constraint values as the wire
  check does. `system/query` applied no constraints at all on this road, so a
  `type_scope` or `max_results` was not enforced; it now answers as on the wire
  (`403 type_not_authorized` for a type outside the entry's `type_scope`).
  `system/compute` reads its operation and depth limits from that entry instead
  of the tightest across every entry.
- **A capability that did not arrive in a chain must also be a
  `system/capability/token`.** The caller capability of an in-process dispatch,
  and the capability a `compute/apply` names, are refused when their entity
  type is anything else: `403 capability_denied` at dispatch, `permission_denied`
  in `compute/apply`, and a refusal at every handler's path check. They were
  honored when their fields read as a token's. The same holds for the chain an
  operation keeps for later: `system/continuation:install`, `subscribe` and
  `system/compute:install` refuse an embedded capability whose chain has a link
  of another type with `403 embedded_cap_unauthorized` and store nothing, and a
  stored subscription or compute installation whose chain has one is no longer
  live.
- **`system/compute:install` checks its reads and writes as tree accesses.** The
  paths an expression reads, its result path and the paths it writes must be
  covered by `system/tree` `get` or `put` in the caller's capability. A grant
  over `system/compute` alone no longer covers them. Compute's declared
  `max_scope` is now `system/tree` `get` and `put` over `/*/*`.
- **`compute/lookup/tree` is bounded by compute's serve bound** as well as the
  evaluation's capability, on explicit and reactive evaluation alike. An
  evaluation with no capability reads, and a `compute/apply` override is
  checked without a ceiling, only when the evaluation is the peer's own act;
  otherwise the answer is `permission_denied`.
- **A reactive re-evaluation stops when its installation's authority ends.**
  Before each re-evaluation the installation token is verified from what
  install stored: every link held and in its validity interval, none revoked,
  the root's issuance record held. If any of these fails, the result path gets
  `installation_grant_invalid` and the subgraph is frozen. Before, only expiry
  was read, so a revoked installation kept re-evaluating. Its operation budget
  is now the limit in the grant entry that authorized the install, not the
  tightest limit across every entry.
- **`register` mints under the authority its request runs under.** When a
  caller capability is present, the handler's grant is bounded by it and
  records it as `minted_under`, including when the author is this peer's own
  identity. A handler registering on its own behalf mints under its own grant.
  Only a dispatch marked as the peer's own act (`handler.OriginPeer`, with no
  capability) mints unbounded. Anything else is `403 capability_denied`. An
  in-process register with no capability and no origin used to mint unbounded.
- **A request missing `request_id`, `uri`, `operation` or `params` is
  `400 invalid_request`.** An absent `uri` answered `404 handler_not_found`
  and an absent `operation` `501 unsupported_operation`; the four are
  required, and an absent required member is refused before anything else
  is judged.

- **A stale `system/revision` `cherry-pick` or `revert` carries no
  `version`**, and names what was asked for. When head moved before anything
  was applied, the answer is `200 stale_local_head_retry` with no `version`
  member (none was made), `source` or `reverted` as the request named it.
  All three were sent as a zero hash.
- **`system/network` `close` sends no `close` request to the other peer.** It
  closes the session by the core's two-phase close: the requests the session
  admitted are answered, then it sends `CLOSE`. A peer that wants its
  subscriptions at the other end removed cancels them before it closes; the
  close `reason` is recorded locally only.
- **An inbox-relay declaration is looked up at a registry under the
  `system/relay` handler's grant** (`peerwiring.RemoteTreeInboxRelayResolver`).
  The lookup is checked as an outbound request of that handler, presenting the
  grant the registry delivered when this peer connected. A peer that runs no
  `system/relay` handler, or whose relay grant does not cover `system/tree`
  `get` on the declaration and its signature, looks nothing up there. The
  handler's manifest declares that `get`.
- **The `system/tree` handler holds a grant, and its root tracker writes
  under it**: `put` on `system/tree/root` and below it (`tree.OwnCodeScope`).
  A `tree.RootTracker` over a store where the tree handler holds no grant
  writes no root; a peer installs the grant at start. The tracker wrote the
  roots unchecked, and the tree handler held no grant.
- **`handler.PeerConfigAuthority` is `capability.PeerConfigAuthority`.**
- **A stored record arms only while it is the record its own operation last
  wrote.** A `system/continuation` record (and a join), a `system/compute`
  installation and a `system/subscription` record are acted on only if the
  handler's own write bound that exact record. A decrement, a round reset, a
  freeze or a renewal replaces it, and `unsubscribe` or a last execution
  consumes it. After that, the same bytes bound again by a `put` arm nothing:
  a continuation's count cannot be reset, a completed join round cannot fire
  again, a frozen installation cannot be revived, and a cancelled or renewed
  subscription is not re-armed at the next start. A record written by an
  earlier build carries no such mark and arms nothing: re-install it, or
  subscribe again.
- **`system/revision` `status` no longer walks history**, and it answers `200`
  where a remote pointer's history is cut. It used to answer `409
  shallow_history`. The relationship to a remote is observable where it is
  acted on, at `merge` and `pull`. **`merge` of two diverged heads whose only
  cut is a version both histories reach now merges**, with that version as its
  base. It used to answer `409 shallow_history`. A cut that only one side's
  history reaches still answers `409`, naming the smallest such version.

### Added

- **`peer.WithTreeEventSinkReportingLoss`: a tree-event consumer that is told
  when it misses an event.** Its hook runs for each event the sink loses,
  whether its own buffer was full or the head of the pipeline was
  (`store.NotifyingLocationIndex.SetDropHook`). The hook runs inside the tree
  write, so it must only mark and wake. `WithTreeEventSink` is unchanged.

- **`host/filesystem` keeps what it last saw on a root's disk across a
  restart**, in `.entity/host-filesystem/seen` (`hostfilesystem.SeenFileName`)
  under the root, which is never served or synced. A read-only root keeps
  none. `Handler.NoteEventsLost` is the reverse write's loss hook.

- **`tree.TrieLookup`: a binding and the trie node that names it.** It is
  `tree.TrieGet` that also returns the node whose bucket holds the key, so a
  reader that then fails to resolve the bound entity can report that node as
  the `declared_by` of its `502 incomplete_walk`, as EXTENSION-TREE §3.8
  defines it.

- **`ext/filebundle`: a file bundle's name, and a bundle read from a
  directory.** A file bundle is a set of files, each with its bytes and
  whether it is executable, plus links and empty directories, and nothing
  else: no times, owners or other permission bits. `filebundle.Name` gives a
  bundle the name another implementation computes for the same files, and
  refuses a set that is not a bundle (an entry below a file, a directory at
  the root, a `.` or `..` segment, a path that is not UTF-8), naming each
  failing path. `filebundle.LiftDir` reads a directory as it is on disk:
  links are kept as links and never followed, a file is executable when its
  owner-execute bit is set on a file system found to keep modes, and names
  are kept exactly as the disk spells them. Anything it cannot carry (a
  device, a FIFO, a name that is not UTF-8, a setuid bit) is left out and
  listed in the bundle's report. `filebundle.LiftDirSelected` does the same
  over the paths a caller chooses; a directory whose contents were all left
  out by the caller is not recorded as an empty directory.
  `filebundle.Listing` computes a bundle's directory listings, one per
  directory, so a reader can show one directory without reading the whole
  bundle: each child once, sorted by name, a file with its size and whether
  it is executable, a link with its target, a subdirectory by its own
  listing, and a directory of more than 1024 children split into pages of
  1024. `filebundle.ListDir` reads a directory back from a root listing.

- **`ext/repos`: repositories (the repository application convention).** A
  repository is a versioned folder plus a few records beside it: what the
  repository is called and which folder it versions, who made each version
  and what they said about it, a publisher's list of repositories, and a
  paged log. `repos.On(peer)` creates a repository from a directory,
  commits a directory to it (a file gone from the directory is gone from the
  version), and leaves the history alone when nothing changed. Which files
  a version holds is declared by the repository itself, in its record's
  `exclude` patterns, so every peer that commits to it chooses the same
  files: a version holds every file, link and empty directory of the folder
  that no pattern matches, and nothing is left out by any other rule (not a
  `.gitignore`, not a list of build directories). With no `exclude`,
  everything is versioned, `.git` included. `repos.ProposeExclude` suggests
  patterns from a folder's `.gitignore` when a repository is created, and
  lists the lines it could not translate. Names are kept as the disk spells
  them. Another peer reads the list, a repository's current
  version, its log (each version's author named only when that author's
  signature verifies), a version's files and a file's bytes. `repos.Judge`
  says whether an offered version is newer than the one held or only
  different. The records are byte-identical to the Rust implementation's for
  the same input. `repos.NewHandler` serves a repository file's bytes at
  `app/repos` `get-request`, to a caller whose grant covers the file's path.
  `revision.Relationship` answers whether one version descends from another.
  Every committed version also gets a signed listing record, and
  `Host.ListDir` lists a directory of a version from it, showing a file only
  after checking it against the version itself; a listing that disagrees with
  the version is set aside and the version is read in full instead, which
  gives the same answer.

- **`host/filesystem` `list` pages.** It takes an optional
  `host/filesystem/list-request` (`cursor`, `limit`) and returns the entries
  ascending by the bytes of their names, at most `limit` of them (256 by
  default, 1,000 at most), with `total` (the entries admitted) and a `cursor`
  when more remain. Pass the `cursor` back for the next page. A `cursor` is
  compared, never looked up, so one naming an entry that has since gone still
  works. `limit: 0` is `400 invalid_params`. A path that is not a directory is
  `404 directory_not_found`, and a directory the host refuses to read is
  `403 filesystem_refused`. Before, `list` returned every entry in one answer.

- **`capability.IssuedRootsFor` and `Peer.IssuedRootsFor`** name every
  unrevoked root a peer issued to an identity and holds, an expired one
  included: through its issuance record, or as the root of the chain a stored
  authority entry carrying `minted_under` rests on. Those entries are the ones
  at `capability.AuthorityHomes` in the peer's own namespace: handler grants,
  policy entries and IDENTITY's `peer_config`. An entity anywhere else is not
  read.
  They read no clock, so a root skipped as expired cannot come back after a
  withdrawal on a clock that steps back. Handshake tokens from either end,
  renewals, and the roots `system/capability:request` minted are named alike.
  A record or stored entry that cannot be read does not stop the naming: every
  root it could read is returned, with an error saying the list is incomplete.
  An entry that carries no `minted_under` is not read further, whatever else its
  data holds.
- **`capability.DecodeCapability`**: an entity read as a capability, refused
  unless its type is `system/capability/token`.
- **`capability.DecodePolicyEntry`, `capability.UnreadablePolicyEntry` and
  `capability.UndecodablePolicyEntry`**: the one reading of an entity bound at
  a policy path, what one that is not held resolves to, and what one that is
  held and does not decode resolves to.
- **`capability.StoredAuthorityLive`**: the one check that authority a handler
  stored is still live: held, every link a token and in its interval, none
  revoked, the root's issuance record held.
- **`HandlerContext.SubDispatchGrant`**: on an in-process sub-dispatch, the
  capability the dispatch check ran against.
- **`protocol.CreateSessionRenew`** builds a `connect:renew` for an established
  session: no author, no capability, empty params, under the session's active
  format.
- **A dial-only option on a dispatch, as an SDK feature of this library.** A
  dispatch started under `handler.ContextOpenConnectionOnly(ctx)` (passed to
  `Dispatcher.DispatchLocalExecute` or a peer's `RemoteExecute`) opens no
  connection: its remote target is reached over a session already open with it,
  in either direction, or the dispatch is answered `503 no_open_connection`
  (`handler.CodeNoOpenConnection`, `peer.ErrNoOpenConnection`) and nothing is
  sent, nothing is dialed, no live-establishment or store-and-forward is tried,
  and no peer status is written. It reaches every sub-dispatch the dispatch
  causes on this peer, including one a handler makes under a fresh context; a
  handler can add it to one sub-request with `handler.WithOpenConnectionOnly()`,
  and nothing removes it. `OpenConnectionOnlyFrom(ctx)` and
  `HandlerContext.OpenConnectionOnly()` read it. It is not a protocol rule: it
  adds nothing to a request and changes no byte on the wire, and
  `no_open_connection` is this library's own code. A send that fails over a
  session that was open when it was chosen still answers the transport's code
  (`connection_broken` or `recv_timeout`) and is not resent or redialed.
  `system/network` `maintain-peer` and `reconnect` under the option declare and
  arm nothing without an open session. `relay.ContextInboxRelayResolver` lets
  an inbox-relay lookup made for such a dispatch carry it.

- **`protocol.Dispatcher.OwnCodeRemoteExecute`** sends a request a handler's
  own code makes (a lookup, a cleanup) to another peer, checked against that
  handler's grant as an outbound request; a credential the target minted for
  this peer may widen only which peer it reaches. **`Peer.CloseRemote`** closes
  the session to a peer by the two-phase close. **`Connection.EndedByClose`**
  reports a session the other end ended by `CLOSE`, as opposed to one cut.
- **`LocalExecuteRequest.Included` reaches a remote target** as the request's
  `included`; it reached only a local handler.
- **`handler.BeginWrittenRecord`, `handler.BeginWrittenRecordIn` and
  `handler.RecordWritten`**, with `store.WrittenEffect` and
  `store.WrittenPrefix`: a mark that a record bound at a path is the one its
  handler's own write bound there. The handler's next write ends the mark, and
  so does any other committed write at the path, or `HandlerContext.ReleaseBound`.

### Fixed

- **After a lost tree event, a host-filesystem root is reconciled once, after
  the burst.** The reconcile ran whenever the reverse write's queue was
  briefly empty, which during a pull is between its events: it ran several
  times and recorded files whose changes were still arriving as missed, each
  with a pending record. It now waits for the queue to stay empty for half a
  second, and never more than five seconds after the loss. (`ext/hostfilesystem`.)

- **A revoked or expired capability now ends every grant built under it, at
  any depth (core §6.2 rule 3).** When a handler, on its own behalf, registered
  a further handler, the second handler's grant was read live after the
  original caller's capability was revoked or expired. Only the first grant
  under that capability was refused. The read of stored authority now follows
  `minted_under` at every hop, as the delegation-caveat read (rule 4) already
  did, and a hop that does not resolve is refused. (`core/capability`,
  `CheckParentLink`.)

- **A merge or pull that is strictly behind answers `fast_forward` whatever
  per-call value it carries (EXTENSION-REVISION 4.2 §4.4.4).** When the remote
  head was itself a sync merge, a call carrying a `strategy` answered `merged`.
  The head and the data were already right. (`ext/revision`.)

- **A merge whose per-call values decide nothing answers the sync merge's
  state (EXTENSION-REVISION 4.2 §4.4.4, §5.1).** It no longer falls through to
  the peer's own merge configuration: a call carrying `strategy: "manual"` was
  resolved by the peer's own `three-way`. (`ext/revision`.)

- **A file a sync brought in is no longer rolled back when the peer missed
  the change.** When `host/filesystem` lost a tree event (a full buffer, or a
  stop while a pull was landing), the disk kept the old file while the tree
  bound the new one, and the next rescan indexed the old file as a local edit:
  the incoming version was undone and the undo sent on to other peers. Now a
  path whose disk still holds what the peer last saw there, under a tree that
  moved, is never indexed. It is recorded pending with no writer and written
  when the path is written again. A path whose disk also changed is a
  conflict, and both are kept. A deletion missed the same way is moved to
  `.entity/host-filesystem/recovery/`, as a delivered one is. A lost event is
  detected and the roots are compared with the tree, and every start does the
  same.

- **A `.entity/` directory holding nothing but `.entity/host-filesystem/` is
  no longer bound as an empty directory**, so other peers are not handed a
  `.entity/` they never had, and a cleanup of emptied directories never
  removes it.

- **A file saved while `system/revision` `merge` or `checkout` is writing the
  folder is never overwritten.** Each operation changes a file only while it
  still holds what the operation read there, checked and written in one step.
  Before, a save that landed between that read and the write was lost:
  `merge` could overwrite it, and `checkout` overwrote or removed every file
  it changed without checking. A save the operation leaves in place is
  versioned by the next auto-version. `checkout` now also leaves alone a
  file edited before it ran that no version holds yet, as `merge` already
  did.

- **Every write under a versioned prefix gets a version, even while a merge,
  checkout, cherry-pick or revert of another prefix is running.** A write
  that one of these operations made into a prefix another one was
  transcribing was not versioned there until a later write. History's head
  writers (auto-versioning, those four operations, the completion of an
  interrupted apply, and `commit`) now take turns across the whole peer, and
  an operation's writes into another versioned prefix are versioned there as
  it makes them. `commit` no longer reads head and writes it with another
  writer able to move head in between, which could leave that writer's
  version off the history.

- **A tracked root is the same whether it was built in one pass or kept up
  write by write.** A peer publishing its `system/` tree could sign a root
  that bound history's head pointers at values they no longer held, and its
  HTTP tree face then answered `404` for those paths under an unchanged root.
  A tracked root now leaves out, on both roads, the tracked roots themselves,
  `system/history/`, `system/peer/published-root` and the peer's signature
  over it, and it includes tracking configs as the bindings they are. A peer
  that publishes `system/` publishes a different root hash for the same tree.

- **A request this peer sends back over a session it accepted carries a
  capability it holds from the other end, or is not sent**
  (`ENTITY-CORE-PROTOCOL` §1.4 PD-2, §3.2, §4.4). When the peer that dialed
  delivered no grant in `authenticate`, the request carried the token this
  peer had issued to that peer, which the other end refuses. The send is now
  refused here, before anything is written, `403 capability_denied`, and the
  session is left open.
- **`system/tree:put` with `entity: null` removes the binding**, as an absent
  `entity` does (`ENTITY-CORE-PROTOCOL` §3.9, §6.3): `200` when bound, `404
  not_found` when not, `403` when the path check refuses. It was refused `400
  invalid_request`.
- **Validating a `system/type` whose `extends` chain meets a stored cycle no
  longer overflows the stack and ends the peer.** An unresolved, cyclic or
  over-deep parent is reported at `field: "extends"`.
- **A ROLE definition's `ttl` is a duration from the mint**, as `EXTENSION-ROLE`
  §5.3 states; it was read as an absolute time, so a role with `ttl: 60000`
  minted tokens that had already expired. A `ttl` whose end is not
  representable imposes no bound.
- **A handshake or renew token whose lifetime bound is not representable
  carries no `expires_at`.** It carried a wrapped value earlier than its own
  `created_at`.
- **A COMPUTE closure taken from a captured record keeps its authority.** A
  captured environment restores every binding as it was bound, values
  included, so a record built by `compute/construct` comes back as that
  record; applying a closure from one of its fields answered
  `compute/error{type_mismatch}`. Stored `compute/scope` entities are
  unchanged.
- **A caller accepts a draining peer's `503 session_closing` under the
  session's key** for a request addressed to another peer, instead of
  discarding it and waiting out its deadline.
- **Wire hooks see every frame the dialing end of a connection reads**, not
  only its handshake frames.

- **A handler acting on its own behalf can `configure` a policy entry and
  `revoke` a token within its own grant.** Both checked the path they write
  against the caller's capability alone, so with no caller they answered `403
  capability_denied` before the handler's grant was read. The path is now
  judged under the authority the act runs under: the peer's own act, else the
  caller's capability, else the handler's own grant
  (`HandlerContext.CheckActPath`). Nothing changes for a request that presents
  a capability.
- **A SUBSTITUTE consult capability with one entry the gate cannot enforce is
  no longer refused outright.** An entry carrying a constraint other than
  `source_peer_id` is skipped, and another entry of the same capability may
  still authorize the consult. Before, the first matching entry decided, and
  its unknown constraint refused the whole consult.
- **A withdrawal no longer reports itself complete past an entry it cannot
  read.** `Peer.IssuedRootsFor` read an entity at an authority home whose data
  is not a map as resting on no root; it now counts it as not judged, names the
  roots it can, and returns an error, so the withdrawal stays incomplete until
  the entity is removed and the naming runs again.
- **A compute installation is no longer frozen by a storage fault.** When the
  store fails while a re-evaluation verifies the installation's authority, the
  re-evaluation does not run, writes nothing and leaves the installation
  active; the next change verifies again. A refusal (revoked, expired, not
  held, no issuance record) still freezes it.
- **A file written into a mounted folder keeps its mode.** Replacing a file
  there (a sync that writes it again) left it `0644` whatever it was, so an
  executable file lost its executable bit. The replaced file's permission bits
  now carry across the write; a new file is still `0644`.
- **Compute reads `allowances.content_store_access` from the grant entry that
  authorized the evaluation**: the entry dispatch matched for `eval`, and the
  entry `install` matched for a re-evaluation. It was read from no entry, so a
  hash lookup with no path hint was refused whatever the grant allowed.
- **`httplive.Outbound.FetchPublishedRoot` no longer fails when the publisher
  moves its head mid-fetch.** Under write traffic a publisher re-publishes, and
  a host serving the closure of its current signed root stops serving the
  previous root's signature, so a pinned fetch that read the manifest just
  before a re-publish failed with a 404 on the signature. The connector now
  reads the manifest again and verifies the new head, up to three reads and only
  while the manifest keeps changing. The same manifest served again without its
  signature is still an error.
- **A frame over the size limit no longer ends the connection.** The peer
  answers `413 payload_too_large`, skips the declared body without buffering
  it, and keeps serving; a request already in flight on the connection still
  gets its response. Only a stream that ends inside the body closes.

- **A session this peer dialed drains as the core's close requires.** A
  request the other end sent over it is answered before this peer's `CLOSE`,
  and while it drains a new one is refused `503 session_closing`. The drain
  sent `CLOSE` over requests still running and admitted new ones; a session
  the peer accepted was already right.
- **`capability.IssuedRootsFor` names no root that a `peer_config` written by
  a plain tree `put` rests on.** Only a record `system/identity` `configure`
  wrote counts, as for every other reader of it.
- **`system/continuation`'s join sweep and expired-marker collection write
  under that handler's grant**, not on the authority of the request they run
  during. `system/revision` follow's subscribe and unsubscribe at the followed
  peer are dispatched as the peer's own act.
- **A join installed with `remaining_executions` of two or more counts
  down.** The round reset rebound the count the round started with, so such a
  join fired without end.
- **Removing an unfinished `system/revision` apply record ends the authority
  it carried**, and so do `system/network` `release-peer` and
  `restore-subscriptions` for the records they remove. Neither depends on a
  commit observer any more. Without one, the apply record bound back after its
  completion completed again.
- **A subscription whose record another writer replaced or removed delivers
  nothing more**, and its old record bound back does not revive it. The
  running subscription delivered from what `subscribe` registered and never
  re-read its record, so removing `system/subscription/{id}` by a tree write
  did not cancel it. Each delivery now checks that the record is still the one
  `subscribe` last wrote, and a subscription whose record is not is ended.
- **A subscription that reached its `max_events` or duration limit stays ended
  across a restart.** Ending it released what proved `subscribe` wrote its
  record only on some location indexes, so on others its record bound back
  was armed again at the next start.
- **A `local/files` root named by a link lists at its top.** When the root's own
  directory was a symbolic link, its top was refused as a path traversal.
- **`system/compute:uninstall` accepts the subgraph path in absolute form**
  (`/{peer}/system/compute/processes/{id}`). It qualified the path a second
  time and answered `404 not_found` for an installation that was there.

### Validator

- **`entity_native`:** `caller_behalf_ceiling_is_the_serve_bound`. An
  entity-native handler granted `get` on `g/*` reads, on its caller's behalf,
  for a caller whose capability covers both `g/*` and `m/*`. With `max_scope`
  declared as `get` on `m/*`, a read of `m/x` is admitted and a read of `g/x`
  is refused in evaluation (`200` + `compute/error{permission_denied}`). With
  no `max_scope`, the reverse. The row fails when the ceiling is the grant
  whatever `max_scope` says, and when a declared `max_scope` is refused.

- **`signaling`:** a peer whose catch-all handler answers `advertise` with
  `501` is read as not serving the optional server role, as a `404` is, when
  a path nothing registers answers the same. Before, its eight rows failed.

- **`capability`:** `caveat_mint_request_under_a_ttl_past_the_range_admits`.
  A `request` under a leaf carrying `max_delegation_ttl` of 2^64 − 1 is
  admitted and clamped by its own `ttl_ms`, exactly as under 10^12: a ceiling
  past the representable range contributes no ceiling.

- **`revision_perfile`:** `rev_pf_behind_a_sync_merge_is_a_fast_forward`.
  From a version one sync merge behind, a merge of that sync merge answers
  `fast_forward` with no per-call value, with `three-way` and with
  `keep-both`, dry and written.

- **`revision_perfile`:** `rev_pf_asked_merge_never_falls_to_own_resolution`.
  Under a `manual` rule, with the peer's own `three-way` configured at the
  path, a merge carrying `strategy: "manual"` leaves the path open; with no
  per-call value, the peer's own write resolves it.

- **`capability`:** `caveat_mint_register_under_no_delegation_refused`. A
  `register` of a non-empty grant scope under a leaf carrying
  `{no_delegation: true}` is `403 capability_denied` and writes nothing at the
  pattern, its interface or its grant path. Controls: the same leaf with an
  empty scope, and the leaf without caveats, each answer `200`. Before this
  row, no row reached that refusal.

- **`subscriptions`:** `notification_deleted_carries_no_hash`. Removing a
  subscribed binding delivers a notification whose `hash` member is absent
  and whose `previous_hash` names the removed binding. A `hash` present with
  any value fails. Every earlier row read a creation's notification only.

- **`disk-sync -candidate 2`: a folder kept the same by a standing
  subscription.** The bulk case (hundreds of files copied in and out, edits,
  a directory moved out, a git repository) measured with a subscription at
  the sender driving conditional tree writes at the receiver through one
  standing continuation, beside the existing pull measurement. `-two-way`
  adds a link back, a change made at the receiver, and one file edited at
  both ends at once.

- **`peer-manager` forwards `--serve-cap-scope` to rust peers**, and warns
  that python peers ignore it. It was dropped silently for both.

- **`disk-sync -hfs26`: a folder kept the same by pull, measured when the
  receiver misses changes.** A baseline of new files, one pull of every file
  rewritten while the receiver's reverse write loses some of them, then the
  receiver's watcher restarted. It passes when no binding is replaced by older
  disk bytes, nothing rolls back to the sender, each missed file keeps its old
  bytes, and a later write of one lands; a run that misses nothing fails.
  `entity-peer -files-event-drop-modified N` is the test-only fault that loses
  the first N file modifications at the reverse write, and
  `-files-event-buffer` sets its buffer; `peer-manager` forwards both to go
  peers.

- **A record ended and its old bytes bound back arms nothing, at every site a
  wire caller can reach.** Eight checks: `continuation`, `compute` and
  `subscriptions` each gain one row for the record's own ends (an advance's
  decrement and consume, a second `install`, a join's round and exhaustion,
  `uninstall`, `unsubscribe`, a `max_events` limit, a renewal), and one row for
  another writer's `put` or removal. Each binds the old bytes back, drives the
  site's trigger, and expects nothing dispatched; each has a control in which
  the record left in place dispatches, and reports every arm that failed.
  The `uninstall` arm addresses the subgraph by its absolute path.
- **The validator delivers a grant in `authenticate`**, as a peer that dials
  does (§4.4), so a request the target sends back over the validator's session
  has a capability to carry.
- **`revision`:** `an_ambient_send_carries_the_grant_its_target_delivered`.
  The target pulls from the validator over the validator's own session. The
  `fetch` it sends back must carry the grant the validator delivered, with the
  token, its granter and its signature in `included` (`ENTITY-CORE-PROTOCOL`
  §1.4 PD-2, §3.2, §4.4). Control: on a session whose `authenticate` delivered
  no grant, no `fetch` arrives.
- **`origination`:** `a_send_the_transport_breaks_under_answers_503_and_is_not_resent`
  has the target send twice to the validator over one session, and the
  validator breaks the transport under the second. It requires `503
  connection_broken` or `recv_timeout` and exactly one arrival of the broken
  send (`ENTITY-CORE-PROTOCOL` §6.11(c), §6.12).
- **Reentry, over a binding that is not secure:** the validator refuses a
  target's sub-dispatch that carries no `expires_at` `400 invalid_request`, as
  it does a carried request on any binding (§4.2a), and every row that serves
  one reports the omission.
- **`capability`:** `caveat_mint_handshake_under_a_denying_chain_carries_depth_zero`
  and `caveat_mint_ttl_clamp_binds_what_is_held_never_the_entry`.
- **`type`:** `validate_unresolved_parent_in_the_narrowing_walk_names_extends`,
  `validate_descends_at_most_64_levels_and_fails_closed`,
  `validate_map_of_key_of_the_wrong_type_is_a_violation`,
  `validate_fieldless_own_type_non_map_data_names_the_empty_field`.
- **`tree_operations`:** `put_remove_null_entity_bound_200`,
  `put_remove_null_entity_unbound_404_not_found`.
- **`attestation`:** `attestation_supersede_inadmissible_previous_answers_as_not_held`
  compares the whole answer with each arm's own hash and path masked.
- **`continuations`:** `install_deliver_to_on_another_peers_inbox_is_missing_deliver_token`,
  `resume_of_an_entry_with_no_chain_id_is_not_suspended`,
  `a_depth_brake_suspension_carries_its_original_author_and_resumes`
  (not-applicable, named, at a peer that registers no suspension handler),
  `resume_deliver_token_is_bounded_by_the_resumers_delegation_caveats`.
  `resume_bounds_are_the_requests_and_the_chain_the_suspended_ones` reads the
  bounds at a recording target, so a defaulted `ttl` is told from a carried
  one; `resume_deliver_to_carries_its_deliver_token` gains another peer's
  inbox as an arm.
- **`compute`:** CX-13 and CX-14 compare the whole answer (status, type, code,
  message), with each arm's own input hashes masked. CX-15 and CX-16 supply
  the memoised hash in `included` rather than rely on an allowance a validator
  cannot hold. New: `cx17_a_closure_put_into_a_record_and_taken_out_keeps_its_road`,
  `cx17b_a_closure_in_a_record_keeps_its_road_through_a_captured_scope`,
  `cx18_a_closure_as_an_entity_native_result_is_returned_as_is`.

- **`entity_native`:** `no_body_handler_written_into_tree_501` writes a
  `system/handler` with no `expression_path` and no scope directly into the
  tree and requires `501 unsupported_operation` (control: the same fresh path
  answers `404 handler_not_found` before the write).
  `expression_of_a_kind_not_evaluated_501` registers a handler whose expression
  is not an expression and requires `501`, never `400 invalid_expression`
  (control: re-registered over a literal, it evaluates).

- **`origination`: `a_dial_that_names_a_peer_refuses_a_listener_answering_as_another`**
  (`ENTITY-CORE-PROTOCOL` 0.8.4.15 §4.7). Every other row has the validator as
  the dialed party, so none could see a dialer that accepts whichever peer
  answers at the address it used. The validator writes, at the target, a
  transport profile for an in-process peer B whose address is the listener of
  another in-process peer C, and asks the target's `dispatch-outbound` to send
  `echo` to B. C must read no frame (no `authenticate`, no `EXECUTE`), and the
  answer must be a refusal: `502` or `503`, relayed or wrapped, since no code
  is specified for a failed establishment; any other refusal is a WARN.
  Control: a fresh peer whose profile names its own listener answers `200`.
  Declared in both origination runners.

- **`local_files`:** `write_rejects_neither_set` and `write_rejects_both_set`
  require the code, `400 missing_input` and `400 ambiguous_input`, not the
  status alone. `write_empty_file` sends a present, empty `bytes` member and
  requires `200`: it built its request through a type that omits an empty
  member, so it sent neither input and accepted the `400` that earned.

- **The chunker check set, OC-1…OC-8**, in `content`: each case's input is
  written into the row (a seed and a SHA-256 counter-mode generator, or zero
  bytes), with the chunk sizes and the blob hash expected, so an implementation
  can compute the same blob without this validator. OC-8 also runs across two
  peers in the multi-peer suite. New `content` rows for `sizes` and for serving
  only what the request names; `tree_operations` rows for trie keys routed by
  their bound bytes, never normalized. These rows, and the `local_files` rows
  for a chunk size that cannot be chunked at, cite EXTENSION-CONTENT 3.9,
  EXTENSION-TREE 4.19 and DOMAIN-LOCAL-FILES 1.6, which fold them.
  `content_mode_write_refuses_a_malformed_blob` now requires `400
  invalid_params` (it passed any refusal that wrote nothing), and
  `type_system` measures `system/content/blob` against EXTENSION-CONTENT 3.9's
  block rather than holding it to the proposal's.

- **Not-applicable rows are reported outside the figure.** A row its ruling
  names not-applicable (the `system/signature:keep` rows at a peer that hosts
  no such handler; `renew_of_an_empty_assembly_is_an_empty_grant` at a peer
  whose floor is never empty) is counted in the summary's `not_applicable`, in
  neither `total` nor `skipped`, and in an `N/A` column of the category table.
  It is still listed. A SKIP that is not a ruled not-applicable still counts
  against the peer.
- New COMPUTE rows: `CX-11` corrected (a closure body refused before `f` is
  applied, `not_found`), `CX-13`, `CX-14` (a byte-identical closure planted by
  code without authority runs with none; both arms answer alike), `CX-15`,
  `CX-16` (a memo never crosses an authority), `CX-10` restated.
- New rows for the sub-dispatch's own mints: `capability` CAVEAT-MINT-1…6.
- New CONTINUATION rows: `resume_malformed_request_is_refused_before_the_entry_is_read`,
  `resume_bounds_are_the_requests_and_the_chain_the_suspended_ones`,
  `resume_resolution_merges_as_merge_mode`,
  `resume_deliver_to_carries_its_deliver_token`,
  `resume_and_abandon_without_a_resource_are_path_required`.
- New rows: `type.validate_unresolved_member_type_is_structural_naming_the_member`,
  `type.validate_extended_primitive_validates_as_the_primitive`,
  `type.validate_fieldless_named_type_holds_a_bare_record`,
  `security.refusal_to_another_author_carries_the_responders_identity`,
  `security.renew_served_by_the_dialing_end`,
  `security.renew_of_an_empty_assembly_is_an_empty_grant`,
  `format_agility.connect_params_unrun_format_400_unsupported_content_hash_format`.

- New row `security.response_to_another_author_carries_the_responders_identity`.
- New rows for `put`'s result and nested validation. `tree_operations`:
  `put_answers_the_bound_hash_as_a_system_hash` and
  `put_removal_answers_zero_hash`. `type`:
  `validate_nested_failure_names_the_top_level_member`.
- New rows for the unrun-format `params` hash and unverifiable key types.
  `format_agility`:
  `params_content_hash_unrun_format_400_unsupported_content_hash_format` and
  `params_unrun_format_with_a_malformed_member_400_invalid_request`.
  `security`: `keytype_author_unverifiable_400_unsupported_key_type`,
  `keytype_granter_unverifiable_400_unsupported_key_type` and
  `keytype_multi_granter_unverifiable_signer_not_counted`.
- New rows. `security`: `chain_untrusted_root_precedes_an_absent_grantee_403`
  (an untrusted root over a link whose grantee is absent is `403`, not `401`)
  and `chain_format_pass_precedes_a_malformed_granter_400`. `capability`:
  `chain_unrepresentable_time_is_pass_1_after_collection` and
  `revoke_token_zero_hash_400_invalid_params`. `compute`:
  `cx10_code_without_authority_does_not_resolve_a_scope_authority_captured` and
  `cx12_capturing_a_closure_authorizes_nothing`. `continuations`:
  `resume_dispatches_under_the_requests_bounds`; no row sent `bounds` to
  `resume` before, so a peer that ignored it passed.
- `type_system` compares a §9.5 floor type's published content hash with its
  definition's, rendered in the peer's hash format, not only the decoded
  shape. A definition published without `fields` where the definition writes
  `fields: {}`, or with a member the check does not decode, decoded as the
  definition and passed; it fails, naming both hashes. A peer that published
  `fields: {}` correctly would have failed a hash comparison under the old
  encoding, so the reference renders `{}` too.
- `published_root.v9_prefix_key_form` no longer compares the hash of the
  publisher's own head path, `system/peer/published-root`. A published trie
  cannot bind the head that signs it, so that one binding always names an
  earlier head; the row's sample reached it or not depending on how many keys
  the trie held, and failed intermittently at a peer whose key count put it
  there. The path must still resolve.
- `compute-corpus emit --peer` opens a session (`--channel`, default `ecs`), so
  it reaches current peers again; it dialled with a pre-session frame, which
  every peer closes. The corpus vector
  `worked/v325-corner/cv9a-map-depth-exceeded-contains` reached its function
  through `compute/lookup/tree`, so every element answered `not_found` and it
  measured nothing of depth; it is restated by self-application, and the
  corpus is now 362 vectors at sha256 `65dd031f…`.
- Six `security` rows check that a mint revokes nothing and that a withdrawal
  reaches every root: `handshake_token_scope_change_leaves_earlier_live`,
  `handshake_token_renewal_leaves_earlier_live`,
  `renew_on_one_session_reaches_no_other`,
  `handshake_token_dialer_remint_leaves_earlier_live`,
  `withdrawal_reaches_every_root` and
  `remint_ends_nothing_built_under_the_old_token`. They replace the three rows
  that required the earlier token to be revoked.
- Retired: `security.handshake_tokens_from_concurrent_authenticates_leave_one_live`
  and `…_sequential_authenticates_leave_one_live`. Both required at most one
  live token per identity, so a peer that mints fresh at every handshake failed
  them; `handshake_token_scope_change_leaves_earlier_live` covers the sequential
  case with the opposite assertion.
- `query.query_result_read_is_a_tree_read`: a query's per-result read is a
  `system/tree` read, so a token that grants `system/query` `find` over a
  subtree and no `system/tree` read gets no result under that subtree.
- `transport_family.r3a_cap_hash_stable_across_reconnect` and
  `session.session_persists_across_redial`: at a peer that mints fresh on
  a redial, the earlier token must still be admitted. They required it to be
  `403 capability_revoked`.
- `type_system` measures ENTITY-CORE-PROTOCOL 0.8.4.11. `system/type/validate-request`,
  `validate-result` and `violation` are judged against §3.10's blocks, and a
  divergence there is a FAIL where it was a WARN. They and
  `system/signature/keep-request` and `keep-result` are §9.5's conditional
  class: required at a peer whose `system/type` or `system/signature` handler
  manifest is bound, and matched if present at one where it is not, under
  either profile. The three envelope types are judged against the core's
  `core/envelope` block.
- The `system/signature:keep` rows, and
  `chain_signature_kept_at_responder_not_carried_403` and
  `multisig_signature_kept_at_responder_not_carried_403`, are not-applicable at
  a peer where `system/signature:keep` answers `404 handler_not_found`: a skip
  the summary names and the failure gate does not count, never a pass. Any
  other answer runs them. They passed at such a peer, read from its handler
  listing, so they measured nothing there.
- Two `session_layer` rows, so `--profile core` measures the pre-admission
  refusals it skipped: `core_preadmission_wrong_root_type_invalid_request` (a
  root of a third type, and a hello sent by the initiator, on an established
  session → `400 invalid_request`) and
  `core_preadmission_multiplex_inflight_survives` (with a request in flight,
  a whole but undecodable frame, a third-typed root and a frame over the
  declared maximum are each answered with their own code, the request in
  flight gets its `200`, and a new request after it gets `200`). The
  `preadmission_refusal` rows still run under `--profile full`.
- `security.chain_expired_request_precedes_unrun_format_and_unresolvable_grantee`:
  an expired, validly signed request whose capability, carried parent or leaf
  grantee is under a format the peer does not run, or whose leaf has no
  grantee, is `403 request_expired`; each request live answers its chain
  code, so the row tells the deadline's place in the order from a peer that
  never reaches the chain.
- `format_agility.varint_format_code_one_encoding_at_three_sites`: a hash
  whose format code is a nine-byte minimal varint is
  `400 unsupported_content_hash_format`; one whose code is ten bytes long
  (ending `0x01`, or `0x02`, also at a 33-byte total) or not minimal
  (`80 00`) is malformed. Each is driven as an `included` key
  (`400 invalid_request`), as the request's `capability` (`400
  invalid_request`, naming the request) and as a carried link's `parent`
  (`403 capability_denied`).
- `session_layer.session_member_types_absent_required_member_invalid_request`:
  an own request with `request_id`, `uri`, `operation` or `params` absent is
  each `400 invalid_request`.
- `capability.revoke_token_other_zero_spellings_400_invalid_params`: a
  `revoke` whose `token` is `h''`, `h'00'`, or a run of 32 or 34 zero bytes
  is `400 invalid_params`: none of them is the zero hash, and each is a hash
  that does not decode. Control: a well-formed token naming no capability,
  `200`.
- `capability.request_never_match_pattern_400_invalid_path`: a `request`
  whose grant has `*/x` as its resources include, in its resources exclude,
  or as its handlers include is `400 invalid_path`. An exclude that matches
  nothing would mint a grant wider than the one asked for. Control: `/*/x`
  in the exclude, `200`.
- `security.request_path_signature_strict_verification_exact_set`: the
  twelve cases of Ed25519's exact verification set, driven on a request:
  as a delegated link's signature (the ten refusals `403 capability_denied`,
  the two accepts served) and as the request's own signature, its author the
  case's key (the ten `401`, the two served). The set was driven only
  through `keep`, which refuses every case before it verifies anything.
- `security.serving_dialer_sends_authenticate_grant` and
  `security.handshake_token_dialer_remint_leaves_earlier_live` have the
  target dial the harness peer through `system/validate/dispatch-outbound`
  when the target hosts it, before trying the relay extension. Either row
  was inconclusive at every peer without a relay handler; at a peer run
  with the conformance handlers it is now decided.
- `security.caller_discards_a_response_that_fails_acceptance`: the target as
  a caller. Its sub-dispatch through `system/validate/dispatch-outbound` is
  answered first by a forged response and then honestly: unsigned, signed by
  another key, with its signature altered, naming a request never sent, a
  signed `200` with no `request`, and a signed refusal with no `request`.
  Each time the target must relay the honest answer. Skips where the target
  does not host the conformance handlers.
- **`revision`:** `rev_shallow_merge_has_no_relationship_across_a_boundary`
  and `rev_shallow_merge_answers_a_found_ahead` replace the two `status` rows:
  `merge` refuses across a cut that one side's history reaches, `status` at
  the same state answers `200`, and `merge` answers `fast_forward` at full
  depth and `already_ahead` where the head descends from the pointer.
  `rev_shallow_boundary_both_walks_reach_hides_neither_head` is new.
  `rev_shallow_common_boundary_has_no_base` checks its second control at
  `merge` as well.
- **One declared exclusion:** REV-STALE-PICK-1 is measured in process. No
  conformance client can order a head move between an operation's read and
  its swap. It names its test and the mutation that turned it red.
  REV-PULL-OPEN-ONLY-FIRST is no longer declared: REVISION 3.19 retired the
  row along with the open-only rule it measured.

## [0.11.0] — 2026-12-03

_Protocol: implements `ENTITY-CORE-PROTOCOL` **0.8.4**, named by the digest of its
text below; carried out-of-band per [ADR-0002]. Conformance gate green at
**1945 P · 12 W · 0 F · 0 S of 1957** (every surface, `ecs`), check set
`sha256:1be2486c…`, measured 2026-12-03; every other pass 0 F, 0 S. The other
passes are in the README._

**A MINOR, not a patch.** Pre-1.0 SemVer puts breaking changes in the MINOR field.
*Breaking* is measured against what this project promises to keep: **the wire** —
the status and error code a peer emits for a given request, whether that request
is admitted, and the bytes a peer sends and accepts — and **the exported Go API of
`core` and `ext`**. `cmd/`, the validator's rows and output, internal packages and
log prose are outside that line.

### Changed in ways that can break an existing caller

**This release does not interoperate with a peer at 0.10.0 or earlier.** The
protocol it implements is a wire break with the one 0.10.0 implemented. What a
caller must do, in brief; each item has its full entry further down this section.

- **Connect over a session.** Every connection is an authenticated, encrypted
  session over a named channel binding (see *every connection is a session*
  below). Upgrade both ends together; a dial names its binding in its address.
- **Use TCP or WebSocket for a live session.** Live HTTP POST answers `501
  unsupported_operation`; HTTP polling (`GET`) is unchanged.
- **Sign every response, and expect every response signed.** An unsigned
  response, or one that does not name its request, is discarded.
- **Declare what a handler you register reaches.** There is no default
  per-handler self-grant. A handler that declares no scope receives no grant and
  reaches nothing; declare its grant, and its `max_scope` where it serves callers.
- **Mark an in-process dispatch that is the peer's own act.** A
  `DispatchLocalExecute` with no capability is now refused `403` unless
  `LocalExecuteRequest.PeerOwnAct` is set.
- **Re-authenticate after a restart with in-memory storage**, and write an
  issuance record (`capability.RecordIssuance`) for any root you sign with the
  peer's key outside its own operations. A token without its record is refused.
- **Re-subscribe cross-peer subscriptions with a `deliver_token` rooted at the
  inbox's owner.** One rooted anywhere else stops delivering.
- **Carry a reciprocal grant, with its signature and the granter's identity.**
  Naming it by hash alone is refused `403`.
- **Stop sending `durability_request` and stop reading `durability`.** The
  durability extension is removed; the member is ignored.
- **Branch on the new error codes**: `500 internal_error` (was `handler_error`),
  `500 storage_error` / `507 storage_full`, `502 incomplete_walk`, REVISION's
  `404 version_not_found` / `branch_not_found` / `tag_not_found` /
  `no_conflict` (each was `not_found`), ROLE `assign`'s `403
  scope_exceeds_authority`, the new `400 signature_unverified`; `400
  signature_path_conflict` is gone.
- **Take a remote's history with `pull`, or `fetch` then `merge`.** REVISION
  `merge` no longer takes a `source_envelope`.
- **Expect different hashes for signature entities.** `system/signature` has no
  `algorithm` field, so a signature entity this peer writes hashes differently
  from one 0.10.0 wrote.
- **Recompile against the moved Go API** — `content.IngestBlob` is `StoreBlob`;
  `LocationIndex.Remove`, `store.Held` and its siblings, several `tree` walkers
  and `subscription.Engine.Load` changed signature; the durability types and
  `types.PartialResultData.ConsumersErrored` are removed. Each entry below names
  its own.

### Changed — every connection is a session

- **Every connection runs an authenticated, encrypted session over a named
  channel binding.** A peer serves `ecs` and `tls13` by default, and `plain`
  (no channel protection) only when started with `--accept-plain`. A dial uses
  the binding its address names (`tls13://host:port`, `plain://host:port`), and
  never falls back to another. The bare-frame `hello` / `authenticate` handshake
  0.10.0 ran is gone.
- **The session proof names its channel binding and covers the declarations it
  is sent with.** A request carried for another author names its envelope and
  its own deadline; a `request_id` is random, never a per-connection counter;
  every refusal is signed.
- **A handler's own grant is its authority.** There is no default self-grant:
  every built-in declares what it reaches, and a compiled handler that declares
  no scope receives no grant. A mint at a caller's request is within the
  caller's token, expires with it, and ends when it is revoked.
- **Revocation and expiry are one predicate on the verifier's clock**: a chain
  is revoked if any link is, a revocation marker is the sole revocation
  authority, expiry has its own code (`403 capability_expired`), and a
  restriction a verifier does not understand denies.
- **The receive boundary requires whole-frame canonical ECF**, judged for
  well-formedness before canonicity, with bounded recursion.

### Changed — implements `ENTITY-CORE-PROTOCOL` 0.8.4

- **The protocol text this release implements is `ENTITY-CORE-PROTOCOL` 0.8.4**
  (`specs/ENTITY-CORE-PROTOCOL.md` sha256 `79f84bb1b76d3e05dfbba9690b745bda845f9965eab1fa6cb2d9e35157548668`). 0.8.4 is not yet a tagged protocol release; this entry is restated
  when it is. 0.8.4 is a wire break with 0.8.3 despite its patch-level number; the
  protocol's own changelog says what moved. The entries below that change an
  answer on the wire are this implementation's side of it.
- **The bounds §4.10 and §4.2 leave to the implementation are declared** in the
  README: among them, a refused `authenticate`'s session ends within 12 s of
  accept, its refusal and `CLOSE` writes included, even when the initiator
  never reads.

### Fixed — a local-files watcher runs one flush at a time

- **A watcher's final flush no longer overlaps a debounce flush already
  running.** On cancel or stop, the two could write through the store at once,
  sharing one mutation context that a cascade consumer writes into, and one
  path's writes could land out of order. Flushes now run one at a time, and each
  write gets its own copy of the watcher's mutation context.

### Security — one live handshake token per remote

- **Concurrent handshakes from one identity no longer leave more than one token
  live.** A fresh handshake token revokes every earlier one recorded for that
  identity, but two `authenticate`s (or `renew`s) running at once could each read
  the same earlier token and leave both new tokens live. A withdrawal that revoked
  the token the session record named then missed the other one. The mint is now
  one step per remote identity, from reading the session record to writing it, on
  the responder and the dialer side. A mint whose token, signature or session
  record cannot be written now fails, and nothing is delivered.
- **A handshake mint that fails part-way now leaves the peer as it was.** It
  used to leave the new token's issuance record behind, and a failed signature
  or session-record write came after the earlier token had already been
  revoked. Every binding the mint writes is now put back on failure, and the
  token it replaces is revoked last, after everything else has been written.
  This applies to `authenticate` and `renew` on the responder side, and to the
  dialer's grant.

### Security — a conditional `tree:put` never overwrites

- **`expected_hash: null` no longer overwrites.** A present `null` was read as
  if `expected_hash` were absent, which makes an unconditional write, so a
  caller asking to create could replace an existing binding. A present
  `expected_hash` is now always a condition, and `null` means create-only, the
  same as the zero hash. A subscription mirror built from a continuation
  `select` sends exactly this on a created event (`previous_hash` is absent, so
  the select yields `null`), so its first write now creates rather than
  overwrites.
- **The zero hash has one spelling:** `0x00` followed by 32 zero bytes. An empty
  byte string used to count as the zero hash, so it was read as create-only. It,
  a shorter or longer run of zeros, and any other value that is not a
  well-formed hash are now `400 invalid_request`, and the binding is untouched.
  An absent `expected_hash` is still unconditional. This follows a draft of the
  next core revision.

### Fixed — an `authenticate` whose grant names the zero hash establishes

- A `grant` whose `token` is the zero hash is well formed, and nothing at
  `authenticate` resolves it, so it establishes the session and confers
  nothing. It used to be refused with `400 invalid_request`, as if it were a
  grant with no `token` at all, which is still refused. A `token` that is not a
  well-formed hash is refused.

### Fixed — `tree:put` refuses a request that names more than one path, or a pattern

- **`system/tree:put` answers `400 ambiguous_resource` when its resource names
  more than one effective target, and `400 malformed_resource` when it names a
  pattern.** It wrote at the first target, and bound a pattern such as `a/*` as a
  literal key, both with `200`. A write names one concrete path; nothing is bound
  when it does not.

### Fixed — a local-files mount is reached by relative and absolute paths alike

- **A `local/files` root is matched in canonical absolute form,** `/{peer_id}/…`,
  on path components. A mount registered with a relative prefix answered
  `404 no_root_mapping` to an absolute target naming the same path, and one
  registered absolute was not reached by a relative one, nor by a tree change
  written back to disk.

### Fixed — two local-files mounts over one subtree are refused however each is spelled

- **Registering a `local/files` root whose prefix overlaps an existing one is
  refused when one prefix is relative and the other absolute,** as it already
  was when both were spelled alike. The overlap is compared in the same
  canonical form the mounts are matched in, at registration and on restart.

### Changed — a subscription survives a liveness check that could not be read

- **When the store cannot be read to check a subscriber's capability, that one
  notification is withheld and marked lost with `storage_error`, and the
  subscription stays armed.** It used to end the subscription. A capability that
  is revoked, expired or no longer recorded still ends it, as before. Nothing is
  delivered either way; the next notification after the store recovers is.

### Added — the address of a WebSocket listener

- **`Peer.WebSocketAddrs` reports the bound address of every listener
  `ListenWebSocketReady` holds**, including the port a `:0` bind chose. A peer
  whose only listener was a WebSocket reported no address anywhere: `Peer.Addr`
  is the TCP listener's, and still is.

### Changed — validation

- Four `tree_operations.put_*` rows drive the zero-hash and `null` rules above:
  the zero hash creates at an unbound path and is refused at a bound one, a
  `null` `expected_hash` at a bound path is refused with the binding unchanged,
  and three other zero spellings are `400 invalid_request`. Every value is sent
  as raw CBOR, and every "unchanged" is read back with a `get`. They test a
  draft, so a peer that fails them is not wrong against the current text.
- Four `session_layer` rows (unknown transport type, `CLOSE` with a body, the
  retired type `0x03`, a tampered tag) now require that the session ends with
  **no byte sent**, as §4.0 says. They asserted only that no frame arrived, so a
  peer that answered with its own `CLOSE` passed.
- `session_layer.session_amend_zero_authenticate_grant_token_400` is replaced by
  `session_zero_authenticate_grant_token_establishes` (the zero hash
  establishes) and `session_malformed_authenticate_grant_token_400` (an empty
  byte string is `400`).
- `session_broken_copy_refusal_names_the_copy` requires `401
  authentication_failed` for an altered author signature and `403
  capability_denied` for a removed capability signature. It accepted any
  refusal.
- `connectivity.authenticate_entity_hashes` also checks that each `included`
  entry is keyed by its own content hash. It checked self-consistency only.
- Ten checks cite the sections that now hold their rules, not text that has
  since moved or been withdrawn. No outcome changes. `--profile` help computes
  the core category count (17) instead of stating one.

- Three `revision` rows drive a merge under `keep-both`, `source-wins` and
  `manual` in which no path changed on both sides: each one-sided edit and
  addition must be at its own path after the merge, with no conflict and no
  kept copy. A strategy decides only a path both sides changed.
- Twelve `tree_operations.core_*` rows drive four core rules through
  `system/tree:put` and `:get`, so `--profile core` scores them: non-canonical
  ECF and three not-ECF values in a written entity, a control character in the
  path (refused, and the session still answers), and the effective-target rules,
  including the two `put` refusals above.
- `resource_bounds.r1_payload_over_limit` sends the oversize frame inside a
  session and requires `413 payload_too_large`. A close no longer passes.
- The redial rows accept either a reused token or, from a peer that mints fresh,
  a fresh one with the replaced token revoked.
- `subscriptions.subscription_delivery_stops_when_the_subscriber_capability_is_revoked`:
  a subscription delivers one edit, the subscriber's capability is revoked, and
  the next edit must not be delivered; the subscription's lost marker carries
  `capability_revoked`.
- `session_layer.session_once_is_an_unknown_member`: an EXECUTE carrying
  `once: true` executes, and executes again, as any request with a member the
  protocol does not define. A connect `renew` carrying it is served.
- New rows: `security.handshake_tokens_from_concurrent_authenticates_leave_one_live`,
  `security.handshake_tokens_from_sequential_authenticates_leave_one_live`,
  `connectivity.shared_credential_live_after_every_category`.

### Changed — `ENTITY-CORE-PROTOCOL` 0.8.3.33 (a wire break with peers at 0.8.3.31 and earlier)

#### Requests and the receive boundary

- **Every response must be signed and name its request, on every binding.** A
  response that is neither is discarded. The option that made this opt-in is
  removed.
- **A session proof must name its channel and its declarations.** One that names
  neither is refused on every binding; both are required in the type registry.
- **A response is never answered.** A frame that decodes as CBOR, whose root is a
  response, and that fails the receive boundary is discarded and counted; nothing
  is written back. A frame that is not well-formed CBOR is still refused.
- **`authenticate.grant` is the record `{token}`.** One written as an entity
  envelope is refused `400 invalid_request`; it was read as no grant.
- **Resource admission comes before handler resolution and scope.** A request
  whose resource target is not a valid path is `400 invalid_path`, ahead of `404`
  and every `403`.
- **Resource admission judges `exclude` as well as `targets`, on the normalized
  entry.** An entry with an empty segment or a form that can never match is
  `400 invalid_path`. `entity://{peer}/x` is admitted as `/{peer}/x`;
  `entity://{peer}//x` and `entity:///x` are still refused. Admission no longer
  tests the first segment, so a pattern such as `/*/secret` is admitted, and a
  concrete entry whose first segment is not a peer id is refused by scope.
- **A path must not contain a control character** (U+0000–U+001F or U+007F), not
  only the null byte. It is `400 invalid_path` at admission and at a tree write.
- **`params` is an entity.** A request whose `params` is not one, or whose
  `content_hash` does not bind it, is `400 invalid_request`, before the signature.
- **`targets: []`, a `resource` with no `targets`, and `request_id: ""` are
  `400 invalid_request`**, before any authority is judged; they used to reach
  scope and answer `403`. This peer never sends an empty `request_id`; a refusal
  that read none carries the empty string.
- **Only the core's own members of a request are typed by the core.** A member an
  extension adds is no longer refused `400` ahead of the signature; the extension
  refuses a mistyped one where it reads it.
- **The receive boundary judges one cause at a time across the whole envelope:**
  the entity test, then every hash's format, then the bindings. Within hash
  format, a malformed hash wins over an unsupported one. A frame failing two
  causes now gets the same code on every run.
- **A connect operation carries no `author`, `capability`, `audience` or
  `expires_at`.** Each is `400 invalid_request`, judged after the
  operation's `501` and `409`. The peer's own `Execute` sends a connect operation
  bare.
- **Before a session is established**, an `authenticate` is recognised by its
  `uri` and `operation`; one with another member mistyped is refused `400`, not
  ended silently.
- **`put` checks the path, then the entity, then `expected_hash`.** A caller that
  may not write the path gets `403` whatever it sent, and a put whose entity is
  invalid gets `400` even when its `expected_hash` would also fail.

#### Signatures

- **Any verifying signature by the named signer suffices, at every check.** That
  covers the request's own signature, every chain link, every multi-signature
  constituent, the session proof, a response's signature and an offered grant.
  Extra signatures in `included`, by anyone, valid or not, no longer get an
  honest request, chain, grant or handshake refused. A grant's capability is the
  one its root names; a second capability in `included` no longer ends it.
- **The initiator checks the responder's identity entity, not the first
  candidate.** A `system/peer` with the same key and a further member no longer
  ends the handshake or becomes the recorded identity.
- **`system/signature` has no `algorithm` field.** This peer no longer writes it,
  so its signature entities hash differently from before; a received one is
  ignored.
- **A signature is judged by verifying its bytes, never by where it is stored or
  by its other fields.** Every reader of a signature pointer verifies what it
  finds, and something there that does not verify is "not found", not "unsigned".
  A write under `system/signature/` is an ordinary write under the caller's
  capability, and `400 signature_path_conflict` is gone.
- **Carrying a signature stores nothing.** An operation no longer binds the
  signatures its `included` carries. A handler that needs one later keeps it
  itself.
- **New handler: `system/signature:keep`.** It stores a signature at its pointer
  only if it verifies under the identity the request carries, and refuses in a
  fixed order: `400 invalid_params`, `400 signature_unverified` (the identity is
  not exactly the signer's), `400 unsupported_key_type`, `400
  signature_unverified` (the bytes), `404 target_not_held`. A target is held when
  it is bound at a path or retained by a handler that declared it; a signature is
  kept for as long as its target is held. `signature_unverified` is a new `400`
  code.
- **`keep` from a remote caller answers only what that caller could already
  read.** The request names one concrete path the caller may `get`. The signer
  must be the author, and the path must not be under `system/signature/`. The
  answer is *held* only when the target is bound at that path; otherwise it is
  `400`, `403 capability_denied` or `404 target_not_held`. `keep` is not in the
  default connection grants. The peer's own `keep` is unchanged.
- **Verification is strict and exact.** Ed25519 and Ed448 each refuse `S ≥ L`, a
  non-canonical, off-curve or small-order `A` or `R`, and a failing cofactorless
  equation. Ed25519 used to accept an identity-point signature, a non-canonical
  key and an order-2 key; Ed448 used to accept a signature that satisfied only
  the cofactored equation.

#### Addresses and authority

- **A request's target peer is the first segment of its dispatch path.** An
  `entity://X/…` whose `X` is not a peer id names no peer. It satisfies no grant
  and is never read as the local peer. A sub-dispatch to one is `400
  invalid_path`, and nothing is dispatched.
- **A path is absolute only if it begins with `/`.** `{X}/a` is under the local
  peer even when `X` is a peer id.
- **A mint at a caller's request reads each side in the frame of the party that
  signed it.** What is minted reads in this peer's frame, and the presented
  capability's resources read in its granter's. `system/capability:request` now
  answers `403 scope_exceeds_authority` where it used to mint wider than the
  caller's chain, and `200` where it used to refuse a legitimate request.

#### Transport

- **A listening peer also serves `ecs` over WebSocket, always on, on its own
  port.** The peer publishes it as its own `websocket` transport profile under
  `system/peer/transport/{peer_id_hex}/{profile-id}`. A peer bound to an
  unspecified address serves the listener but publishes no profile. A WebSocket
  connection counts against the inbound connection bound for as long as it is
  open. The stream port still closes an HTTP request line without answering.

#### Extensions that moved with the core

- **`EXTENSION-ATTESTATION`: a chain walk never goes deeper than 32
  attestations**, whatever depth a caller asks for.
- **`EXTENSION-QUORUM`: a statement is judged by one of the quorum's own earlier
  signer sets only when it succeeds or revokes that event.** A retired signer
  could otherwise sign any statement as the quorum by naming that event in
  `supersedes`.
- **`EXTENSION-ROLE`: an `assign` that would grant more than the caller holds is
  `403 scope_exceeds_authority`**, the code every mint at a caller's request uses.
  It was `assigner_authority_insufficient`.

### Changed — cross-peer subscription delivery (can stop an existing subscription)

- **A cross-peer notification is sent under the subscription's `deliver_token`**
  (`EXTENSION-SUBSCRIPTION` §1.2, `ENTITY-CORE-PROTOCOL` §5.2, §6.8). The token must be
  rooted at the peer that owns the target inbox and name this peer as grantee, and the
  delivery passes this peer's outbound authorization check, with the subscription
  handler's own grant as its ceiling. It used to be sent on the connection's capability,
  with the token loaded and not presented. **A subscription whose token is rooted
  anywhere else — for example at this peer — stops delivering.** Re-subscribe with a token
  the inbox's owner issued, or delegated from one it issued. A token revoked at the owner
  now stops delivery there.
- **`subscribe` accepts a `deliver_token` that names its inbox by absolute path**
  (`/{peer}/system/inbox/...`) as well as by `entity://` URI. The two are one pattern
  (`ENTITY-CORE-PROTOCOL` §5.4); the absolute form was refused.
- **`entity-sync` mints the token rooted at the destination peer**, delegated to the
  source, and says so when the destination's grant to it ends delivery before the
  requested `--ttl`.
- **When this peer sends a request to another peer under a credential that peer
  issued, it checks only where the credential came from**: that it was issued by the
  receiving peer, to this peer, and that its chain verifies. It no longer refuses the
  request because the credential has expired, has been revoked, or does not cover the
  request. The receiving peer decides those when the request arrives, and refuses it
  there with `403`. A token naming `system/inbox` for a delivery to
  `system/inbox/{name}` is now delivered; it was refused here, though the receiving
  peer accepts it. What the request may do is still bounded by this peer's own grant
  to the sending handler.

### Changed — live HTTP POST is switched off (until the transport is redesigned)

- **This peer no longer runs a session over HTTP POST.** Every POST to the live HTTP
  endpoint is answered with a response carrying `501 unsupported_operation`, whatever
  the request. Dialing another peer's live HTTP address fails locally with the same
  code, and nothing is sent. A peer no longer advertises a live HTTP profile. The
  session protocol requires an ordered byte stream, and HTTP POST has no defined way to
  carry it; the older handshake this endpoint ran is retired. Use TCP or WebSocket.
  HTTP polling (`GET`) is unaffected, including when it is mounted on the same
  listener.

### Changed — a token this peer issued is honored only while it holds its record of issuing it

- **Losing state can no longer widen what this peer honors.** Every root
  capability this peer signs and would honor is recorded in its own tree, at
  `system/capability/issued/{hex(hash)}`, before the token leaves the peer.
  When the token is presented, the peer refuses it `403 capability_denied` if
  it holds no such record. Before this, a peer that kept its key and lost its
  tree (an in-memory store restarted under a persistent name, for example)
  accepted every token it had ever issued again, revoked ones included.
- **After a restart with in-memory storage, every holder re-authenticates.**
  Tokens issued before the restart, from the handshake, from
  `system/capability` `request` or from an extension, are refused. A peer with
  persistent storage keeps its records and its revocations in the same store.
- **A failed record write fails the mint.** The operation answers
  `500 storage_error` (or `507 storage_full`) and delivers no token.
- **Revocation is unchanged**, and a record cannot undo it: a revoked token
  stays refused whether or not its record is present. Removing a record is
  not revocation; it makes this peer refuse the token.
- **The record is checked after every other check on the presented token.**
  A revoked token answers `403 capability_revoked`, an expired one
  `403 capability_expired`, and one used outside its scope the scope refusal,
  whether or not its record is present. Only a token that passes all of those
  and has no record is refused `403 capability_denied` for it.
- **A peer does not issue a token until its clock has passed the instant it
  started.** A holder that re-authenticates in the first millisecond after a
  restart could otherwise be issued a byte-identical copy of its pre-restart
  token, which would also make every token delegated from that one valid
  again. A peer whose clock does not advance within two seconds of starting
  fails to start.
- **Records of expired tokens are dropped.** Once a token has been expired
  for longer than the peer's declared clock skew, its record decides nothing.
  The peer drops such records at startup and every ten minutes while it
  serves. A token with no expiry keeps its record.
- **A root signed with this peer's key outside any of its operations needs a
  record written for it.** That includes a token an embedding application
  signs with the peer's key, or a multi-signature root the peer's key
  co-signs. Write it with authority over `system/capability/issued/`, which
  should be granted as you would grant administration.
- Go API: `capability.RecordIssuance`, `capability.HoldsIssuanceRecord`,
  `capability.IssuedHere`, `capability.IssuancePathFor`,
  `capability.SweepIssuanceRecords`, `capability.AwaitClockPast` and
  `HandlerContext.RecordIssuance` are added. `types.PartialResultData`'s
  `ConsumersErrored` field is removed: it was never populated, and the `207`
  partial-result envelope defines no such member.
- **The record is written by the peer itself**, as part of the operation that
  issues the token. It is not attributed to the issuing handler's grant or to
  the caller's capability.

### Fixed — reads that went past a caller's grant

- **A subscription record whose pattern is not absolute is not re-armed at
  restart.** `subscribe` never stores one; a planted record with a bare `*`
  passed the capability check as this peer's namespace and then matched every
  peer's paths.
- **`tree:extract` with `since` filters each binding**, as full and `paths`
  extracts already did. A grant that excludes a sub-path inside the prefix no
  longer receives the excluded entities in a since-mode extract.
- **A `tree:put` compare-and-swap conflict no longer prints the current hash.**
  A caller that may write a path but not read it learned what was bound there.
  `409 hash_mismatch` is unchanged; a caller that may read the path asks
  `tree:get` for its hash.
- **A caller capability that does not decode is refused** by the tree
  handler's per-path checks. It used to be treated as allowing everything.
- **`content:get` serves a hash only when the caller may `get` its leaf**,
  `{namespace}/{hex(hash)}`, in the `system/content` frame. A grant that
  excluded one leaf of a namespace still received it. A refused leaf is
  answered exactly as a hash not held (`missing`), and it is never looked up
  through a storage-substitute source. The handler now declares a serve bound
  (`max_scope`: `get` on `/*/*`).
- **A restart re-decides every stored subscription's disclosure level** from
  its stored capability, instead of trusting the level written in the record.
  A record is armed only when that capability is held, names the subscriber
  as its grantee and grants `subscribe` over the pattern, and it is armed at
  the narrower of the stored and re-decided levels. A caller allowed to write
  subscription records but not to read the paths they watch could otherwise
  arm a subscription that delivered every change, with payloads, after the
  next restart. Go API, breaking: `subscription.Engine.Load` takes the local
  peer id.

### Changed — store failures are reported as store failures

- **A delete whose unbind fails answers `500 storage_error`**, not
  `404 not_found`. It used to report that the path was not bound while the
  binding was still there.
- **A store failure in any handler answers `500 storage_error`**, or
  `507 storage_full` when the database is full, instead of the generic 500. A content-store failure on `tree:put` is no longer
  reported as `not_found`.
- **A write whose binding landed is never answered as a refusal.** If the
  binding committed and only the asynchronous change event could not be
  queued, the write now succeeds. The lost event is reported separately.
- **A tree listing whose store read fails partway answers `500 storage_error`**,
  not a `200` holding the entries read so far. The same holds for a snapshot
  or extract over a prefix.
- **A SQLite compare-and-swap whose read fails is a storage error**, not
  "no binding".
- **Content retention checks report their failures.** Keeping a signature is
  refused with `storage_error` when the peer cannot establish that the
  signed entity is held.
- Go API, breaking: `LocationIndex.Remove` returns `(hash.Hash, bool, error)`;
  `RemoveWithContext` and `HandlerContext.TreeRemove` gain an error; a
  non-nil error from `LocationIndex.Set` now always means the binding did not
  land, and `CascadeResult.EventDeliveryErr` carries a lost event;
  `store.Held`, `BindsHash`, `Retained` and `RetainsUnder` return
  `(bool, error)`. `store.ListChecked` and the `store.ListReader` interface
  are added, and every index in `core/store` implements `ListErr`. `List`,
  `Get`, `Has` and `LenPrefix` still report no error.

### Changed — error codes on the wire

- **An unclassified handler failure answers `500 internal_error`**, the
  protocol's default 500 code. It used to answer `500 handler_error`, a code
  no specification defines.
- **REVISION names what was not found.** A version not held answers
  `404 version_not_found` at `diff`, `cherry-pick`, `revert`, `merge`
  (`remote_version`), `checkout` by version, `branch` create (`from`) and
  `tag` create (`version`). A branch not held answers `404 branch_not_found`
  at `checkout` and `branch` delete, a tag not held `404 tag_not_found` at
  `tag` delete, and `resolve` on a path with no conflict `404 no_conflict`.
  Each used to answer `404 not_found`.

### Changed — a reciprocal grant is carried, never named

- **A peer wielding the reciprocal grant it was given must carry the grant,
  the granter's signature and the granter's identity.** A request that names
  the grant by hash alone is refused `403`. Peers that still wield by
  reference cannot reach back to this peer.

### Changed — a trie node that does not resolve is `502 incomplete_walk` (EXTENSION-TREE §3.8)

- **A tree or revision operation that cannot resolve a trie node it needs now
  answers `502 incomplete_walk`**, carrying `missing_hash` (the node) and
  `declared_by` (the node, snapshot or version that named it). It used to skip
  the node and answer a shorter `200`. This covers `tree` `diff`, `merge` and
  `extract` (full and `since`), and `revision` `diff`, `status`, `checkout`,
  `merge`, `cherry-pick`, `revert`, `fetch-diff`, `commit`, and an apply.
  Under a caller capability a node the caller may not read gives the same
  answer as a node the peer does not hold. A checkout now computes its diff
  before it moves head, so a failed walk moves nothing.
- **A `tree` `extract` (full, `paths` and `since`) whose trie binds a value
  entity the peer does not hold now answers `502 incomplete_walk`**, with
  `missing_hash` the value entity and `declared_by` the trie node whose bucket
  binds it. It used to omit the entity from `included` and answer `200`, an
  envelope whose own root reaches an entity it does not carry. Walks that read
  only keys and value hashes (`diff`, `merge` classification, enumeration) are
  unchanged. Go API: `tree.CollectTrieClosure` (strict on leaves) and
  `tree.CollectTrieNodes` (nodes only) are added;
  `tree.CollectTrieEntitiesExcept` still omits a leaf it cannot resolve.
- Go API, breaking: `tree.CollectAllBindings` returns `(map, error)`;
  `tree.TrieDiff` returns a fifth `error`; `tree.BranchSize` and
  `tree.CollectSubtreeTuples` take the node's hash and return an error;
  `tree.CollectTrieEntitiesExcept` returns an error. A zero root is the empty
  trie. `tree.IncompleteWalkError`, `tree.ErrIncompleteWalk` and
  `tree.IncompleteWalkResponse` are added, and `types.ErrorData` gains
  `MissingHash` and `DeclaredBy`.

### Fixed — a revision operation never runs over an unfinished apply

- **A merge, cherry-pick or revert that stopped partway is completed before any
  revision operation reads or moves that prefix.** `commit` and `checkout` no
  longer record or move from a half-applied tree, and `status`, `log`,
  `branch`, `tag`, `resolve`, `fetch`, `fetch-diff` and `push` no longer answer
  from the version before the apply.
- **An unfinished apply is completed when the peer starts, under every prefix,
  including one with no revision config.** The record it leaves now carries the
  prefix, the version being applied and the head it replaces, so the peer no
  longer waits for the prefix's next revision operation, during which a tree
  `get` read the half-applied tree. Completing it is recorded as the peer's own
  act, never as the caller of the operation that found it.
- **Applying a version no longer overwrites a write that landed meanwhile.** On
  first apply and on completion, a path is bound only if it still holds what the
  previous head bound there; a path that already holds the new value is left,
  and a path that holds anything else keeps it.

### Added — a follower is told when its own edit lost a merge

- **A peer that fast-forwards onto a merge of its own previous head records its
  own conflicts.** It classifies that merge under its own merge rule and writes a
  conflict at each path it would have left open, with `caller_side` naming its
  own side, so its losing edit stays reachable. Nothing is rebound and no version
  is minted. A later fast-forward that rebinds the path, by a version that does
  not leave it open, removes the conflict.

### Removed — REVISION `merge` no longer takes a `source_envelope`

- **`system/revision` `merge` has no `source_envelope` parameter.** The
  specification declares none, so a peer that does not know the field ignored it
  and the same request had two answers. A merge that carries one now reads as if
  it did not: with no `remote_version` it is `400 invalid_params`, and with a
  version that only the envelope held it is `404 version_not_found`. To take a
  remote's history, use `pull`, or a client-mode `fetch` followed by `merge`.
  The tree handler's `merge` keeps its `source_envelope`.
- **`config` and `merge-config` refuse a dispatch that serves no principal** and
  is not the peer's own act: `403 capability_denied`, before anything is written.

### Changed — `content.IngestBlob` is renamed `StoreBlob`, because it does not ingest

- **`content.IngestBlob` is now `content.StoreBlob`, unchanged in behaviour: it
  writes the content store and nothing else.** Content written that way is not
  served by `system/content:get`, which admits a hash only as bound under the
  namespace it is asked in. The old name read as a complete ingest and produced
  content that looked present locally and was missing to every peer. To make
  content servable, dispatch `system/content:ingest`.
- **`content.BindingPath(namespace, h)` is exported**: the canonical path an
  ingest binds at and a get resolves at, in the full 66-hex form.

### Removed — the durability extension

- **The durability extension is no longer implemented.** It has been withdrawn
  from the specifications; a write's answer reports what the write did, and
  durability is not a protocol property.
- **`durability_request` on an EXECUTE is now an unknown member and is
  ignored.** The request is dispatched and answered exactly as it would be
  without it. A malformed `durability_request` is no longer refused
  `400 invalid_request`; a level that cannot be met is no longer refused
  `412`; a repeated `(author, request_id)` is no longer answered `409` on the
  extension's account; and an asynchronous `deliver_to` request is
  acknowledged with the plain `202`.
- **Responses no longer carry a `durability` field**, and the peer no longer
  publishes a durability advertisement at `system/durability`.
- **The `system/durability-request`, `system/durability-result` and
  `system/durability-advertisement` types are no longer registered.**
- **The validator's `durability` category is removed**, along with the
  durability scenario in the multi-peer convergence run.
- Go API: `types.DurabilityRequestData`, `DurabilityResultData`,
  `DurabilityAdvertisementData` and their constants,
  `ExecuteData.DurabilityRequest`, `ExecuteResponseData.Durability`,
  `protocol.DurabilityPolicy`, `AsyncDelivery.DurabilityRequest` and
  `handler.StatusPreconditionFailed` are removed.

### Fixed

- **A peer-relative `deliver_to` is accepted as local.** It was refused.
- **A token minted with no grants is sent as `grants: []`**, never `null`.
- **A carried request admitted from an inbox is judged on its own deadline**
  (`EXTENSION-INBOX` §3.2a step 5). The wrapper's deadline was enforced, but the
  carried request's own `expires_at` — which may be earlier — was not, and a carried
  request with no `expires_at` was not refused. Each is now refused as on a direct
  request — `400 invalid_request` or `403 request_expired` — and is not executed.
- **A carried request refused before it runs has its refusal delivered** to its
  `deliver_to`, once, as a `system/inbox/delivery` carrying the refusal's status and
  error (`EXTENSION-INBOX` 5.13 §3.2a step 5). It was dropped, so the author could not
  tell a refused request from a lost one.
- **A carried request whose wrapper has expired is refused `403 request_expired`**
  (`EXTENSION-INBOX` 5.13 §3.2a step 2), the code for an author's deadline. It was
  `403 capability_expired`.
- **`relay.WrapCarried` refuses an EXECUTE with no `expires_at` of its own**, which an
  admitting peer would refuse.
- **RELAY reports a next hop's refusal as that refusal.** A hop that answered
  `403` used to reach the caller as `200`.
- **A mistyped request that arrives while a session drains is answered `503`**,
  not dropped.
- **A continuation `resume` can no longer direct its result past the resumer's
  authority.** A `resume` request's `deliver_to` had the peer authorize the
  result delivery without checking it against the resumer's capability, so a
  caller holding `resume` could have the peer deliver into, or act on, a path
  the caller held nothing on. It is now bounded as an install's `deliver_to`
  is, and refused `403 scope_exceeds_authority` before the suspended
  continuation is consumed.
- **A role capability is revoked by marker on every path that ends it.** An
  exclusion that arrives by sync, and the rollback when an exclusion lands during
  `assign`, `re-derive` or `delegate`, used to remove the capability's binding and
  write no revocation marker, so the capability stayed valid.
- **Re-deriving one role no longer revokes the peer's other roles.** Re-derive
  revoked every role capability the peer held in the context, and every delegation
  it had received; it now revokes only the capability it replaces.

### Added

- **`validate-peer`: four categories for requests that reach a peer without its
  author's own secure session**, and for subscription delivery.
  `inbox_carried_admission` deposits carried requests in an inbox and checks that one
  without its own `expires_at` and one past it are not
  executed; a positive control decides whether the peer builds carried admission, and
  where it does not the rows report NOT APPLICABLE as a warning. `post_unprotected`
  checks that no live HTTP session can be started, and where one can, that a request
  over HTTP POST without `expires_at` is refused `400`; while live HTTP is switched off
  its two request rows report NOT APPLICABLE. `cross_peer_http_subscription` gains the
  same first check.
  `subscription_presented_token` and `subscription_default_grants` check that a
  notification is delivered by a `deliver_token` rooted at the inbox's owner, and not by
  a revoked one or one rooted elsewhere. New flag: `-require-carried-admission` turns NOT
  APPLICABLE into a failure for a peer known to support the surface.
- **Serve-bound ceiling for caller-serving handler accesses** (`ENTITY-CORE-PROTOCOL`
  §6.3 / §6.8). A handler access made to serve a live caller's request at a path is
  now authorized by the caller's capability **and** the handler's *serve bound* — a
  ceiling that is the handler manifest's `max_scope` when declared, otherwise the
  handler's own grant. A caller cannot direct a handler past its declared reach even
  with a broader capability. New exported API: `capability.ServeBound`,
  `capability.CheckCallerPath`, the `HandlerContext.ServeBound` field, and the
  `HandlerContext.CheckCallerPath` method. This is additive — no handler ships a
  narrowing `max_scope` yet, so no request that was admitted before is refused now.

## [0.10.0] — 2026-09-20

_Protocol: Entity Core Protocol **V7**, carried out-of-band per [ADR-0002]. The
revision each claim was measured against is named at its own site. Conformance
gate green at `1666 · 0F · 0S · 0W` over 68 categories, measured 2026-09-15._

**A MINOR, not a patch.** Pre-1.0 SemVer puts breaking changes in the MINOR field,
and this span moved error codes, statuses and authorization outcomes that an
existing caller can observe. *Breaking* is measured against what this project
promises to keep: **the wire** — the status and error code a peer emits for a
given request, and whether that request is admitted at all — and **the exported
Go API of `core` and `ext`**. Internal packages, log prose, and the validator's
own output shapes are outside that line.

### Changed in ways that can break an existing caller

- **A registered handler that does not implement the named operation answers
  `501 unsupported_operation`, not `400 unknown_operation`**
  (`ENTITY-CORE-PROTOCOL` §3.3 / §6.2). `unknown_operation` is retired as a
  synonym that MUST NOT be emitted, and the sweep covered all 26 emit sites: the
  25 handler `default:` arms across `core/tree` and `ext/*`, plus the connect
  path, where an unrecognized connect operation is §4.7's `400 invalid_request`
  rather than the 501 case. A client branching on that pair sees neither the
  status nor the code it used to. The spelling is now absent from the tree.
- **`system/tree:put` error codes moved to EXTENSION-TREE Appendix A.** `put`
  answered `400 invalid_entity` — a code defined in no specification — at both
  its decode and its validate site. The validate site now branches, because
  `Validate` checks empty type/data before the hash: a decode failure or a
  structural defect is `400 invalid_request`, a content-hash mismatch is
  `400 hash_mismatch`. The 409 CAS-race `hash_mismatch` rows were already
  conformant and are untouched.
- **`system/tree:put` rejects an absent `content_hash` as `400 invalid_request`,
  not `400 hash_mismatch`** (EXTENSION-TREE Appendix A `put` row 1, v4.5;
  `ENTITY-NATIVE-TYPE-SYSTEM` §8.1 — content_hash is a required field of
  `core/entity`). An absent required field is a structural defect decided in
  step 1 of the §6.3 admission ladder, ahead of the step-2 hash-value compare;
  a present-but-mismatching hash stays `hash_mismatch`. Previously go conflated
  the two (both `hash_mismatch`). `put` is a receipt path: the hash is authored
  by the SDK, never by the peer.
- **`system/tree:put` answers a `content_hash` naming an unsupported format code
  with `400 unsupported_content_hash_format`, not `400 invalid_request`**
  (EXTENSION-TREE Appendix A `put` row 4, v4.5; `ENTITY-CORE-PROTOCOL` §4.7 row 5
  / §1.2 ingest-dispatch). A well-formed hash byte string the peer cannot verify
  by format is distinct from a structurally-malformed one; a mis-sized hash under
  a *known* format stays `invalid_request`. Previously go flattened the
  unknown-format decode error into `invalid_request`.
- **A grant-exclude that cannot match anything now excludes everything, and a
  capability carrying an unmatchable scope pattern is refused as invalid.** The
  never-match sentinel is directional: fail-closed in an include (covers nothing)
  but fail-**open** in an exclude (carves out nothing), which made a grant
  silently wider than its author wrote. Evaluation now denies; authoring and
  verification refuse — `400 invalid_path` at
  `system/capability:{request,delegate}` (§6.2), `capability_denied` at chain
  verification (§5.5). A request such a capability used to authorize is now
  refused, and the capability itself no longer mints.
- **An outbound sub-dispatch is authorized before it leaves the peer (§5.2).**
  A handler dispatching to a foreign peer must now present a capability rooted at
  that target, or hold a grant whose **peers** scope covers it; with neither, the
  dispatch is `403` instead of going out. The peers dimension was not previously
  enforced on this path, so a handler that reached a foreign peer on ambient
  authority alone stops doing so. `operations` and `peers` are matched as
  id-scopes — literally, bare `*` and trailing `/*` — never through the §5.4 path
  matcher.
- **An advertised served scope names `/*/*` on its resources axis, not a bare
  `*`.** Canonicalization (§5.5) resolves a bare `*` to the local namespace only,
  so as the parent of the advertisement subset check it **dropped** — not narrowed
  — any grant whose resource names a foreign namespace, meaning an operator
  widening a grant silently deleted it. Advertisements a consumer has pinned will
  differ. `operations` stays bare `*`; it is not a path axis. A declared
  `MaxScope` is untouched.
- **A peers pattern is canonicalized at comparison, and an unresolvable exclude
  fails closed** (rule 4). Previously an exclude that could not be resolved was
  ignored, so a child grant could widen the peers it applies to past its parent's.
- **A malformed frame gets a coded error on the wire before the connection
  closes, and a whole-decoded refusal keeps the connection open** (§4.11). A peer
  used to answer an undecodable frame, or one that is not a recognized message
  type, by simply hanging up — indistinguishable from the network failing, and
  destructive of the unrelated requests multiplexed on the same connection. It
  now answers `400 invalid_request` first, and where the frame decoded whole it
  keeps serving. A caller that treated a silent hang-up as the signal must read
  the error instead. A genuine network drop — a reset, a broken pipe, a timeout —
  is told apart from a malformed frame and stays silent, rather than blaming the
  caller for the network.
- **A read that excludes exactly the path it named is refused, not answered with
  everything.** `system/tree:get` in its widest listing form now returns
  `400 path_required` for a request that resolves to nothing, matching the
  disposition the two narrower read operations already drew; it previously
  exported every entity in the tree. A malformed entry anywhere in
  `extract.paths[]` is `400 invalid_path` for the **whole** request, validated
  before any read, rather than being skipped per entry.
- **Connect-handshake refusals were brought to §4.6 / §4.7.** An absent or empty
  `protocols` list is `400 invalid_request`; a `peer_id` that does not equal the
  authenticated identity is refused; out-of-order handshake messages answer `409`;
  a non-connect operation before the handshake completes is
  `401 authentication_failed`. Each of these answered differently before.
- **`system/handlers:{register,unregister}` with an absent resource is
  `400 path_required`, and the reservation refusing registration under `system/*`
  is withdrawn** — a registration the peer used to reject now succeeds.
- **A frame carrying a CBOR tag at any depth is refused at the receive
  boundary** (`ENTITY-CBOR-ENCODING` §6.3 — tags are non-canonical in ECF and
  MUST NOT be accepted, forwarded, or silently stripped). Such a frame used to be
  admitted: the package decoder runs with tags allowed, an entity's `data` is
  held raw to preserve byte fidelity for hashing, and a tagged entity
  self-verifies because the sender hashed the same tagged bytes — so nothing
  short of an explicit walk could see it. `Envelope.ValidateAll` now walks every
  `data` field, including nested ones, and rejects definite- and
  indefinite-length non-canonical items alike.
- **`capability.IsAttenuated` takes a fifth parameter**, `localPeerID
  crypto.PeerID`, required to canonicalize a peers-scope pattern at the point of
  comparison. This is a compile break for an external caller; it is the only
  exported signature in `core`/`ext` that changed.
- **`history` `max_depth` no longer prunes, and is documented RESERVED.** It
  enforced nothing: prune walked head→`max_depth` and returned without mutating,
  so the head still reached every transition, and there is no garbage collector
  anywhere in the cohort to reclaim an unlinked tail. The walk — an
  `O(max_depth)` content-store read after every recorded write, achieving nothing
  — is removed, and the field's type doc says it is not enforced, so nothing
  sizes a retention plan against it as a guarantee. A caller that believed it
  bounded a chain never had that bound; a real bound needs a rewrite cascade, a
  head-side counter, a segmented chain or a reclaim pass, and that design call is
  deferred rather than invented.

### Added

- **The §4.11 pre-admission refusal conformance class**, five arms driven over
  raw sockets, including the one the specification calls out as never previously
  exercised: a garbled frame arriving on a connection already carrying an active
  request must not disturb it, and the connection must keep serving new work
  afterward. Every arm is mutation-verified — reverting to the old bare hang-up
  turns it red.
- **An entity resolved by hash from a wire-supplied `included` map has its map
  key bound to its recomputed content hash at the trust boundary.** Self
  consistency is not that binding, and its absence was a capability/identity
  forgery. Closed at the boundary, not per call site.
- **`Connection.IsOutbound()` / `Connection.Direction()`** — connection direction
  is now observable rather than inferred.
- **`peerissued.NormalizeName`** is exported as a cross-implementation contract,
  so the name a registry issues normalizes identically in every implementation.
- **Relay §8 store bounds (EXTENSION-RELAY v1.3)** — the retention clamp (§8.1)
  and storage refusal (§8.2), `expires_at` on forward-request clamped on the
  §6.2.1 fallback, and a self-advertise seam that publishes the bounds so a peer
  can see them before it relies on them.
- **Peer-wiring advertisement** (`ext/relay/peerwiring`) and maintain-peer
  relationship existence derived from the tree rather than a process-scoped map,
  so it survives a restart.
- **`corpus-sig-verify`** — a standing verifier for the ECF conformance signature
  vectors, which were recomputed under the §7.3 rules.
- **The validation suite is 68 categories**, up from 66, adding the exclude
  matrix, effective-resource, resolution-integrity, serving-capability-scope,
  origination, connect-error and `tree:put` error-code families. `-list-categories`
  prints the live set.

### Fixed

- **A published root recovers rather than stalling**: local-files rehydration
  restarts, the loop guard keys on content rather than a clock, and watcher
  liveness is a fact in the tree instead of process state.
- **The last-burst write loss was a stale tracked-root read, not the CAS loop** —
  auto-versioning re-reads the tracked root inside the loop.
- **A chain-error lost marker carries its `TargetPeerID`**, and a subscription
  binder reaps itself; a pull failure carries the downstream error code on its
  `502` rather than flattening it.
- **A remote denial-of-service in the store-path boundary** — the path check is
  total, not an assert.

## [0.9.0] — 2026-08-24

_Protocol: Entity Core Protocol **V7**, carried out-of-band per [ADR-0002]. The
revision each claim was measured against is named at its own site — README
(`--profile core`, V7 §9.0 as folded at v7.75), `docs/STATUS.md`, and the
entries below._

Highlights since `v0.8.0`, all measured in-tree:

- **Published-root convergence holds under load (§6.5.6).** The undebounced
  publisher spawned one goroutine per tracked-root advance, each carrying a
  captured root hash; under CPU contention a late goroutine could publish a
  **stale** root last, leaving the published root behind the tracked root
  indefinitely — a convergence failure, not a slow one (the tell was
  `seq > writes` with `converged=false`: work done, wrong root landed). Fixed by
  routing every advance through a single newest-wins coalescing slot, the same
  path the debounced mode always used. `TestRepublishConvergenceUndebounced`
  now converges in ~1 ms at `GOMAXPROCS=1` (0/8 failures, was reproducible ~3/8
  before); `TestOnTreeChangeRecordsNewestInSlot` pins the invariant
  deterministically; race-clean. Measured 2026-08-24.
- **Compute budget: the `depth` limit is honored end-to-end (§5.2).** The eval
  depth limit is sourced from the capability's **grant-level**
  `constraints["system/compute"]["max_compute_depth"]` (ENTITY-CORE-PROTOCOL §5),
  not the token top level and not a param — the reader was corrected, and the
  compute-corpus wire driver now transmits it through a constraint-bearing
  capability. Result: the 362-vector compute corpus **LOCKs 362/362** go-in-process
  vs go-over-wire (the depth-sensitive vectors `cv9a-map-depth-exceeded-contains`
  and `recurse/tail-sum` previously forked at the peer default depth). Spec-issue
  `2026-08-22-a` routes the §5.2 pseudocode wording upstream. Measured @ `0e34e3e`.
- **Conformance gate at 1572 · 0F · 0S · 0W** across six passes — four scoring
  passes (all surfaces, core profile, `serving_mode`, `registry_issuer`) behind
  two static peer-free ones that fail fast (the v767 corpus, and the conformance
  register ratchet). Reproduces identically under the non-floor `sha384` home
  format. Measured 2026-08-13.
- **`conformance-register`**: emits the conformance category register — every
  check the oracle declares, its citation, its profile membership, whether it
  contacts the peer at all, and which tier its requirement lives in — resolving
  each citation against the live spec trees. 1165 checks across 66 categories.
  `-boundary` reports the adoption line: the core floor binds every peer, an
  extension is adopted and its absence is a SKIP, never a FAIL.
- **`corpus-check`**: one contract over every conformance corpus — the committed
  artifact matches its pinned sha, the committed source still re-encodes to it,
  and multiple copies agree byte for byte. Replaces a per-corpus process under
  which the 71-vector ECF corpus had neither assertion.
- **`ext/` grown to 28 system extensions**, including `attestation`, `compute`,
  `continuation`, `network`, `quorum`, `registry`, `relay`, `revision`,
  `signaling`, and the storage-substitute pair.
- **Cross-implementation validation tooling**: `validate-peer` — 66 categories
  at `3cfec93` (`-list-categories` prints the live set), core/full profiles,
  JSON output — plus `peer-manager` (orchestrates Go, Rust, and Python peers,
  the latter two containerized) and the six-pass
  `scripts/validate-complete.sh` gate.
- **Local-files containment hardened** — the §8.3 rule has three parts and the
  spec enumerated two; the component-boundary defense is now implemented and
  regression-tested, and the spec gained vector `LF-CONTAIN-BOUNDARY-1`.
- **v767 conformance corpus tooling**: `agility-corpus-verify` and
  `agility-corpus-build`, the latter self-checked by re-encoding an already-pinned
  artifact byte-for-byte before it is trusted to write one.

## [0.8.0] — 2026-06-21

- Initial public research-preview release.

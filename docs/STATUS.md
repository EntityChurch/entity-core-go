# entity-core-go — status

_Updated: 2026-12-21 · release: **0.12.0** (`CHANGELOG.md`) · protocol implemented: `ENTITY-CORE-PROTOCOL` **0.8.4.20**_

**This file is the rolling status for this repo** — one file, re-measured rather
than appended to. It replaces its previous text whole on each update.

## What it is

The Go reference implementation of the Entity Core Protocol — one of three
independent ground-up implementations (with `entity-core-rust` and
`entity-core-py`) — and the home of `validate-peer`, the cross-implementation
conformance validator the three are measured with.

- **Three Go modules** in one `go.work` workspace: `core` (the protocol library,
  a strict 13-package DAG: `errors → ecf → hash → entity, crypto, store, types,
  wire → capability → handler → protocol, tree → peer`), `ext` (32 system
  extensions, each depending only on `core`), and `cmd` (the peer, the validator
  and interop tooling).
- **Go 1.25, pure Go, no cgo.** `core/go.mod` is the list of external
  dependencies; read it rather than a count here.
- **Build and test with `make` and `podman` only**; no host Go toolchain is
  required. See the README.
- **Maturity: pre-1.0 research preview.** The wire and the exported Go API of
  `core` and `ext` still take breaking changes in a MINOR release; each one is
  listed with what a caller must do in `CHANGELOG.md`.

## Where it is

**Protocol text implemented: `ENTITY-CORE-PROTOCOL` 0.8.4.20**
(`specs/ENTITY-CORE-PROTOCOL.md` sha256
`304338e21ae8ac10051eaf24795e2472bd8a990a153fff8063476438c4e582d0`). 0.8.4.20 is
not yet a tagged protocol release; this line is restated when it is. 0.12.0
changes several wire answers that 0.11.0 gives (the CHANGELOG's breaking section
lists each), and `system/revision` in particular is not compatible with 0.11.0:
its conflict record and its merge rule changed shape.

**Conformance, measured 2026-12-21** with `./scripts/validate-complete.sh`,
every pass exit 0, each number anchored on that pass's `check_set_digest`:

| Pass | P / W / F / S | check set |
|---|---|---|
| 1, every surface, over `ecs` | **2097 / 9 / 0 / 0** of 2106 | `sha256:d1a94496…` |
| 1b, core profile | **953 / 9 / 0 / 0** of 962, plus 131 rows out of profile | `sha256:f66c8a58…` |
| 6, every surface, over `plain` | **2091 / 9 / 0 / 0** of 2100 | `sha256:8cb389c9…` |
| 8, every surface, over `tls13` | **2093 / 9 / 0 / 0** of 2102 | `sha256:4aaf481e…` |

The gate's other passes are 0 F, 0 S. A skip counts as a failure. The validator
defines its categories in one place; `go run ./cmd/validate-peer -list-categories`
prints the live set.

**What changed since 0.11.0, in one paragraph** (the CHANGELOG has each item):
`system/revision` merges each path by its own frontier and keeps an open
conflict as a record inside the versioned prefix, so every peer holding a version
holds its conflicts; a failed pull says which party failed. Two new extensions
reach the host: `host/filesystem` serves the host's directories as named roots,
keeps what a deletion from elsewhere would destroy for recovery, and never rolls
back a change it missed; `host/process` runs a program a grant names. A mint at a
caller's request passes on no more than the presented capability could, a
handshake mint revokes nothing, a handler's own writes are judged against its
grant, and a stored record arms only while it is the record its operation wrote.

**Deliberately switched off or removed:**

- **Live HTTP POST sessions** answer `501 unsupported_operation`; a session needs
  an ordered byte stream, which HTTP POST does not define. HTTP polling (`GET`)
  works.
- **The durability extension** is withdrawn from the specifications and no
  longer implemented; `durability_request` is ignored as an unknown member.
- **`system/revision`'s whole-tree merge** and its peer-local conflict store are
  removed; per-file is the only build.
- **The peer serves `host/filesystem`, not `local/files`.** The `local/files`
  package (`ext/localfiles`) still ships, for a program that embeds it.

## Known limits

- **No number here is a WebRTC transport claim.** The signaling and hole-punch
  rows prove that implementations agree on coordination bytes. Two real
  browser peers over a real data channel, and a punch across two real
  independent NATs, have not been run.
- **The cross-implementation cohort passing one validator is cohort-consistent,
  not independent convergence.** The validator has itself been the defect
  before; read its output accordingly.

## Next

- Track the protocol's next revision: implement from a landed proposal or
  draft, and route a gap or an ambiguity upstream rather than defining it here.
- Keep the conformance figures above re-measured, never carried across a change
  to the code or the check set.

The project history behind this file, from the first release to 2026-10, is kept
in the repository's internal working notes and is not part of the published
documentation.

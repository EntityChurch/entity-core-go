# entity-core-go — status

_Updated: 2026-12-03 · release: **0.11.0** (`CHANGELOG.md`) · protocol implemented: `ENTITY-CORE-PROTOCOL` **0.8.4**_

**This file is the rolling status for this repo** — one file, re-measured rather
than appended to. It replaces its previous text whole on each update.

## What it is

The Go reference implementation of the Entity Core Protocol — one of three
independent ground-up implementations (with `entity-core-rust` and
`entity-core-py`) — and the home of `validate-peer`, the cross-implementation
conformance validator the three are measured with.

- **Three Go modules** in one `go.work` workspace: `core` (the protocol library,
  a strict 13-package DAG: `errors → ecf → hash → entity, crypto, store, types,
  wire → capability → handler → protocol, tree → peer`), `ext` (28 system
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

**Protocol text implemented: `ENTITY-CORE-PROTOCOL` 0.8.4**
(`specs/ENTITY-CORE-PROTOCOL.md` sha256
`79f84bb1b76d3e05dfbba9690b745bda845f9965eab1fa6cb2d9e35157548668`). 0.8.4 is not
yet a tagged protocol release; this line is restated when it is. 0.8.4 is a wire
break with the protocol 0.10.0 implemented, so **0.11.0 does not interoperate
with a peer at 0.10.0 or earlier.**

**Conformance, measured 2026-12-03** with `./scripts/validate-complete.sh`,
every pass exit 0, each number anchored on that pass's `check_set_digest`:

| Pass | P / W / F / S | check set |
|---|---|---|
| 1, every surface, over `ecs` | **1945 / 12 / 0 / 0** of 1957 | `sha256:1be2486c…` |
| 1b, core profile | **888 / 12 / 0 / 0** of 1025, plus 125 rows out of profile | `sha256:d25b0e50…` |
| 6, every surface, over `plain` | **1939 / 12 / 0 / 0** of 1951 | `sha256:776f8713…` |
| 8, every surface, over `tls13` | **1941 / 12 / 0 / 0** of 1953 | `sha256:393a8676…` |

The gate's other passes are 0 F, 0 S. A skip counts as a failure. The validator
defines 79 categories; `go run ./cmd/validate-peer -list-categories` prints the
live set.

**What changed since 0.10.0, in one paragraph** (the CHANGELOG has each item):
every connection is an authenticated, encrypted session over a named channel
binding (`ecs` and `tls13` served by default, `plain` only on request); every
response is signed and names its request; a handler's authority is the grant it
declares, with no default self-grant; a token this peer issued is honored only
while it holds its record of issuing it; cross-peer subscription delivery runs
under a token rooted at the inbox's owner; store failures and unresolvable trie
nodes are reported as what they are rather than as `not_found` or a short `200`.

**Deliberately switched off or removed:**

- **Live HTTP POST sessions** answer `501 unsupported_operation`; a session needs
  an ordered byte stream, which HTTP POST does not define. HTTP polling (`GET`)
  works.
- **The durability extension** is withdrawn from the specifications and no
  longer implemented; `durability_request` is ignored as an unknown member.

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

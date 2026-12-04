// Package role implements the system/role handler per EXTENSION-ROLE v2.9.
//
// Roles are named bundles of capability grant entries that the role handler
// issues as capability tokens when a peer is assigned to a role within a
// context. The role extension is a management abstraction over the
// capability system (V7 §5) — capabilities remain the enforcement mechanism;
// roles add organizational structure on top.
//
// # Operations
//
//   - define     — write or mutate a role definition (RL2 at write-time + re-derive cascade)
//   - assign     — bind a peer to a role within a context (RL2 + grant derivation)
//   - unassign   — remove an assignment and revoke role-derived tokens (IA12)
//   - exclude    — deny a peer all role-derived access in a context (layer-1 sweep, R7)
//   - unexclude  — remove an exclusion entity (does NOT auto-restore tokens)
//   - re-derive  — re-issue role-derived tokens for all assignees after a definition change (IA9)
//   - delegate   — member-to-member delegation rooted at the delegator's runtime peer (IA22)
//
// # Tree paths
//
//	system/role/{context}/{role_name}                      — role definition
//	system/role/{context}/assignment/{peer_id}/{role_name} — assignment
//	system/role/{context}/excluded/{peer_id}               — exclusion
//	system/capability/grants/role-derived/{context}/{peer_id}/{token_hash}
//	                                                       — role-derived caps (R4)
//
// # Invariants
//
//   - Role definitions, assignments, and exclusions are load-bearing
//     (§1.3): runtime derivation flows through the role handler so RL2
//     (§4.3, §5.1) and the re-derive cascade (§5.5) are enforced. A raw
//     tree:put to these paths is not refused; it bypasses the handler, and
//     whether it is possible is the deployment's capability grant (§1.3).
//
//   - A role-derived token is a root. The role handler's own grant bounds
//     its lifetime and is never its parent (§5.1, §5.3).
//
//   - Every revocation is a marker (§6.6(a); core §5.1): unassign, exclude,
//     re-derive's T_old, and a SEC-2 rollback each write one, and the path
//     unbind that follows is bookkeeping. Re-derive revokes only the token
//     the (peer, role) linkage names (§2.2 multi-role).
//
//   - Bootstrap is the only other write path — L0-only per §4.5 IA13.
//
//   - Layer-1 token revocation (§6.1) makes exclusion fleet-wide via the
//     OnTreeChange sweep (§6.5 IA8): a non-issuing runtime peer that
//     receives an exclusion entity revokes its own role-derived caps for
//     that peer by marker.
//
// Spec: ../entity-system-architecture/specs/extensions/EXTENSION-ROLE.md (v2.9).
package role

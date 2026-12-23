package role

// Known-bad mutations a row's red is checked under. Each is set only by a
// file built under its tag; in every other build each is false.
//
//	-tags mut_rolerl2first  define runs RL2 before it judges the proposed
//	                        grants readable, so an unreadable grant is 403
//	                        scope_exceeds_authority (against ROLE Am. 3
//	                        §10.3; ROLE-DEFINE-READABLE-1)
var mutRoleRL2First bool

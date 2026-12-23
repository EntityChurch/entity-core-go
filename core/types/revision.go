package types

import (
	"fmt"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"

	"github.com/fxamacker/cbor/v2"
)

// Revision type constants — per EXTENSION-REVISION.md v2.1.
const (
	// Entity types (5).
	TypeRevisionEntry       = "system/revision/entry"
	TypeRevisionConflict    = "system/revision/conflict"
	TypeRevisionMergeConfig = "system/revision/merge-config"
	// TypeRevisionMergeRule is a prefix's rule record, bound at its
	// trie-relative `.merge-rule` (PROPOSAL-FOLLOWING-IS-FETCH-… R-4 §4.3,
	// Am. 5 §15). Validated when the merge reads it, never at write.
	TypeRevisionMergeRule = "system/revision/merge-rule"
	TypeRevisionConfig    = "system/revision/config"
	TypeRevisionStatus    = "system/revision/status"
	// TypeRevisionApplying is the peer-local record an unfinished
	// transcription leaves at system/revision/{H}/applying (H-11 item 3).
	// The spec names what it carries and no type; this name is go's.
	TypeRevisionApplying = "system/revision/applying"

	// Param types (18).
	TypeRevisionCommitParams        = "system/revision/commit-params"
	TypeRevisionLogParams           = "system/revision/log-params"
	TypeRevisionStatusParams        = "system/revision/status-params"
	TypeRevisionMergeParams         = "system/revision/merge-params"
	TypeRevisionResolveParams       = "system/revision/resolve-params"
	TypeRevisionFetchParams         = "system/revision/fetch-params"
	TypeRevisionPullParams          = "system/revision/pull-params"
	TypeRevisionFetchEntitiesParams = "system/revision/fetch-entities-params"
	TypeRevisionPushParams          = "system/revision/push-params"
	TypeRevisionAncestorParams      = "system/revision/ancestor-params"
	TypeRevisionBranchParams        = "system/revision/branch-params"
	TypeRevisionCheckoutParams      = "system/revision/checkout-params"
	TypeRevisionTagParams           = "system/revision/tag-params"
	TypeRevisionDiffParams          = "system/revision/diff-params"
	TypeRevisionFetchDiffParams     = "system/revision/fetch-diff-params"
	TypeRevisionCherryPickParams    = "system/revision/cherry-pick-params"
	TypeRevisionRevertParams        = "system/revision/revert-params"
	TypeRevisionConfigParams        = "system/revision/config-params"
	TypeRevisionCascadeWarning      = "system/revision/cascade-warning"

	// Result types (14).
	TypeRevisionCommitResult        = "system/revision/commit-result"
	TypeRevisionLogResult           = "system/revision/log-result"
	TypeRevisionMergeResult         = "system/revision/merge-result"
	TypeRevisionResolveResult       = "system/revision/resolve-result"
	TypeRevisionFetchResult         = "system/revision/fetch-result"
	TypeRevisionFetchEntitiesResult = "system/revision/fetch-entities-result"
	TypeRevisionPushResult          = "system/revision/push-result"
	TypeRevisionAncestorResult      = "system/revision/ancestor-result"
	TypeRevisionBranchResult        = "system/revision/branch-result"
	TypeRevisionCheckoutResult      = "system/revision/checkout-result"
	TypeRevisionTagResult           = "system/revision/tag-result"
	TypeRevisionCherryPickResult    = "system/revision/cherry-pick-result"
	TypeRevisionRevertResult        = "system/revision/revert-result"
	TypeRevisionConfigResult        = "system/revision/config-result"

	// Merge delegation types (2).
	TypeRevisionMergeRequest  = "system/revision/merge-request"
	TypeRevisionMergeResponse = "system/revision/merge-response"
)

// --- Entity types ---

// RevisionEntryData is the data payload for system/revision/entry.
// Structural only: root trie hash + sorted parent hashes. No metadata.
type RevisionEntryData struct {
	Root    hash.Hash   `cbor:"root"`
	Parents []hash.Hash `cbor:"parents"`
	// Derived marks a version whose root is the sync merge of its parents
	// (the per-file DRAFT 2 §9.2). Written only when true, so no version
	// minted without it changes hash. Set only by the per-file spike.
	Derived bool `cbor:"derived,omitempty"`
}

func (d RevisionEntryData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionEntry, cbor.RawMessage(raw))
}

func RevisionEntryDataFromEntity(e entity.Entity) (RevisionEntryData, error) {
	var d RevisionEntryData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionEntryData{}, err
	}
	return d, nil
}

// RevisionConflictData is the data payload for system/revision/conflict.
//
// Local is the side bound at the path; it is the merging peer's own side only
// when CallerSide is "local" (EXTENSION-REVISION 3.17 H-9, PROPOSAL-A-KEPT-
// VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX
// §3e.1 [MUST]). Under the default `deterministic` merge order the sides are
// ordered by version hash, so either side may be the caller's.
type RevisionConflictData struct {
	Path          string    `cbor:"path"`
	Base          hash.Hash `cbor:"base,omitzero"`
	Local         hash.Hash `cbor:"local,omitzero"`
	Remote        hash.Hash `cbor:"remote,omitzero"`
	Strategy      string    `cbor:"strategy"`
	VersionLocal  hash.Hash `cbor:"version_local"`
	VersionRemote hash.Hash `cbor:"version_remote"`
	Supersedes    hash.Hash `cbor:"supersedes,omitzero"`
	// CallerSide is which ordered side (ConflictSideLocal or
	// ConflictSideRemote) is the head of the peer that ran the merge.
	CallerSide string `cbor:"caller_side"`
}

// RevisionApplyingData is the record a transcription writes at
// system/revision/{H}/applying before its first binding and removes after
// head advances (EXTENSION-REVISION 3.17 H-11 item 3, PROPOSAL-A-KEPT-
// VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX
// §3f.3 [MUST]): the absolute prefix, the version being applied, and from,
// the head it replaces (absent when the prefix had none). {H} is a hash, so
// the prefix cannot be recovered from the record's path. Peer-local: never
// in a version, never on the wire.
type RevisionApplyingData struct {
	Prefix  string    `cbor:"prefix"`
	Version hash.Hash `cbor:"version"`
	From    hash.Hash `cbor:"from,omitzero"`
	// Capability is the capability the apply ran under: the one its binding
	// writes were checked against (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-
	// IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX §3j.2 [MUST]). Completing
	// the apply is a row-1 access under it. Absent on an apply the peer made
	// as its own act, which completes nothing.
	Capability hash.Hash `cbor:"capability,omitzero"`
}

func (d RevisionApplyingData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionApplying, cbor.RawMessage(raw))
}

// RevisionApplyingDataFromEntity decodes an applying record, refusing any
// other type and a record that names no prefix or no version.
func RevisionApplyingDataFromEntity(e entity.Entity) (RevisionApplyingData, error) {
	if e.Type != TypeRevisionApplying {
		return RevisionApplyingData{}, fmt.Errorf("not a %s: %q", TypeRevisionApplying, e.Type)
	}
	var d RevisionApplyingData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionApplyingData{}, err
	}
	if d.Prefix == "" || d.Version.IsZero() {
		return RevisionApplyingData{}, fmt.Errorf("%s names no prefix or no version", TypeRevisionApplying)
	}
	return d, nil
}

// The two values of RevisionConflictData.CallerSide.
const (
	ConflictSideLocal  = "local"
	ConflictSideRemote = "remote"
)

func (d RevisionConflictData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionConflict, cbor.RawMessage(raw))
}

func RevisionConflictDataFromEntity(e entity.Entity) (RevisionConflictData, error) {
	var d RevisionConflictData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionConflictData{}, err
	}
	return d, nil
}

// RevisionMergeConfigData is the data payload for system/revision/merge-config.
//
// Strategy is the entity-vs-entity merge strategy. The vocabulary is
// EXTENSION-REVISION §2.3's built-in table — the authority per v3.9:
//
//	three-way | source-wins | target-wins | lww | keep-both | manual
//
// plus `handler`, the custom-dispatch SENTINEL, whose path travels in the
// companion Handler field (never as the strategy value — v3.9 retracted the
// reading where any path string is a strategy). Validated at config-write
// time by ext/revision.ValidateMergeStrategy; §2.3 pins that rejection as
// `400 invalid_strategy`.
//
// This comment previously read "source-wins, target-wins, three-way,
// deterministic, keep-both, manual" — a FOURTH vocabulary, carrying
// `deterministic` (which is a deletion_resolution value, not a strategy) and
// omitting `lww` and the sentinel. v3.9 exists because the corpus declared
// this three incompatible ways; ours was the fourth, and the same class of
// defect: a value set copied rather than read from the table.
//
// DeletionResolution is the strategy for deletion-vs-entity divergent merges
// (§2.3, Amendment 4). Empty string → spec default `preserve-on-conflict`.
// Values: preserve-on-conflict | deletion-wins | three-way-fallthrough |
// deterministic. `lww` and `keep-both` are explicitly REJECTED here with
// `invalid_strategy` — the prior comment listed both as accepted values and
// named the wrong default. See `applyDeletionResolution` for semantics.
type RevisionMergeConfigData struct {
	Pattern            string `cbor:"pattern"`
	Strategy           string `cbor:"strategy"`
	DeletionResolution string `cbor:"deletion_resolution,omitempty"`
	Handler            string `cbor:"handler,omitempty"`
}

func (d RevisionMergeConfigData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionMergeConfig, cbor.RawMessage(raw))
}

func RevisionMergeConfigDataFromEntity(e entity.Entity) (RevisionMergeConfigData, error) {
	var d RevisionMergeConfigData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionMergeConfigData{}, err
	}
	return d, nil
}

// TypeRevisionMergeConfigParams is the input type for system/revision:merge-config
// (EXTENSION-REVISION v3.3 §4.4.18).
const TypeRevisionMergeConfigParams = "system/revision/merge-config-params"

// TypeRevisionMergeConfigResult is the output type for system/revision:merge-config.
const TypeRevisionMergeConfigResult = "system/revision/merge-config-result"

// RevisionMergeConfigParamsData is the params payload for the merge-config op.
// Per EXTENSION-REVISION v3.3 §4.4.18. The op is the canonical write path for
// the handler-owned merge-config namespace (§2.3); it enforces the §2.3
// strategy-rejection contract (lww / keep-both → 400 invalid_strategy) and a
// CAS guard.
type RevisionMergeConfigParamsData struct {
	Scope        string                   `cbor:"scope"`                   // "path" | "type"
	Name         string                   `cbor:"name"`                    // pattern (scope=path) or type name (scope=type)
	Action       string                   `cbor:"action"`                  // "set" | "delete"
	Config       *RevisionMergeConfigData `cbor:"config,omitempty"`        // required when action=set
	ExpectedHash *hash.Hash               `cbor:"expected_hash,omitempty"` // optional CAS guard
}

func (d RevisionMergeConfigParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionMergeConfigParams, cbor.RawMessage(raw))
}

func RevisionMergeConfigParamsDataFromEntity(e entity.Entity) (RevisionMergeConfigParamsData, error) {
	var d RevisionMergeConfigParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionMergeConfigParamsData{}, err
	}
	return d, nil
}

// RevisionMergeConfigResultData is the result payload for the merge-config op.
type RevisionMergeConfigResultData struct {
	Path   string    `cbor:"path"`          // binding path written or deleted
	Hash   hash.Hash `cbor:"hash,omitzero"` // new entity hash (action=set); zero on delete
	Status string    `cbor:"status"`        // "set" | "deleted" | "no_change"
}

func (d RevisionMergeConfigResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionMergeConfigResult, cbor.RawMessage(raw))
}

// RevisionConfigData is the data payload for system/revision/config.
type RevisionConfigData struct {
	// Prefix is stored absolute: system/revision:config qualifies a
	// peer-relative prefix into the local namespace on write.
	Prefix       string   `cbor:"prefix"`
	Exclude      []string `cbor:"exclude,omitempty"`
	ExcludeTypes []string `cbor:"exclude_types,omitempty"`
	AutoVersion  *bool    `cbor:"auto_version,omitempty"`
	// MergeOrder is retired (EXTENSION-REVISION 4.0, V4): no merge orders
	// sides by it, so it is never encoded, described or read, and a config
	// carrying merge_order decodes with the member ignored. Kept only so a
	// caller still setting it compiles; it goes at the next cut.
	MergeOrder string `cbor:"-"`
	// oscillation_depth is retired (REVISION Am. 8, R18-6); a config that
	// carries it decodes, and the member is ignored.
}

func (d RevisionConfigData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionConfig, cbor.RawMessage(raw))
}

func RevisionConfigDataFromEntity(e entity.Entity) (RevisionConfigData, error) {
	var d RevisionConfigData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionConfigData{}, err
	}
	return d, nil
}

// RevisionConfigParamsData is the data payload for system/revision/config-params.
// Per PROPOSAL-REVISION-CONFIG-OPERATION §3.1.
type RevisionConfigParamsData struct {
	// Name is a label for this config. It addresses nothing; the address is
	// the prefix (REVISION 3.17 DRAFT 3 H-2).
	Name   string `cbor:"name"`
	Action string `cbor:"action"`
	// Prefix is the prefix whose config this addresses, resolved to absolute.
	// Required on delete; on set, optional, and when present it resolves to
	// the same absolute path as Config.Prefix (H-2, §4.4.17 D1 and V7).
	Prefix       string              `cbor:"prefix,omitempty"`
	Config       *RevisionConfigData `cbor:"config,omitempty"`
	ExpectedHash *hash.Hash          `cbor:"expected_hash,omitempty"`
}

func (d RevisionConfigParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionConfigParams, cbor.RawMessage(raw))
}

func RevisionConfigParamsDataFromEntity(e entity.Entity) (RevisionConfigParamsData, error) {
	var d RevisionConfigParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionConfigParamsData{}, err
	}
	return d, nil
}

// RevisionConfigResultData is the result of a successful config operation.
// Per PROPOSAL-REVISION-CONFIG-OPERATION §3.1.
type RevisionConfigResultData struct {
	ConfigPath           string    `cbor:"config_path"`
	ConfigHash           hash.Hash `cbor:"config_hash,omitzero"`
	PreviousHash         hash.Hash `cbor:"previous_hash,omitzero"`
	TrackingConfigPath   string    `cbor:"tracking_config_path,omitempty"`
	TrackingConfigAction string    `cbor:"tracking_config_action,omitempty"`
}

func (d RevisionConfigResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionConfigResult, cbor.RawMessage(raw))
}

// RevisionCascadeWarningData represents a path whose tree.put returned 207
// (cascade halted). Used in merge/checkout/cherry-pick/revert results.
type RevisionCascadeWarningData struct {
	Path           string `cbor:"path"`
	ConsumerHalted string `cbor:"consumer_halted"`
	ErrorCode      string `cbor:"error_code"`
}

func (d RevisionCascadeWarningData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionCascadeWarning, cbor.RawMessage(raw))
}

// RevisionStatusData is the data payload for system/revision/status.
type RevisionStatusData struct {
	Prefix        string               `cbor:"prefix"`
	Head          hash.Hash            `cbor:"head,omitzero"`
	Remotes       map[string]hash.Hash `cbor:"remotes,omitempty"`
	Conflicts     uint64               `cbor:"conflicts"`
	Pending       uint64               `cbor:"pending"`
	KeepBothPaths []string             `cbor:"keep_both_paths,omitempty"`
}

func (d RevisionStatusData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionStatus, cbor.RawMessage(raw))
}

func RevisionStatusDataFromEntity(e entity.Entity) (RevisionStatusData, error) {
	var d RevisionStatusData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionStatusData{}, err
	}
	return d, nil
}

// --- Param types ---

// RevisionCommitParamsData is the data payload for system/revision/commit-params.
type RevisionCommitParamsData struct {
	Prefix  string  `cbor:"prefix"`
	Message *string `cbor:"message,omitempty"`
}

func (d RevisionCommitParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionCommitParams, cbor.RawMessage(raw))
}

func RevisionCommitParamsDataFromEntity(e entity.Entity) (RevisionCommitParamsData, error) {
	var d RevisionCommitParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionCommitParamsData{}, err
	}
	return d, nil
}

// RevisionLogParamsData is the data payload for system/revision/log-params.
type RevisionLogParamsData struct {
	Prefix string  `cbor:"prefix"`
	Limit  *uint64 `cbor:"limit,omitempty"`
	// StartAt is an INCLUSIVE anchor: the walk begins AT this version and moves
	// toward older ancestors ("start here and walk back"), so log(start_at: v2)
	// over v3→v2→v1 returns [v2, v1]. Renamed from `since` (SA-PY-7, arch
	// ROUTING-2026-08-18-g §3): `log` wants a cursor, `fetch` wants an exclusive
	// watermark, and giving both the name `since` made their result sets
	// disjoint for the same argument. `since` is now REFUSED on log (no installed
	// base, no migration). fetch.since is unchanged.
	StartAt hash.Hash `cbor:"start_at,omitzero"`
}

func (d RevisionLogParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionLogParams, cbor.RawMessage(raw))
}

func RevisionLogParamsDataFromEntity(e entity.Entity) (RevisionLogParamsData, error) {
	var d RevisionLogParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionLogParamsData{}, err
	}
	return d, nil
}

// RevisionStatusParamsData is the data payload for system/revision/status-params.
type RevisionStatusParamsData struct {
	Prefix string `cbor:"prefix"`
}

func (d RevisionStatusParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionStatusParams, cbor.RawMessage(raw))
}

func RevisionStatusParamsDataFromEntity(e entity.Entity) (RevisionStatusParamsData, error) {
	var d RevisionStatusParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionStatusParamsData{}, err
	}
	return d, nil
}

// RevisionMergeParamsData is the data payload for system/revision/merge-params.
//
// RemoteVersion is required. There is no source_envelope: §4.4.4
// merge-params declares none, and PROPOSAL-A-BINDING-ADMITS-ONLY-WHAT-ITS-
// CALLER-SUPPLIED-OR-COULD-ALREADY-READ §14.1 rules that a REVISION merge that
// takes bytes needs its own proposal. A merge chained after a client-mode
// fetch needs none: the reference the fetch wrote reaches the version.
// (TREE merge's source_envelope is a different params type.)
type RevisionMergeParamsData struct {
	Prefix        string    `cbor:"prefix"`
	RemoteVersion hash.Hash `cbor:"remote_version,omitzero"`
	Strategy      string    `cbor:"strategy,omitempty"`
	DryRun        *bool     `cbor:"dry_run,omitempty"`
	// DeletionResolution is the per-call delete-against-edit half of §2.3's
	// rule (H-7, PROPOSAL-A-KEPT-VERSION-… §3c.3 item 2). Like Strategy, it
	// outranks every step of §5.1's cascade for this merge only.
	DeletionResolution string `cbor:"deletion_resolution,omitempty"`
	// KeepBothFields, KeepBothOrder and KeepBothOrderBeside are keep-both's
	// per-call fields (KEPT H-8 item 2, §3r.1): read for this merge, never
	// written, each outranking the merge base's rule record (FOLLOWING §4.3
	// item 3).
	KeepBothFields      []string `cbor:"keep_both_fields,omitempty"`
	KeepBothOrder       string   `cbor:"keep_both_order,omitempty"`
	KeepBothOrderBeside string   `cbor:"keep_both_order_beside,omitempty"`
}

func (d RevisionMergeParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionMergeParams, cbor.RawMessage(raw))
}

func RevisionMergeParamsDataFromEntity(e entity.Entity) (RevisionMergeParamsData, error) {
	var d RevisionMergeParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionMergeParamsData{}, err
	}
	return d, nil
}

// RevisionResolveParamsData is the data payload for system/revision/resolve-params.
type RevisionResolveParamsData struct {
	Prefix   string     `cbor:"prefix"`
	Path     string     `cbor:"path"`
	Resolved *hash.Hash `cbor:"resolved"`
}

func (d RevisionResolveParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionResolveParams, cbor.RawMessage(raw))
}

func RevisionResolveParamsDataFromEntity(e entity.Entity) (RevisionResolveParamsData, error) {
	var d RevisionResolveParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionResolveParamsData{}, err
	}
	return d, nil
}

// SinceList is fetch-params' and pull-params' `since` (EXTENSION-REVISION
// 3.21 §4.4.6): the versions the requester holds, a version being behind
// `since` when it is behind any member. A pull passes the content versions
// under its remote pointer: a cross-link (or a derived version) the remote
// has replaced is no ancestor of what replaced it, so one such pointer is
// unplaceable, while the content versions under it never are.
//
// An array of system/hash and nothing else. 3.20's single hash is refused
// (the decode fails, and fetch and pull answer 400 invalid_params), as rust
// and py refuse it: no sender of the old form is left in the cohort, and a
// reader that still took one would hide a requester that never moved.
type SinceList []hash.Hash

// UnmarshalCBOR reads `since`: an array of hashes, and only that.
func (s *SinceList) UnmarshalCBOR(data []byte) error {
	if len(data) == 0 || data[0]>>5 != 4 { // major type 4: an array
		return fmt.Errorf("since: an array of system/hash is required (EXTENSION-REVISION §4.4.6)")
	}
	var list []hash.Hash
	if err := ecf.Decode(data, &list); err != nil {
		return fmt.Errorf("since: %w", err)
	}
	*s = list
	return nil
}

// RevisionFetchParamsData is the data payload for system/revision/fetch-params.
//
// `Remote` selects fetch's FOLLOWER half: set, the handler fetches from that
// peer, receives the whole trie and writes system/revision/{H}/remotes/{Remote}
// (A-67 DRAFT 3 Amendment 1 §13.1, the `fetch` row). Absent, fetch is the
// responder and the remote is implicit in the EXECUTE target URI.
type RevisionFetchParamsData struct {
	Prefix       string    `cbor:"prefix"`
	RemotePrefix string    `cbor:"remote_prefix,omitempty"`
	Remote       string    `cbor:"remote,omitempty"`
	Since        SinceList `cbor:"since,omitempty"`
	Depth        *uint64   `cbor:"depth,omitempty"`
	// Frontier is H-12's cursor (PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX
	// §3f.4; arch -21-r G-20d-2): a set of versions, inclusive. The walk
	// begins AT each listed version instead of the head, and still stops at
	// `since`. Each must be a version of the prefix's history, or the answer
	// is 404 version_not_found. Not `start_at`: log's start_at means
	// something else.
	Frontier []hash.Hash `cbor:"frontier,omitempty"`
}

func (d RevisionFetchParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionFetchParams, cbor.RawMessage(raw))
}

// RevisionPullParamsData is `system/revision/pull-params` (H-7,
// PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX
// §3c.3 item 1, as §3g.2 corrects it): every field of
// `system/revision/fetch-params` (§4.4.6) except `frontier`, with the same
// meaning, plus the two halves of a per-call merge rule, forwarded unchanged
// to pull's merge. `frontier` is the cursor pull drives itself, recomputed
// from the versions it has received (§3f.4), so a caller has nothing to put
// in it: this type declares no such field, a caller's is ignored as unknown,
// and pull's first page carries none. An interrupted pull does not resume
// from a caller's cursor; it starts again (A-67 §15.1). The fetch fields
// share fetch-params' CBOR keys, so a fetch-params entity decodes into this
// type with both rule fields absent and its frontier dropped.
type RevisionPullParamsData struct {
	Prefix             string    `cbor:"prefix"`
	RemotePrefix       string    `cbor:"remote_prefix,omitempty"`
	Remote             string    `cbor:"remote,omitempty"`
	Since              SinceList `cbor:"since,omitempty"`
	Depth              *uint64   `cbor:"depth,omitempty"`
	Strategy           string    `cbor:"strategy,omitempty"`
	DeletionResolution string    `cbor:"deletion_resolution,omitempty"`
	// keep-both's per-call fields, forwarded unchanged to the merge (KEPT
	// H-8 item 2, §3r.1).
	KeepBothFields      []string `cbor:"keep_both_fields,omitempty"`
	KeepBothOrder       string   `cbor:"keep_both_order,omitempty"`
	KeepBothOrderBeside string   `cbor:"keep_both_order_beside,omitempty"`
}

func (d RevisionPullParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionPullParams, cbor.RawMessage(raw))
}

func RevisionFetchParamsDataFromEntity(e entity.Entity) (RevisionFetchParamsData, error) {
	var d RevisionFetchParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionFetchParamsData{}, err
	}
	return d, nil
}

// RevisionFetchEntitiesParamsData is the data payload for system/revision/fetch-entities-params.
type RevisionFetchEntitiesParamsData struct {
	Prefix   string      `cbor:"prefix"`
	Snapshot hash.Hash   `cbor:"snapshot"`
	Hashes   []hash.Hash `cbor:"hashes"`
}

func (d RevisionFetchEntitiesParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionFetchEntitiesParams, cbor.RawMessage(raw))
}

func RevisionFetchEntitiesParamsDataFromEntity(e entity.Entity) (RevisionFetchEntitiesParamsData, error) {
	var d RevisionFetchEntitiesParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionFetchEntitiesParamsData{}, err
	}
	return d, nil
}

// RevisionAncestorParamsData is the data payload for system/revision/ancestor-params.
//
// Prefix is required (A-67 DRAFT 3 §12.2 G-20a-3, kept by §13.1): it names
// the history the two versions are admitted in. omitempty only so a caller
// that leaves it out is answered 400 rather than sending an empty string.
type RevisionAncestorParamsData struct {
	Prefix   string    `cbor:"prefix,omitempty"`
	VersionA hash.Hash `cbor:"version_a"`
	VersionB hash.Hash `cbor:"version_b"`
}

func (d RevisionAncestorParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionAncestorParams, cbor.RawMessage(raw))
}

func RevisionAncestorParamsDataFromEntity(e entity.Entity) (RevisionAncestorParamsData, error) {
	var d RevisionAncestorParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionAncestorParamsData{}, err
	}
	return d, nil
}

// RevisionBranchParamsData is the data payload for system/revision/branch-params.
type RevisionBranchParamsData struct {
	Prefix string    `cbor:"prefix"`
	Action string    `cbor:"action"`
	Name   string    `cbor:"name,omitempty"`
	From   hash.Hash `cbor:"from,omitzero"`
}

func (d RevisionBranchParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionBranchParams, cbor.RawMessage(raw))
}

func RevisionBranchParamsDataFromEntity(e entity.Entity) (RevisionBranchParamsData, error) {
	var d RevisionBranchParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionBranchParamsData{}, err
	}
	return d, nil
}

// RevisionCheckoutParamsData is the data payload for system/revision/checkout-params.
type RevisionCheckoutParamsData struct {
	Prefix  string    `cbor:"prefix"`
	Branch  string    `cbor:"branch,omitempty"`
	Version hash.Hash `cbor:"version,omitzero"`
}

func (d RevisionCheckoutParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionCheckoutParams, cbor.RawMessage(raw))
}

func RevisionCheckoutParamsDataFromEntity(e entity.Entity) (RevisionCheckoutParamsData, error) {
	var d RevisionCheckoutParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionCheckoutParamsData{}, err
	}
	return d, nil
}

// RevisionTagParamsData is the data payload for system/revision/tag-params.
type RevisionTagParamsData struct {
	Prefix  string    `cbor:"prefix"`
	Action  string    `cbor:"action"`
	Name    string    `cbor:"name,omitempty"`
	Version hash.Hash `cbor:"version,omitzero"`
}

func (d RevisionTagParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionTagParams, cbor.RawMessage(raw))
}

func RevisionTagParamsDataFromEntity(e entity.Entity) (RevisionTagParamsData, error) {
	var d RevisionTagParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionTagParamsData{}, err
	}
	return d, nil
}

// RevisionDiffParamsData is the data payload for system/revision/diff-params.
type RevisionDiffParamsData struct {
	Prefix string    `cbor:"prefix"`
	Base   hash.Hash `cbor:"base"`
	Target hash.Hash `cbor:"target"`
}

func (d RevisionDiffParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionDiffParams, cbor.RawMessage(raw))
}

func RevisionDiffParamsDataFromEntity(e entity.Entity) (RevisionDiffParamsData, error) {
	var d RevisionDiffParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionDiffParamsData{}, err
	}
	return d, nil
}

// RevisionFetchDiffParamsData is the data payload for system/revision/fetch-diff-params
// (PROPOSAL-TREE-EXTRACT-SINCE Amendment 1 / Option E).
//
// Standalone op that returns an incremental envelope of trie nodes +
// leaf entities differing between Base.Root and the executing peer's
// current head for Prefix. Target is implicit (executing peer's local
// head); only Base is supplied by the caller. This single-dynamic-field
// shape is the one chain-expressible variant — continuation inject-mode
// supports exactly one dynamic field, so the chain author wires
// base=$notification.previous_hash, prefix is static.
//
// Wire-compatible envelope output matches tree:extract's result shape so
// downstream tree:merge ingests it identically.
type RevisionFetchDiffParamsData struct {
	Prefix string    `cbor:"prefix"`
	Base   hash.Hash `cbor:"base,omitzero"`
}

func (d RevisionFetchDiffParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionFetchDiffParams, cbor.RawMessage(raw))
}

func RevisionFetchDiffParamsDataFromEntity(e entity.Entity) (RevisionFetchDiffParamsData, error) {
	var d RevisionFetchDiffParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionFetchDiffParamsData{}, err
	}
	return d, nil
}

// RevisionCherryPickParamsData is the data payload for system/revision/cherry-pick-params.
type RevisionCherryPickParamsData struct {
	Prefix  string    `cbor:"prefix"`
	Version hash.Hash `cbor:"version"`
	Parent  hash.Hash `cbor:"parent,omitzero"`
	// Strategy is the caller's decision at each path the pick would write
	// that the local head wrote since, or holds open (per-file DRAFT 10
	// §18.3): source-wins or target-wins. Absent, such a pick writes nothing
	// and answers undecided.
	Strategy string `cbor:"strategy,omitempty"`
}

func (d RevisionCherryPickParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionCherryPickParams, cbor.RawMessage(raw))
}

func RevisionCherryPickParamsDataFromEntity(e entity.Entity) (RevisionCherryPickParamsData, error) {
	var d RevisionCherryPickParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionCherryPickParamsData{}, err
	}
	return d, nil
}

// RevisionRevertParamsData is the data payload for system/revision/revert-params.
type RevisionRevertParamsData struct {
	Prefix  string    `cbor:"prefix"`
	Version hash.Hash `cbor:"version"`
	Parent  hash.Hash `cbor:"parent,omitzero"`
	// Strategy is the caller's decision at each path the pick would write
	// that the local head wrote since, or holds open (per-file DRAFT 10
	// §18.3): source-wins or target-wins. Absent, such a pick writes nothing
	// and answers undecided.
	Strategy string `cbor:"strategy,omitempty"`
}

func (d RevisionRevertParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionRevertParams, cbor.RawMessage(raw))
}

func RevisionRevertParamsDataFromEntity(e entity.Entity) (RevisionRevertParamsData, error) {
	var d RevisionRevertParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionRevertParamsData{}, err
	}
	return d, nil
}

// RevisionPushParamsData is the data payload for system/revision/push-params.
type RevisionPushParamsData struct {
	Remote       string      `cbor:"remote"`
	Prefix       string      `cbor:"prefix"`
	RemotePrefix string      `cbor:"remote_prefix,omitempty"`
	Versions     []hash.Hash `cbor:"versions,omitempty"`
}

func (d RevisionPushParamsData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionPushParams, cbor.RawMessage(raw))
}

func RevisionPushParamsDataFromEntity(e entity.Entity) (RevisionPushParamsData, error) {
	var d RevisionPushParamsData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionPushParamsData{}, err
	}
	return d, nil
}

// --- Result types ---

// RevisionCommitResultData is the data payload for system/revision/commit-result.
type RevisionCommitResultData struct {
	Version hash.Hash `cbor:"version"`
	Root    hash.Hash `cbor:"root"`
}

func (d RevisionCommitResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionCommitResult, cbor.RawMessage(raw))
}

func RevisionCommitResultDataFromEntity(e entity.Entity) (RevisionCommitResultData, error) {
	var d RevisionCommitResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionCommitResultData{}, err
	}
	return d, nil
}

// RevisionLogResultData is the data payload for system/revision/log-result.
type RevisionLogResultData struct {
	Prefix   string      `cbor:"prefix"`
	Versions []hash.Hash `cbor:"versions"`
	HasMore  bool        `cbor:"has_more"`
}

func (d RevisionLogResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionLogResult, cbor.RawMessage(raw))
}

func RevisionLogResultDataFromEntity(e entity.Entity) (RevisionLogResultData, error) {
	var d RevisionLogResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionLogResultData{}, err
	}
	return d, nil
}

// RevisionMergeResultData is the data payload for system/revision/merge-result.
type RevisionMergeResultData struct {
	Status          string                       `cbor:"status"`
	Version         hash.Hash                    `cbor:"version,omitzero"`
	Conflicts       []string                     `cbor:"conflicts,omitempty"`
	MergedCount     *uint64                      `cbor:"merged_count,omitempty"`
	DeletedCount    *uint64                      `cbor:"deleted_count,omitempty"`
	CascadeWarnings []RevisionCascadeWarningData `cbor:"cascade_warnings,omitempty"`
}

func (d RevisionMergeResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionMergeResult, cbor.RawMessage(raw))
}

func RevisionMergeResultDataFromEntity(e entity.Entity) (RevisionMergeResultData, error) {
	var d RevisionMergeResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionMergeResultData{}, err
	}
	return d, nil
}

// RevisionResolveResultData is the data payload for system/revision/resolve-result.
type RevisionResolveResultData struct {
	Path               string     `cbor:"path"`
	Resolved           *hash.Hash `cbor:"resolved"`
	RemainingConflicts uint64     `cbor:"remaining_conflicts"`
}

func (d RevisionResolveResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionResolveResult, cbor.RawMessage(raw))
}

func RevisionResolveResultDataFromEntity(e entity.Entity) (RevisionResolveResultData, error) {
	var d RevisionResolveResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionResolveResultData{}, err
	}
	return d, nil
}

// RevisionFetchResultData is the data payload for system/revision/fetch-result.
type RevisionFetchResultData struct {
	Head     hash.Hash   `cbor:"head,omitzero"`
	Versions []hash.Hash `cbor:"versions,omitempty"`
	HasMore  *bool       `cbor:"has_more,omitempty"`
}

func (d RevisionFetchResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionFetchResult, cbor.RawMessage(raw))
}

func RevisionFetchResultDataFromEntity(e entity.Entity) (RevisionFetchResultData, error) {
	var d RevisionFetchResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionFetchResultData{}, err
	}
	return d, nil
}

// RevisionFetchEntitiesResultData is the data payload for system/revision/fetch-entities-result.
//
// Deferred and TooLarge are the frame-budget proposal's D-1 and D-5 (DRAFT 2;
// see ContentGetResponseData), optional and omitted when empty.
type RevisionFetchEntitiesResultData struct {
	Found    []hash.Hash `cbor:"found"`
	Missing  []hash.Hash `cbor:"missing,omitempty"`
	Deferred []hash.Hash `cbor:"deferred,omitempty"`
	TooLarge []hash.Hash `cbor:"too_large,omitempty"`
}

func (d RevisionFetchEntitiesResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionFetchEntitiesResult, cbor.RawMessage(raw))
}

func RevisionFetchEntitiesResultDataFromEntity(e entity.Entity) (RevisionFetchEntitiesResultData, error) {
	var d RevisionFetchEntitiesResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionFetchEntitiesResultData{}, err
	}
	return d, nil
}

// RevisionPushResultData is the data payload for system/revision/push-result.
type RevisionPushResultData struct {
	Status   string  `cbor:"status"`
	Versions *uint64 `cbor:"versions,omitempty"`
	Message  string  `cbor:"message,omitempty"`
}

func (d RevisionPushResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionPushResult, cbor.RawMessage(raw))
}

func RevisionPushResultDataFromEntity(e entity.Entity) (RevisionPushResultData, error) {
	var d RevisionPushResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionPushResultData{}, err
	}
	return d, nil
}

// RevisionAncestorResultData is the data payload for system/revision/ancestor-result.
type RevisionAncestorResultData struct {
	Ancestor hash.Hash `cbor:"ancestor,omitzero"`
}

func (d RevisionAncestorResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionAncestorResult, cbor.RawMessage(raw))
}

func RevisionAncestorResultDataFromEntity(e entity.Entity) (RevisionAncestorResultData, error) {
	var d RevisionAncestorResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionAncestorResultData{}, err
	}
	return d, nil
}

// RevisionBranchResultData is the data payload for system/revision/branch-result.
type RevisionBranchResultData struct {
	Status   string               `cbor:"status,omitempty"`
	Branch   string               `cbor:"branch,omitempty"`
	Version  hash.Hash            `cbor:"version,omitzero"`
	Branches map[string]hash.Hash `cbor:"branches,omitempty"`
	Active   string               `cbor:"active,omitempty"`
}

func (d RevisionBranchResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionBranchResult, cbor.RawMessage(raw))
}

func RevisionBranchResultDataFromEntity(e entity.Entity) (RevisionBranchResultData, error) {
	var d RevisionBranchResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionBranchResultData{}, err
	}
	return d, nil
}

// RevisionCheckoutResultData is the data payload for system/revision/checkout-result.
type RevisionCheckoutResultData struct {
	Status          string                       `cbor:"status"`
	Version         hash.Hash                    `cbor:"version"`
	Branch          string                       `cbor:"branch,omitempty"`
	CascadeWarnings []RevisionCascadeWarningData `cbor:"cascade_warnings,omitempty"`
}

func (d RevisionCheckoutResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionCheckoutResult, cbor.RawMessage(raw))
}

func RevisionCheckoutResultDataFromEntity(e entity.Entity) (RevisionCheckoutResultData, error) {
	var d RevisionCheckoutResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionCheckoutResultData{}, err
	}
	return d, nil
}

// RevisionTagResultData is the data payload for system/revision/tag-result.
type RevisionTagResultData struct {
	Status  string               `cbor:"status,omitempty"`
	Tag     string               `cbor:"tag,omitempty"`
	Version hash.Hash            `cbor:"version,omitzero"`
	Tags    map[string]hash.Hash `cbor:"tags,omitempty"`
}

func (d RevisionTagResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionTagResult, cbor.RawMessage(raw))
}

func RevisionTagResultDataFromEntity(e entity.Entity) (RevisionTagResultData, error) {
	var d RevisionTagResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionTagResultData{}, err
	}
	return d, nil
}

// RevisionCherryPickResultData is the data payload for system/revision/cherry-pick-result.
type RevisionCherryPickResultData struct {
	Status          string                       `cbor:"status"`
	Version         hash.Hash                    `cbor:"version,omitzero"` // absent on stale_local_head_retry (kept-version §3q.3)
	Source          hash.Hash                    `cbor:"source"`
	Conflicts       []string                     `cbor:"conflicts,omitempty"`
	CascadeWarnings []RevisionCascadeWarningData `cbor:"cascade_warnings,omitempty"`
}

func (d RevisionCherryPickResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionCherryPickResult, cbor.RawMessage(raw))
}

func RevisionCherryPickResultDataFromEntity(e entity.Entity) (RevisionCherryPickResultData, error) {
	var d RevisionCherryPickResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionCherryPickResultData{}, err
	}
	return d, nil
}

// RevisionRevertResultData is the data payload for system/revision/revert-result.
type RevisionRevertResultData struct {
	Status          string                       `cbor:"status"`
	Version         hash.Hash                    `cbor:"version,omitzero"` // absent on stale_local_head_retry (kept-version §3q.3)
	Reverted        hash.Hash                    `cbor:"reverted"`
	Conflicts       []string                     `cbor:"conflicts,omitempty"`
	CascadeWarnings []RevisionCascadeWarningData `cbor:"cascade_warnings,omitempty"`
}

func (d RevisionRevertResultData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionRevertResult, cbor.RawMessage(raw))
}

func RevisionRevertResultDataFromEntity(e entity.Entity) (RevisionRevertResultData, error) {
	var d RevisionRevertResultData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionRevertResultData{}, err
	}
	return d, nil
}

// --- Merge delegation types ---

// RevisionMergeRequestData is the data payload for
// system/revision/merge-request — what the revision handler dispatches to a
// custom merge handler when a merge config selects the `handler` sentinel
// (EXTENSION-REVISION §5.3).
//
// SHAPE: the §5.3 type block, which declares {base, local, remote} and no
// `path`. §5.3's own EXECUTE example passes a fourth `path` field and §5.1's
// dispatch_merge_handler pseudocode does not — three sites, two shapes. We
// build the type block because it is the normative site and §5.1 agrees with
// it; the EXECUTE example predates the v3.9 sentinel correction that rewrote
// this area. Filed as A-6 E1 under docs/validation/spec-issues/. If arch rules
// for `path`, this struct and the vector move together.
//
// Base is optional (§5.3: "null if no ancestor") and carries `omitzero`.
type RevisionMergeRequestData struct {
	Base   hash.Hash `cbor:"base,omitzero"`
	Local  hash.Hash `cbor:"local"`
	Remote hash.Hash `cbor:"remote"`
}

func (d RevisionMergeRequestData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionMergeRequest, cbor.RawMessage(raw))
}

func RevisionMergeRequestDataFromEntity(e entity.Entity) (RevisionMergeRequestData, error) {
	var d RevisionMergeRequestData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionMergeRequestData{}, err
	}
	return d, nil
}

// RevisionMergeResponseData is the data payload for
// system/revision/merge-response — what a custom merge handler returns (§5.3).
//
// Entity is the merged entity hash, present only when Resolved is true; Reason
// is free-text explaining a refusal. Both optional per §5.3. A `resolved: true`
// carrying no Entity, or an Entity naming a hash the store cannot resolve, is
// treated as unresolved by the dispatch — see dispatchMergeHandler.
type RevisionMergeResponseData struct {
	Resolved bool      `cbor:"resolved"`
	Entity   hash.Hash `cbor:"entity,omitzero"`
	Reason   string    `cbor:"reason,omitempty"`
}

func (d RevisionMergeResponseData) ToEntity() (entity.Entity, error) {
	raw, err := ecf.Encode(d)
	if err != nil {
		return entity.Entity{}, err
	}
	return entity.NewEntity(TypeRevisionMergeResponse, cbor.RawMessage(raw))
}

func RevisionMergeResponseDataFromEntity(e entity.Entity) (RevisionMergeResponseData, error) {
	var d RevisionMergeResponseData
	if err := ecf.Decode(e.Data, &d); err != nil {
		return RevisionMergeResponseData{}, err
	}
	return d, nil
}

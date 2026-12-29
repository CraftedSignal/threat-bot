package storage

// Manual publication deliberately uses the existing intent and outbox tables.
// The intent is authority; the outbox is a reconstructible transport record.
import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	ManualPreparationContract        = "manual-editorial-preparation-v1"
	ManualPhaseQueued                = "queued"
	ManualPhaseDispatching           = "dispatching"
	ManualPhaseCommitted             = "committed"
	ManualSendPending                = "pending"
	ManualSendDefiniteNonFastForward = "definite_nonfastforward"
	ManualSendAccepted               = "accepted"
	ManualSendUnknown                = "unknown"
	ManualPublicationContract        = "manual-editorial-publication-v1"
	ManualPublicationMode            = 3 // 0/1 are legacy; 2 is reserved for held acceptance.
	ManualSourceContract             = "manual-editorial-source-v1"
	DraftPublicationOutboxPrefix     = "# ti-bot-draft-publication-v1 "
	ManualCandidateBytes             = 262144
	ManualIntentBytes                = 2097152
	ManualMetadataBytes              = 65536
	ManualOutboxBytes                = 524288
	ManualActiveLimit                = 8
	ManualSourceIDs                  = 128
	ManualSourceIDBytes              = 2048
	ManualSourceRows                 = 4096
	ManualSourceBytes                = 4194304
	ManualGitHistoryLimit            = 64
	ManualExecutionLimit             = 3
)

var ErrManualPublication = errors.New("manual publication refused")
var ErrManualSnapshotChanged = fmt.Errorf("%w: source_snapshot_changed", ErrManualPublication)

func manualError(reason string) error { return fmt.Errorf("%w: %s", ErrManualPublication, reason) }
func ManualHash(raw []byte) string    { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
func manualHashValid(s string) bool {
	raw, e := hex.DecodeString(s)
	return e == nil && len(raw) == sha256.Size && strings.ToLower(s) == s
}
func ManualGitHashValid(s string) bool {
	raw, e := hex.DecodeString(s)
	return e == nil && len(raw) == 20 && strings.ToLower(s) == s
}

type ManualIdentity struct {
	ID          string   `json:"id"`
	EventID     string   `json:"event_id"`
	Slug        string   `json:"slug"`
	PublishedAt string   `json:"published_at"`
	Subjects    []string `json:"subjects"`
}
type ManualPreparation struct {
	Contract       string    `json:"contract"`
	At             time.Time `json:"at"`
	PreparedSHA256 string    `json:"prepared_sha256"`
	MarkdownPath   string    `json:"markdown_path"`
	MarkdownSHA256 string    `json:"markdown_sha256"`
}
type ManualGitBaseline struct {
	Commit         string `json:"commit"`
	Tree           string `json:"tree"`
	SelectedSHA256 string `json:"selected_sha256"`
}
type ManualPublicationCore struct {
	Contract        string            `json:"contract"`
	Nonce           string            `json:"nonce"`
	AcceptanceID    string            `json:"acceptance_id,omitempty"`
	DraftID         string            `json:"draft_id"`
	CandidateYAML   string            `json:"candidate_yaml"`
	CandidateSHA256 string            `json:"candidate_sha256"`
	DraftSHA256     string            `json:"draft_snapshot_sha256"`
	SourceSHA256    string            `json:"source_revision_snapshot_sha256"`
	SourceContract  string            `json:"source_snapshot_contract"`
	Identity        ManualIdentity    `json:"identity"`
	Preparation     ManualPreparation `json:"preparation"`
	Fingerprint     string            `json:"publication_fingerprint"`
	Baseline        ManualGitBaseline `json:"baseline"`
	AdmittedAt      time.Time         `json:"admitted_at"`
}
type ManualGitEpoch struct {
	Base         ManualGitBaseline `json:"base"`
	TargetCommit string            `json:"target_commit,omitempty"`
	TargetTree   string            `json:"target_tree,omitempty"`
	SelectedBlob string            `json:"selected_blob,omitempty"`
}
type ManualGitSend struct {
	ID           int    `json:"id"`
	TargetCommit string `json:"target_commit"`
	Outcome      string `json:"outcome"`
}
type ManualCommitProof struct {
	AcceptanceID string `json:"acceptance_id"`
	CoreSHA256   string `json:"core_sha256"`
	SourceSHA256 string `json:"source_sha256"`
	TargetCommit string `json:"target_commit"`
	TargetTree   string `json:"target_tree"`
	BaseCommit   string `json:"base_commit"`
	SelectedBlob string `json:"selected_blob"`
	ObservedHead string `json:"observed_head"`
}
type ManualPublicationIntent struct {
	Core      ManualPublicationCore `json:"core"`
	Phase     string                `json:"phase"`
	Epochs    []ManualGitEpoch      `json:"epochs"`
	Sends     []ManualGitSend       `json:"patch_sends"`
	Commit    *ManualCommitProof    `json:"commit_proof,omitempty"`
	LastError string                `json:"last_error,omitempty"`
}
type ManualPublicationRecord struct {
	Intent ManualPublicationIntent
	Raw    string
	Row    *OutboxRow
}
type manualOutboxIdentity struct {
	Contract     string `json:"contract"`
	DraftID      string `json:"draft_id"`
	AcceptanceID string `json:"acceptance_id"`
	CoreSHA256   string `json:"core_sha256"`
	Phase        string `json:"phase"`
}
type manualOutboxWire struct {
	Purpose      string               `json:"purpose"`
	Drafts       manualOutboxIdentity `json:"drafts"`
	Committed    bool                 `json:"committed,omitempty"`
	ManualCommit *ManualCommitProof   `json:"manual_commit,omitempty"`
}

// Duplicate fields are rejected before normal typed decoding (encoding/json
// otherwise silently accepts last-wins). This also bounds nesting independently
// of the descriptor's byte limit.
func manualJSON(raw []byte, out any) error {
	if len(raw) == 0 || len(raw) > ManualIntentBytes {
		return manualError("json_size")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 64 {
			return manualError("json_depth")
		}
		tok, e := dec.Token()
		if e != nil {
			return e
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				key, e := dec.Token()
				if e != nil {
					return e
				}
				s, ok := key.(string)
				if !ok || seen[s] {
					return manualError("json_duplicate_key")
				}
				seen[s] = true
				if e = walk(depth + 1); e != nil {
					return e
				}
			}
			end, e := dec.Token()
			if e != nil || end != json.Delim('}') {
				return manualError("json_object")
			}
		case '[':
			for dec.More() {
				if e := walk(depth + 1); e != nil {
					return e
				}
			}
			end, e := dec.Token()
			if e != nil || end != json.Delim(']') {
				return manualError("json_array")
			}
		default:
			return manualError("json_delimiter")
		}
		return nil
	}
	if e := walk(0); e != nil {
		return e
	}
	if _, e := dec.Token(); e != io.EOF {
		return manualError("json_trailing")
	}
	dec = json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if e := dec.Decode(out); e != nil {
		return manualError("json_shape")
	}
	return nil
}
func manualCoreHash(core ManualPublicationCore) string {
	core.AcceptanceID = ""
	raw, _ := json.Marshal(core)
	return ManualHash(raw)
}
func validManualCore(c ManualPublicationCore) error {
	if c.Contract != ManualPublicationContract || c.SourceContract != ManualSourceContract || c.Preparation.Contract != ManualPreparationContract {
		return manualError("contract")
	}
	id, e := uuid.Parse(c.Nonce)
	if e != nil || id.String() != c.Nonce || c.DraftID == "" || len(c.DraftID) > ManualSourceIDBytes || !utf8.ValidString(c.DraftID) {
		return manualError("identity")
	}
	if len(c.CandidateYAML) == 0 || len(c.CandidateYAML) > ManualCandidateBytes || !utf8.ValidString(c.CandidateYAML) || ManualHash([]byte(c.CandidateYAML)) != c.CandidateSHA256 {
		return manualError("candidate")
	}
	for _, s := range []string{c.AcceptanceID, c.CandidateSHA256, c.DraftSHA256, c.SourceSHA256, c.Fingerprint, c.Baseline.SelectedSHA256, c.Preparation.PreparedSHA256, c.Preparation.MarkdownSHA256} {
		if !manualHashValid(s) {
			return manualError("hash")
		}
	}
	if manualCoreHash(c) != c.AcceptanceID || c.AdmittedAt.IsZero() || c.AdmittedAt.Location() != time.UTC || c.Preparation.At.IsZero() || c.Preparation.At.Location() != time.UTC {
		return manualError("core_binding")
	}
	if !ManualGitHashValid(c.Baseline.Commit) || !ManualGitHashValid(c.Baseline.Tree) {
		return manualError("baseline")
	}
	if c.Identity.ID == "" || c.Identity.EventID == "" || c.Identity.Slug == "" || len(c.Identity.ID) > ManualSourceIDBytes || len(c.Identity.EventID) > ManualSourceIDBytes || len(c.Identity.Slug) > ManualSourceIDBytes || len(c.Identity.Subjects) > ManualSourceIDs || c.Preparation.MarkdownPath == "" || len(c.Preparation.MarkdownPath) > ManualSourceIDBytes {
		return manualError("public_identity")
	}
	if _, e := time.Parse(time.RFC3339Nano, c.Identity.PublishedAt); e != nil {
		return manualError("published_at")
	}
	return nil
}
func validateManualIntent(m ManualPublicationIntent) error {
	if e := validManualCore(m.Core); e != nil {
		return e
	}
	if len(m.Epochs) > ManualExecutionLimit || len(m.Sends) > ManualExecutionLimit || len(m.LastError) > 128 {
		return manualError("execution_limit")
	}
	targets := map[string]ManualGitEpoch{}
	for _, e := range m.Epochs {
		if !ManualGitHashValid(e.Base.Commit) || !ManualGitHashValid(e.Base.Tree) || e.Base.SelectedSHA256 != m.Core.Baseline.SelectedSHA256 {
			return manualError("epoch_base")
		}
		if e.TargetCommit == "" {
			if e.TargetTree != "" || e.SelectedBlob != "" {
				return manualError("unsealed_epoch")
			}
			continue
		}
		if !ManualGitHashValid(e.TargetCommit) || !ManualGitHashValid(e.TargetTree) || !ManualGitHashValid(e.SelectedBlob) {
			return manualError("sealed_target")
		}
		if _, ok := targets[e.TargetCommit]; ok {
			return manualError("duplicate_target")
		}
		targets[e.TargetCommit] = e
	}
	epochByTarget := map[string]int{}
	for i, epoch := range m.Epochs {
		if epoch.TargetCommit != "" {
			epochByTarget[epoch.TargetCommit] = i
		}
	}
	lastSendEpoch := -1
	for i, s := range m.Sends {
		if s.ID != i+1 || targets[s.TargetCommit].TargetCommit == "" {
			return manualError("send_identity")
		}
		epoch := epochByTarget[s.TargetCommit]
		if epoch < lastSendEpoch || (epoch < len(m.Epochs)-1 && s.Outcome != ManualSendDefiniteNonFastForward) {
			return manualError("send_epoch_order")
		}
		lastSendEpoch = epoch
		if s.Outcome == ManualSendAccepted && (m.Phase != ManualPhaseCommitted || m.Commit == nil || m.Commit.TargetCommit != s.TargetCommit || i != len(m.Sends)-1) {
			return manualError("accepted_send_phase")
		}
		switch s.Outcome {
		case ManualSendPending, ManualSendDefiniteNonFastForward, ManualSendAccepted, ManualSendUnknown:
		default:
			return manualError("send_outcome")
		}
	}
	switch m.Phase {
	case ManualPhaseQueued:
		if m.Commit != nil || len(m.Sends) != 0 {
			return manualError("queued_phase")
		}
	case ManualPhaseDispatching:
		if len(targets) == 0 || m.Commit != nil {
			return manualError("dispatch_phase")
		}
	case ManualPhaseCommitted:
		p := m.Commit
		if p == nil || p.AcceptanceID != m.Core.AcceptanceID || p.CoreSHA256 != manualCoreHash(m.Core) || p.SourceSHA256 != m.Core.SourceSHA256 || !ManualGitHashValid(p.ObservedHead) {
			return manualError("commit_identity")
		}
		e, ok := targets[p.TargetCommit]
		if !ok || e.TargetTree != p.TargetTree || e.Base.Commit != p.BaseCommit || e.SelectedBlob != p.SelectedBlob {
			return manualError("commit_target")
		}
	default:
		return manualError("phase")
	}
	return nil
}
func EncodeManualPublication(m ManualPublicationIntent) (string, error) {
	if e := validateManualIntent(m); e != nil {
		return "", e
	}
	raw, e := json.Marshal(m)
	if e != nil {
		return "", e
	}
	if len(raw) > ManualIntentBytes {
		return "", manualError("intent_size")
	}
	return string(raw), nil
}
func DecodeManualPublication(raw string) (ManualPublicationIntent, error) {
	var m ManualPublicationIntent
	if e := manualJSON([]byte(raw), &m); e != nil {
		return m, e
	}
	if e := validateManualIntent(m); e != nil {
		return m, e
	}
	canonical, e := json.Marshal(m)
	if e != nil || raw != string(canonical) {
		return m, manualError("noncanonical_intent")
	}
	return m, nil
}
func ManualPublicationOutbox(m ManualPublicationIntent) (string, error) {
	if e := validateManualIntent(m); e != nil {
		return "", e
	}
	w := manualOutboxWire{Purpose: "editorial", Drafts: manualOutboxIdentity{Contract: ManualPublicationContract, DraftID: m.Core.DraftID, AcceptanceID: m.Core.AcceptanceID, CoreSHA256: manualCoreHash(m.Core), Phase: m.Phase}}
	body := m.Core.CandidateYAML
	if m.Phase == ManualPhaseCommitted {
		w.Committed = true
		w.ManualCommit = m.Commit
		body = ""
	}
	raw, e := json.Marshal(w)
	if e != nil {
		return "", e
	}
	if len(raw) > ManualMetadataBytes {
		return "", manualError("metadata_size")
	}
	payload := DraftPublicationOutboxPrefix + base64.StdEncoding.EncodeToString(raw) + "\n" + body
	if len(payload) > ManualOutboxBytes {
		return "", manualError("outbox_size")
	}
	return payload, nil
}

// ManualPublicationWire identifies any drafts-object envelope. A generic
// consumer must refuse all such objects, including malformed/foreign versions.
func ManualPublicationWire(raw string) bool {
	if !strings.HasPrefix(raw, DraftPublicationOutboxPrefix) {
		return false
	}
	line, _, ok := strings.Cut(raw, "\n")
	if !ok {
		return true
	}
	b, e := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, DraftPublicationOutboxPrefix))
	if e != nil {
		return true
	}
	var shape struct {
		Purpose      json.RawMessage `json:"purpose"`
		Drafts       json.RawMessage `json:"drafts"`
		Committed    json.RawMessage `json:"committed"`
		ManualCommit json.RawMessage `json:"manual_commit"`
	}
	// Generic0/1 metadata has no new manual size ceiling. Only the typed
	// manual decoder imposes its own finite metadata limit.
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&shape) != nil || len(shape.ManualCommit) > 0 {
		return true
	}
	if _, e := decoder.Token(); e != io.EOF {
		return true
	}
	return len(bytes.TrimSpace(shape.Drafts)) > 0 && bytes.TrimSpace(shape.Drafts)[0] == '{'
}
func manualOutboxMatches(raw string, m ManualPublicationIntent) error {
	if len(raw) > ManualOutboxBytes {
		return manualError("outbox_size")
	}
	line, body, ok := strings.Cut(raw, "\n")
	if !ok || !strings.HasPrefix(line, DraftPublicationOutboxPrefix) || len(line) > 2*ManualMetadataBytes {
		return manualError("outbox_wire")
	}
	b, e := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, DraftPublicationOutboxPrefix))
	if e != nil || len(b) > ManualMetadataBytes {
		return manualError("outbox_metadata")
	}
	var w manualOutboxWire
	if e := manualJSON(b, &w); e != nil {
		return e
	}
	expected, e := ManualPublicationOutbox(m)
	if e != nil {
		return e
	}
	if raw != expected || (m.Phase != ManualPhaseCommitted && ManualHash([]byte(body)) != m.Core.CandidateSHA256) {
		return manualError("outbox_binding")
	}
	return nil
}

func manualSourceSnapshot(tx *sql.Tx, id string) (string, error) {
	var sourceIDs string
	if e := tx.QueryRow(`SELECT COALESCE(source_ids,'') FROM drafts WHERE id=? AND length(CAST(COALESCE(source_ids,'') AS BLOB))<=?`, id, ManualSourceIDs*(ManualSourceIDBytes+4)).Scan(&sourceIDs); e != nil {
		return "", manualError("source_ids_size")
	}
	var ids []string
	if e := json.Unmarshal([]byte(sourceIDs), &ids); e != nil || len(ids) == 0 || len(ids) > ManualSourceIDs {
		return "", manualError("source_ids")
	}
	seen := map[string]bool{}
	for _, s := range ids {
		if s == "" || len(s) > ManualSourceIDBytes || !utf8.ValidString(s) || seen[s] {
			return "", manualError("source_identity")
		}
		seen[s] = true
	}
	sort.Strings(ids)
	args := make([]any, len(ids))
	marks := make([]string, len(ids))
	for i, s := range ids {
		args[i] = s
		marks[i] = "?"
	}
	where := " WHERE source_id IN (" + strings.Join(marks, ",") + ")"
	queries := []struct{ name, fields, body, order, meta, rawBytes string }{
		{name: "processing_checkpoints", fields: "source_id,input_key,retry_at", body: "payload", order: "source_id"},
		{name: "ingestion_candidates", fields: "source_id,revision,source,payload_bytes,queued_at,delivered_at", body: "payload", order: "source_id,revision"},
		{name: "seen_revisions", fields: "source_id,revision", body: "''", order: "source_id"},
		{name: "seen_evidence", fields: "source_id,evidence_key", body: "''", order: "source_id"},
		{name: "replay_items", fields: "source_id,source,queued_at", body: "item_json", order: "source_id"},
	}
	for i := range queries {
		q := &queries[i]
		fields := []string{}
		sizes := []string{"COALESCE(length(CAST(" + q.body + " AS BLOB)),0)"}
		for _, field := range strings.Split(q.fields, ",") {
			fields = append(fields, "typeof("+field+")", field)
			sizes = append(sizes, "COALESCE(length(CAST("+field+" AS BLOB)),0)")
		}
		q.meta = "json_array(" + strings.Join(fields, ",") + ")"
		q.rawBytes = strings.Join(sizes, "+")
	}
	// Bound raw columns before constructing their JSON representation. SQLite
	// must not build an arbitrarily large metadata string merely to reject it.
	rawRows, rawBytes := int64(0), int64(0)
	for _, q := range queries {
		var count, size int64
		if e := tx.QueryRow("SELECT count(*),COALESCE(sum("+q.rawBytes+"),0) FROM "+q.name+where, args...).Scan(&count, &size); e != nil {
			return "", e
		}
		rawRows += count
		rawBytes += size
		if rawRows > ManualSourceRows || rawBytes > ManualSourceBytes {
			return "", manualError("source_snapshot_size")
		}
	}
	totalRows, totalBytes := int64(0), int64(0)
	for _, q := range queries {
		var count, size int64
		if e := tx.QueryRow("SELECT count(*),COALESCE(sum(length(CAST("+q.body+" AS BLOB))+length(CAST("+q.meta+" AS BLOB))),0) FROM "+q.name+where, args...).Scan(&count, &size); e != nil {
			return "", e
		}
		totalRows += count
		totalBytes += size
		if totalRows > ManualSourceRows || totalBytes > ManualSourceBytes {
			return "", manualError("source_snapshot_size")
		}
	}
	h := sha256.New()
	frame := func(v string) { _, _ = fmt.Fprintf(h, "%d:", len(v)); _, _ = io.WriteString(h, v) }
	frame(ManualSourceContract)
	frame(sourceIDs)
	for _, q := range queries {
		frame(q.name)
		rows, e := tx.Query("SELECT source_id,"+q.meta+",typeof("+q.body+"),"+q.body+" FROM "+q.name+where+" ORDER BY "+q.order, args...)
		if e != nil {
			return "", e
		}
		counts := map[string]int{}
		for rows.Next() {
			var sourceID, meta, bodyType, body string
			if e = rows.Scan(&sourceID, &meta, &bodyType, &body); e != nil {
				_ = rows.Close()
				return "", e
			}
			frame(meta)
			frame(bodyType)
			frame(ManualHash([]byte(body)))
			counts[sourceID]++
		}
		e = rows.Err()
		_ = rows.Close()
		if e != nil {
			return "", e
		}
		for _, sourceID := range ids {
			frame(sourceID)
			frame(fmt.Sprint(counts[sourceID]))
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
func manualSnapshot(tx *sql.Tx, id string) (string, string, error) {
	var bytes int
	if e := tx.QueryRow(`SELECT length(CAST(brief_yaml AS BLOB)) FROM drafts WHERE id=?`, id).Scan(&bytes); e != nil {
		return "", "", e
	}
	if bytes == 0 || bytes > ManualCandidateBytes {
		return "", "", manualError("candidate_size")
	}
	draft, e := pendingCorrectionSnapshot(tx, id)
	if e != nil {
		return "", "", e
	}
	source, e := manualSourceSnapshot(tx, id)
	return draft, source, e
}
func (d *DB) ManualPublicationSnapshot(id string) (*Draft, string, string, error) {
	tx, e := d.db.Begin()
	if e != nil {
		return nil, "", "", e
	}
	defer func() { _ = tx.Rollback() }()
	a, b, e := manualSnapshot(tx, id)
	if e != nil {
		return nil, "", "", e
	}
	draft, e := getDraft(tx, id)
	if e != nil {
		return nil, "", "", e
	}
	return draft, a, b, tx.Commit()
}
func readManualPublication(tx *sql.Tx, id string) (*ManualPublicationRecord, error) {
	var raw, claim, created string
	var mode, bytes int
	e := tx.QueryRow(`SELECT complete_draft,claim_key,length(CAST(brief_yaml AS BLOB)),created_at FROM publication_intents WHERE draft_id=?`, id).Scan(&mode, &claim, &bytes, &created)
	if e == sql.ErrNoRows {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	if mode != ManualPublicationMode || claim != "" || bytes > ManualIntentBytes {
		return nil, manualError("foreign_or_oversized_intent")
	}
	if e = tx.QueryRow(`SELECT brief_yaml FROM publication_intents WHERE draft_id=?`, id).Scan(&raw); e != nil {
		return nil, e
	}
	m, e := DecodeManualPublication(raw)
	if e != nil {
		return nil, e
	}
	if m.Core.DraftID != id || m.Core.AdmittedAt.Format(time.RFC3339Nano) != created {
		return nil, manualError("intent_row_binding")
	}
	r := &ManualPublicationRecord{Intent: m, Raw: raw}
	var row OutboxRow
	var size int
	e = tx.QueryRow(`SELECT kind,seq,length(CAST(brief_yaml AS BLOB)) FROM publish_outbox WHERE brief_id=?`, m.Core.Identity.ID).Scan(&row.Kind, &row.Seq, &size)
	if e != sql.ErrNoRows {
		if e != nil {
			return nil, e
		}
		if size > ManualOutboxBytes || row.Kind != OutboxKindBrief {
			return nil, manualError("foreign_outbox")
		}
		row.ID = m.Core.Identity.ID
		if e = tx.QueryRow(`SELECT brief_yaml FROM publish_outbox WHERE brief_id=?`, row.ID).Scan(&row.Payload); e != nil {
			return nil, e
		}
		if e = manualOutboxMatches(row.Payload, m); e != nil {
			return nil, e
		}
		r.Row = &row
	}
	return r, nil
}
func (d *DB) GetManualPublication(id string) (*ManualPublicationRecord, error) {
	tx, e := d.db.Begin()
	if e != nil {
		return nil, e
	}
	defer func() { _ = tx.Rollback() }()
	r, e := readManualPublication(tx, id)
	if e != nil {
		return nil, e
	}
	return r, tx.Commit()
}
func manualCurrent(tx *sql.Tx, m ManualPublicationIntent) error {
	a, b, e := manualSnapshot(tx, m.Core.DraftID)
	if e != nil {
		return e
	}
	if a != m.Core.DraftSHA256 || b != m.Core.SourceSHA256 {
		return ErrManualSnapshotChanged
	}
	return nil
}

// AdmitManualPublication is the sole approval/authority transaction. All Git
// preparation and absence checks have completed; exact native local snapshots
// are rechecked here. No committed intermediate generic mode exists.
func (d *DB) AdmitManualPublication(core ManualPublicationCore, expectedDraft, expectedSource string, approvedOnly bool) (*ManualPublicationRecord, error) {
	tx, e := d.db.Begin()
	if e != nil {
		return nil, e
	}
	defer func() { _ = tx.Rollback() }()
	var existing bool
	if e = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM publication_intents WHERE draft_id=?)`, core.DraftID).Scan(&existing); e != nil {
		return nil, e
	}
	if existing {
		return nil, manualError("existing_intent")
	}
	// Intent-only accepted work already owns its public identity, even before
	// queue reconstruction. Check in the same transaction before approval.
	if e = manualBriefGuard(tx, core.Identity.ID); e != nil {
		return nil, e
	}
	a, b, e := manualSnapshot(tx, core.DraftID)
	if e != nil {
		return nil, e
	}
	if a != expectedDraft || b != expectedSource {
		return nil, manualError("admission_snapshot_changed")
	}
	draft, e := getDraft(tx, core.DraftID)
	if e != nil {
		return nil, e
	}
	want := StatusPending
	if approvedOnly {
		want = StatusApproved
	}
	if draft.Status != want || draft.BriefYAML != core.CandidateYAML {
		return nil, manualError("admission_status")
	}
	active, _, e := draftCandidateOwnership(tx, core.DraftID)
	if e != nil {
		return nil, e
	}
	if active {
		return nil, manualError("ordinary_candidate_owner")
	}
	var blocked bool
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`SELECT EXISTS(SELECT 1 FROM publish_outbox WHERE brief_id IN (?,?))`, []any{core.Identity.ID, OutboxRetirementPrefix + core.Identity.ID}},
		{`SELECT EXISTS(SELECT 1 FROM held_corrections WHERE draft_id=? AND state IN ('ready','running','waiting','retry','review'))`, []any{core.DraftID}},
		{`SELECT EXISTS(SELECT 1 FROM publication_attempts WHERE namespace='feed' AND state NOT IN ('complete','aborted'))`, nil},
	} {
		if e = tx.QueryRow(q.sql, q.args...).Scan(&blocked); e != nil {
			return nil, e
		}
		if blocked {
			return nil, manualError("existing_publication_owner")
		}
	}
	var count int
	if e = tx.QueryRow(`SELECT count(*) FROM publication_intents WHERE complete_draft=?`, ManualPublicationMode).Scan(&count); e != nil {
		return nil, e
	}
	if count >= ManualActiveLimit {
		return nil, manualError("active_limit")
	}
	now := time.Now().UTC()
	if !approvedOnly {
		r, e := tx.Exec(`UPDATE drafts SET status=?,reviewed_at=? WHERE id=? AND status=? AND brief_yaml=?`, StatusApproved, now, core.DraftID, StatusPending, core.CandidateYAML)
		if e != nil {
			return nil, e
		}
		n, _ := r.RowsAffected()
		if n != 1 {
			return nil, ErrDraftChanged
		}
	}
	core.Contract = ManualPublicationContract
	core.SourceContract = ManualSourceContract
	core.Nonce = uuid.NewString()
	core.AdmittedAt = now
	core.SourceSHA256 = b
	core.DraftSHA256, _, e = manualSnapshot(tx, core.DraftID)
	if e != nil {
		return nil, e
	}
	core.AcceptanceID = manualCoreHash(core)
	m := ManualPublicationIntent{Core: core, Phase: ManualPhaseQueued, Epochs: []ManualGitEpoch{}, Sends: []ManualGitSend{}}
	raw, e := EncodeManualPublication(m)
	if e != nil {
		return nil, e
	}
	if _, e = ManualPublicationOutbox(m); e != nil {
		return nil, e
	}
	if _, e = tx.Exec(`INSERT INTO publication_intents(draft_id,brief_yaml,claim_key,complete_draft,created_at) VALUES(?,?,'',?,?)`, core.DraftID, raw, ManualPublicationMode, now.Format(time.RFC3339Nano)); e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return &ManualPublicationRecord{Intent: m, Raw: raw}, nil
}
func manualRowsEqual(a, b *OutboxRow) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.ID == b.ID && a.Kind == b.Kind && a.Seq == b.Seq && a.Payload == b.Payload
}
func manualRecordMatches(tx *sql.Tx, old ManualPublicationRecord) (*ManualPublicationRecord, error) {
	r, e := readManualPublication(tx, old.Intent.Core.DraftID)
	if e != nil {
		return nil, e
	}
	if r == nil || r.Raw != old.Raw || !manualRowsEqual(r.Row, old.Row) {
		return nil, manualError("authority_or_row_CAS")
	}
	return r, nil
}
func insertManualOutbox(tx *sql.Tx, m ManualPublicationIntent) (*OutboxRow, error) {
	payload, e := ManualPublicationOutbox(m)
	if e != nil {
		return nil, e
	}
	r := &OutboxRow{ID: m.Core.Identity.ID, Kind: OutboxKindBrief, Payload: payload}
	e = tx.QueryRow(`INSERT INTO publish_outbox(brief_id,kind,brief_yaml,seq,enqueued_at) VALUES(?,?,?,(SELECT COALESCE(MAX(seq),0)+1 FROM publish_outbox),?) RETURNING seq`, r.ID, r.Kind, r.Payload, time.Now().UTC().Format(time.RFC3339Nano)).Scan(&r.Seq)
	return r, e
}
func (d *DB) EnsureManualPublicationQueue(old ManualPublicationRecord) (*ManualPublicationRecord, error) {
	tx, e := d.db.Begin()
	if e != nil {
		return nil, e
	}
	defer func() { _ = tx.Rollback() }()
	r, e := manualRecordMatches(tx, old)
	if e != nil {
		return nil, e
	}
	if e = manualCurrent(tx, r.Intent); e != nil {
		return nil, e
	}
	if r.Row == nil {
		r.Row, e = insertManualOutbox(tx, r.Intent)
		if e != nil {
			return nil, e
		}
	}
	return r, tx.Commit()
}
func validateManualTransition(old, next ManualPublicationIntent) error {
	if e := validateManualIntent(next); e != nil {
		return e
	}
	a, _ := json.Marshal(old.Core)
	b, _ := json.Marshal(next.Core)
	if !bytes.Equal(a, b) {
		return manualError("immutable_core")
	}
	if old.Phase == ManualPhaseCommitted {
		a, _ := json.Marshal(old)
		b, _ := json.Marshal(next)
		if !bytes.Equal(a, b) {
			return manualError("immutable_commit")
		}
		return nil
	}
	if next.Phase == ManualPhaseQueued && old.Phase != ManualPhaseQueued {
		return manualError("phase_regression")
	}
	if len(next.Epochs) > len(old.Epochs) {
		for _, send := range old.Sends {
			if send.Outcome != ManualSendDefiniteNonFastForward {
				return manualError("unknown_send_blocks_new_epoch")
			}
		}
	}
	if len(next.Epochs) < len(old.Epochs) || len(next.Epochs) > len(old.Epochs)+1 || len(next.Sends) < len(old.Sends) || len(next.Sends) > len(old.Sends)+1 {
		return manualError("history_regression")
	}
	for i, e := range old.Epochs {
		n := next.Epochs[i]
		if e.TargetCommit == "" && i == len(old.Epochs)-1 {
			if e.Base != n.Base {
				return manualError("epoch_rebase")
			}
		} else if e != n {
			return manualError("immutable_target")
		}
	}
	for i, s := range old.Sends {
		n := next.Sends[i]
		if s.ID != n.ID || s.TargetCommit != n.TargetCommit || (s.Outcome != ManualSendPending && s.Outcome != n.Outcome) {
			return manualError("immutable_send_result")
		}
	}
	return nil
}

// Commit facts are written even after a source change. All other transitions
// require the pinned current snapshot. This never updates draft/paid owners.
func (d *DB) AdvanceManualPublication(old ManualPublicationRecord, next ManualPublicationIntent) (*ManualPublicationRecord, error) {
	if e := validateManualTransition(old.Intent, next); e != nil {
		return nil, e
	}
	tx, e := d.db.Begin()
	if e != nil {
		return nil, e
	}
	defer func() { _ = tx.Rollback() }()
	r, e := manualRecordMatches(tx, old)
	if e != nil {
		return nil, e
	}
	if next.Phase != ManualPhaseCommitted {
		if e = manualCurrent(tx, r.Intent); e != nil {
			return nil, e
		}
	}
	raw, e := EncodeManualPublication(next)
	if e != nil {
		return nil, e
	}
	payload, e := ManualPublicationOutbox(next)
	if e != nil {
		return nil, e
	}
	res, e := tx.Exec(`UPDATE publication_intents SET brief_yaml=? WHERE draft_id=? AND complete_draft=? AND claim_key='' AND brief_yaml=?`, raw, next.Core.DraftID, ManualPublicationMode, old.Raw)
	if e != nil {
		return nil, e
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return nil, manualError("intent_CAS")
	}
	if r.Row == nil {
		r.Row, e = insertManualOutbox(tx, next)
	} else {
		res, e = tx.Exec(`UPDATE publish_outbox SET brief_yaml=? WHERE brief_id=? AND kind=? AND seq=? AND brief_yaml=?`, payload, r.Row.ID, r.Row.Kind, r.Row.Seq, r.Row.Payload)
		if e == nil {
			n, _ = res.RowsAffected()
			if n != 1 {
				e = manualError("row_CAS")
			}
		}
		r.Row.Payload = payload
	}
	if e != nil {
		return nil, e
	}
	r.Raw = raw
	r.Intent = next
	return r, tx.Commit()
}
func (d *DB) FinishManualPublication(old ManualPublicationRecord) error {
	if old.Intent.Phase != ManualPhaseCommitted || old.Intent.Commit == nil {
		return manualError("uncommitted_ack")
	}
	tx, e := d.db.Begin()
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback() }()
	r, e := manualRecordMatches(tx, old)
	if e != nil {
		return e
	}
	if r.Row == nil {
		return manualError("missing_committed_receipt")
	}
	if e = manualCurrent(tx, r.Intent); e != nil {
		return e
	}
	res, e := tx.Exec(`DELETE FROM publish_outbox WHERE brief_id=? AND kind=? AND seq=? AND brief_yaml=?`, r.Row.ID, r.Row.Kind, r.Row.Seq, r.Row.Payload)
	if e != nil {
		return e
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return manualError("ack_row_CAS")
	}
	res, e = tx.Exec(`DELETE FROM publication_intents WHERE draft_id=? AND complete_draft=? AND claim_key='' AND brief_yaml=?`, r.Intent.Core.DraftID, ManualPublicationMode, r.Raw)
	if e != nil {
		return e
	}
	n, _ = res.RowsAffected()
	if n != 1 {
		return manualError("ack_intent_CAS")
	}
	return tx.Commit()
}

// Ordinary enqueue/completion paths may not adopt manual work. Decode errors
// make association unknown and therefore refuse, rather than authorize a write.
func manualBriefGuard(tx *sql.Tx, id string) error {
	rows, e := tx.Query(`SELECT draft_id,length(CAST(brief_yaml AS BLOB)),substr(CAST(brief_yaml AS BLOB),1,2097153) FROM publication_intents WHERE complete_draft=? LIMIT ?`, ManualPublicationMode, ManualActiveLimit+1)
	if e != nil {
		return e
	}
	defer discardClose(rows)
	n := 0
	for rows.Next() {
		var draft, raw string
		var size int
		if e = rows.Scan(&draft, &size, &raw); e != nil {
			return e
		}
		n++
		if n > ManualActiveLimit || size > ManualIntentBytes {
			return manualError("manual_association_unknown")
		}
		m, e := DecodeManualPublication(raw)
		if e != nil || m.Core.DraftID != draft {
			return manualError("manual_association_unknown")
		}
		if id == m.Core.Identity.ID || id == OutboxRetirementPrefix+m.Core.Identity.ID {
			return manualError("manual_brief_owned")
		}
	}
	return rows.Err()
}
func (d *DB) ManualPublicationOwnsBrief(id string) (bool, error) {
	tx, e := d.db.Begin()
	if e != nil {
		return false, e
	}
	defer func() { _ = tx.Rollback() }()
	e = manualBriefGuard(tx, id)
	if errors.Is(e, ErrManualPublication) {
		return true, nil
	}
	if e != nil {
		return false, e
	}
	return false, tx.Commit()
}

func manualIntentGuard(tx *sql.Tx, id string) error {
	var mode int
	e := tx.QueryRow(`SELECT complete_draft FROM publication_intents WHERE draft_id=?`, id).Scan(&mode)
	if e == sql.ErrNoRows {
		return nil
	}
	if e != nil {
		return e
	}
	if mode == ManualPublicationMode {
		return manualError("manual_intent_owned")
	}
	return nil
}
func manualGenericOutboxGuard(tx *sql.Tx, id string) error {
	if e := manualBriefGuard(tx, id); e != nil {
		return e
	}
	var prefix string
	e := tx.QueryRow(`SELECT brief_yaml FROM publish_outbox WHERE brief_id=?`, id).Scan(&prefix)
	if e == sql.ErrNoRows {
		return nil
	}
	if e != nil {
		return e
	}
	if ManualPublicationWire(prefix) {
		return manualError("typed_outbox_owned")
	}
	return nil
}

func (d *DB) ManualPublicationIDs() ([]string, error) {
	rows, e := d.db.Query(`SELECT draft_id FROM publication_intents WHERE complete_draft=? ORDER BY created_at,draft_id LIMIT ?`, ManualPublicationMode, ManualActiveLimit+1)
	if e != nil {
		return nil, e
	}
	defer discardClose(rows)
	var ids []string
	for rows.Next() {
		var id string
		if e = rows.Scan(&id); e != nil {
			return nil, e
		}
		ids = append(ids, id)
	}
	if len(ids) > ManualActiveLimit {
		return nil, manualError("active_limit")
	}
	return ids, rows.Err()
}

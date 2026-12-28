package storage

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const HeldCorrectionAttemptLimit = 2
const maxHeldCorrectionBytes = 256 << 10
const maxActiveHeldCorrections = MaxIngestionQueueBytes / (8 * maxHeldCorrectionBytes)

var ErrHeldCorrectionLease = errors.New("held correction lease changed or expired")
var ErrHeldCorrectionAmbiguous = errors.New("held correction has an unconsumed dispatch")

type HeldCorrectionProposal struct {
	DraftID, BriefID, SnapshotSHA256, EvidenceSHA256, SourceID, Payload string
	Subjects                                                            []string
}
type HeldCorrection struct {
	CompletedCalls string
	HeldCorrectionProposal
	ID, State, Owner, Checkpoint, InputKey, DispatchKey, DispatchOwner string
	Attempts, GroundingCount                                           int
	GroundingToken                                                     string
	Epoch                                                              int64
	RetryAt, LeaseUntil                                                time.Time
}

func migrateHeldCorrections(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS held_corrections(
 id TEXT PRIMARY KEY,draft_id TEXT NOT NULL REFERENCES drafts(id),brief_id TEXT NOT NULL,
 snapshot_sha256 TEXT NOT NULL CHECK(length(snapshot_sha256)=64),evidence_sha256 TEXT NOT NULL CHECK(length(evidence_sha256)=64),
 source_id TEXT NOT NULL,subjects TEXT NOT NULL CHECK(json_valid(subjects)),payload TEXT NOT NULL CHECK(json_valid(payload) AND length(payload)<=262144),
 state TEXT NOT NULL CHECK(state IN ('ready','running','waiting','retry','review','exhausted','superseded','completed')),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 2),
 input_key TEXT NOT NULL DEFAULT '',checkpoint TEXT NOT NULL DEFAULT '' CHECK(length(checkpoint)<=262144),
 retry_ms INTEGER NOT NULL DEFAULT 0,serviced_ms INTEGER NOT NULL DEFAULT 0,
 lease_owner TEXT NOT NULL DEFAULT '',lease_epoch INTEGER NOT NULL DEFAULT 0,lease_until_ms INTEGER NOT NULL DEFAULT 0,
 grounding_count INTEGER NOT NULL DEFAULT 0,grounding_token TEXT NOT NULL DEFAULT '',
 dispatch_key TEXT NOT NULL DEFAULT '',dispatch_owner TEXT NOT NULL DEFAULT '',
 completed_calls TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(completed_calls) AND length(completed_calls)<=262144),
 history TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(history)),revised_yaml TEXT NOT NULL DEFAULT '',
 created_ms INTEGER NOT NULL,updated_ms INTEGER NOT NULL,UNIQUE(draft_id,evidence_sha256));
 CREATE UNIQUE INDEX IF NOT EXISTS held_corrections_active_draft ON held_corrections(draft_id) WHERE state IN ('ready','running','waiting','retry','review');
 CREATE INDEX IF NOT EXISTS held_corrections_due ON held_corrections(state,retry_ms,serviced_ms,id);
 CREATE TABLE IF NOT EXISTS held_correction_probes(
 probe_key TEXT PRIMARY KEY,draft_id TEXT UNIQUE REFERENCES drafts(id),retry_ms INTEGER NOT NULL,cycle INTEGER NOT NULL DEFAULT 0,
 CHECK((probe_key='scheduler' AND draft_id IS NULL) OR (probe_key='draft:'||draft_id AND cycle=0)));
 INSERT OR IGNORE INTO held_correction_probes(probe_key,draft_id,retry_ms,cycle) VALUES('scheduler',NULL,0,0);
 CREATE TRIGGER IF NOT EXISTS held_correction_identity_immutable BEFORE UPDATE OF draft_id,brief_id,snapshot_sha256,evidence_sha256,source_id,subjects,payload ON held_corrections BEGIN SELECT RAISE(ABORT,'held correction identity is immutable'); END;`)
	return err
}

func validHeldDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// CheckHeldCorrectionDraft is the shared transactional first-publication fence.
// Typed ReviewHold is authoritative, regardless of which source created it.
func checkHeldCorrectionDraft(tx *sql.Tx, p HeldCorrectionProposal) error {
	if err := checkPendingCorrection(tx, p.DraftID, p.BriefID, p.SnapshotSHA256); err != nil {
		return err
	}
	d, err := getDraft(tx, p.DraftID)
	if err != nil {
		return err
	}
	if d.ReviewedAt != nil || d.Lastmod != nil || d.UpdateCount != 0 || d.UpdateLog != "" || d.LastL3Dispatch != nil || !strings.Contains(d.ValidationNotes, EditorialHoldNotePrefix) {
		return fmt.Errorf("held correction requires untouched first-publication draft")
	}
	var manual bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM draft_editorial_corrections WHERE draft_id=?)`, d.ID).Scan(&manual); err != nil {
		return err
	}
	if manual {
		return fmt.Errorf("manual correction owns draft")
	}
	var ids []string
	if json.Unmarshal([]byte(d.SourceIDs), &ids) != nil || len(ids) == 0 {
		return fmt.Errorf("held draft source identity is malformed")
	}
	for _, id := range ids {
		var unfinished bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM ingestion_candidates c WHERE c.source_id=? AND `+unfinishedRevisionSQL+`)`, id).Scan(&unfinished); err != nil {
			return err
		}
		if unfinished {
			return fmt.Errorf("held draft has unfinished source revision")
		}
	}
	active, review, err := draftCandidateOwnership(tx, d.ID)
	if err != nil {
		return err
	}
	if active || review {
		return fmt.Errorf("ordinary candidate or source review owns held draft")
	}

	for _, cve := range p.Subjects {
		var covered bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM content_index c JOIN drafts d ON d.id=c.draft_id WHERE c.cve_id=? AND d.id<>? AND d.status<>?)`, cve, d.ID, StatusRejected).Scan(&covered); err != nil {
			return err
		}
		if covered {
			return fmt.Errorf("another canonical draft owns held subject")
		}
	}
	return nil
}

func (d *DB) AdmitHeldCorrection(p HeldCorrectionProposal, now time.Time) (bool, error) {
	if p.DraftID == "" || p.BriefID == "" || p.SourceID == "" || !validHeldDigest(p.SnapshotSHA256) || !validHeldDigest(p.EvidenceSHA256) || len(p.Subjects) == 0 || len(p.Payload) > maxHeldCorrectionBytes || !json.Valid([]byte(p.Payload)) {
		return false, fmt.Errorf("invalid held correction proposal")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM held_corrections WHERE draft_id=? AND (evidence_sha256=? OR state IN ('ready','running','waiting','retry','review')))`, p.DraftID, p.EvidenceSHA256).Scan(&exists); err != nil {
		return false, err
	}
	if exists {
		return false, nil
	}
	var active int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM held_corrections WHERE state IN ('ready','running','waiting','retry','review')`).Scan(&active); err != nil {
		return false, err
	}
	if active >= maxActiveHeldCorrections {
		return false, ErrIngestionBackpressure
	}
	if err := checkHeldCorrectionDraft(tx, p); err != nil {
		return false, err
	}
	subjects, _ := json.Marshal(p.Subjects)
	id := fmt.Sprintf("%x", sha256.Sum256([]byte("held-correction-v1\x00"+p.DraftID+"\x00"+p.EvidenceSHA256)))
	_, err = tx.Exec(`INSERT INTO held_corrections(id,draft_id,brief_id,snapshot_sha256,evidence_sha256,source_id,subjects,payload,state,created_ms,updated_ms) VALUES(?,?,?,?,?,?,?,?,'ready',?,?)`, id, p.DraftID, p.BriefID, p.SnapshotSHA256, p.EvidenceSHA256, p.SourceID, string(subjects), p.Payload, now.UnixMilli(), now.UnixMilli())
	if err != nil {
		return false, err
	}
	return true, tx.Commit()
}

const heldCorrectionSelect = `SELECT id,draft_id,brief_id,snapshot_sha256,evidence_sha256,source_id,subjects,payload,state,attempts,input_key,checkpoint,retry_ms,lease_owner,lease_epoch,lease_until_ms,grounding_count,grounding_token,dispatch_key,dispatch_owner,completed_calls FROM held_corrections`

func scanHeldCorrection(row interface{ Scan(...any) error }) (*HeldCorrection, error) {
	var c HeldCorrection
	var subjects string
	var retry, lease int64
	err := row.Scan(&c.ID, &c.DraftID, &c.BriefID, &c.SnapshotSHA256, &c.EvidenceSHA256, &c.SourceID, &subjects, &c.Payload, &c.State, &c.Attempts, &c.InputKey, &c.Checkpoint, &retry, &c.Owner, &c.Epoch, &lease, &c.GroundingCount, &c.GroundingToken, &c.DispatchKey, &c.DispatchOwner, &c.CompletedCalls)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(subjects), &c.Subjects); err != nil {
		return nil, err
	}
	if retry > 0 {
		c.RetryAt = time.UnixMilli(retry)
	}
	if lease > 0 {
		c.LeaseUntil = time.UnixMilli(lease)
	}
	return &c, nil
}
func (d *DB) ClaimHeldCorrection(now time.Time, ttl time.Duration) (*HeldCorrection, error) {
	if ttl <= 0 {
		return nil, fmt.Errorf("held lease must be positive")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	c, err := scanHeldCorrection(tx.QueryRow(heldCorrectionSelect+` WHERE state IN ('ready','running','waiting','retry') AND retry_ms<=? AND lease_until_ms<=? ORDER BY serviced_ms,created_ms,id LIMIT 1`, now.UnixMilli(), now.UnixMilli()))
	if err != nil || c == nil {
		return c, err
	}
	owner := uuid.NewString()
	_, err = tx.Exec(`UPDATE held_corrections SET attempts=attempts+CASE WHEN state IN ('ready','retry') THEN 1 ELSE 0 END,state='running',lease_owner=?,lease_epoch=lease_epoch+1,lease_until_ms=?,serviced_ms=?,updated_ms=? WHERE id=?`, owner, now.Add(ttl).UnixMilli(), now.UnixMilli(), now.UnixMilli(), c.ID)
	if err != nil {
		return nil, err
	}
	c, err = scanHeldCorrection(tx.QueryRow(heldCorrectionSelect+` WHERE id=?`, c.ID))
	if err != nil {
		return nil, err
	}
	return c, tx.Commit()
}

const heldLeaseWhere = `id=? AND lease_owner=? AND lease_epoch=? AND lease_until_ms>? AND state='running'`

func heldLeaseArgs(c *HeldCorrection, now time.Time) []any {
	return []any{c.ID, c.Owner, c.Epoch, now.UnixMilli()}
}
func (d *DB) heldWrite(c *HeldCorrection, now time.Time, set string, args ...any) error {
	args = append(args, heldLeaseArgs(c, now)...)
	result, err := d.db.Exec(`UPDATE held_corrections SET `+set+` WHERE `+heldLeaseWhere, args...)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrHeldCorrectionLease
	}
	return nil
}
func (d *DB) RenewHeldCorrection(c *HeldCorrection, now time.Time, ttl time.Duration) error {
	return d.heldWrite(c, now, `lease_until_ms=?`, now.Add(ttl).UnixMilli())
}
func (d *DB) CheckHeldCorrectionLease(c *HeldCorrection, now time.Time) error {
	var ok bool
	err := d.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM held_corrections WHERE `+heldLeaseWhere+`)`, heldLeaseArgs(c, now)...).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return ErrHeldCorrectionLease
	}
	return nil
}
func (d *DB) SaveHeldCorrectionCheckpoint(c *HeldCorrection, cp ProcessingCheckpoint, now time.Time) error {
	if cp.SourceID != c.SourceID || cp.InputKey == "" || len(cp.Payload) > maxHeldCorrectionBytes {
		return fmt.Errorf("held checkpoint identity or size invalid")
	}
	retryMS := int64(0)
	if !cp.RetryAt.IsZero() {
		retryMS = cp.RetryAt.UnixMilli()
	}
	args := []any{cp.InputKey, cp.Payload, retryMS, now.UnixMilli()}
	args = append(args, heldLeaseArgs(c, now)...)
	args = append(args, c.Checkpoint, c.InputKey)
	result, err := d.db.Exec(`UPDATE held_corrections SET input_key=?,checkpoint=?,retry_ms=?,updated_ms=? WHERE `+heldLeaseWhere+` AND checkpoint=? AND input_key=?`, args...)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return ErrHeldCorrectionLease
	}
	c.InputKey, c.Checkpoint = cp.InputKey, cp.Payload
	c.RetryAt = cp.RetryAt
	return nil
}
func (d *DB) YieldHeldCorrection(c *HeldCorrection, state string, retry time.Time, reason string, now time.Time) error {
	switch state {
	case "waiting", "review", "superseded":
	default:
		return fmt.Errorf("invalid correction yield state")
	}
	ms := int64(0)
	if !retry.IsZero() {
		ms = retry.UnixMilli()
	}
	return d.heldWrite(c, now, `state=?,retry_ms=?,lease_until_ms=0,lease_owner='',updated_ms=?,history=json_insert(history,'$[#]',json_object('state',?,'reason',?,'at_ms',?))`, state, ms, now.UnixMilli(), state, reason, now.UnixMilli())
}
func (d *DB) FailHeldCorrection(c *HeldCorrection, reason string, now time.Time, delay time.Duration) error {
	state := "retry"
	if c.Attempts >= HeldCorrectionAttemptLimit {
		state = "exhausted"
	}
	return d.heldWrite(c, now, `state=?,retry_ms=?,lease_until_ms=0,lease_owner='',updated_ms=?,history=json_insert(history,'$[#]',json_object('state',?,'reason',?,'checkpoint',checkpoint,'dispatch_key',dispatch_key,'at_ms',?)),checkpoint='',input_key='',grounding_count=0,grounding_token='',dispatch_key='',dispatch_owner=''`, state, now.Add(max(delay, 0)).UnixMilli(), now.UnixMilli(), state, reason, now.UnixMilli())
}
func (d *DB) ReserveHeldCorrectionGrounding(c *HeldCorrection, limit int, now time.Time) (int, bool, error) {
	if err := d.CheckHeldCorrectionLease(c, now); err != nil {
		return 0, false, err
	}
	if c.GroundingCount >= limit {
		return c.GroundingCount, false, nil
	}
	token := uuid.NewString()
	if err := d.heldWrite(c, now, `grounding_count=grounding_count+1,grounding_token=?`, token); err != nil {
		return 0, false, err
	}
	c.GroundingCount++
	c.GroundingToken = token
	return c.GroundingCount, true, nil
}
func (d *DB) HeldCorrectionGroundingToken(c *HeldCorrection, count int, now time.Time) (string, error) {
	if err := d.CheckHeldCorrectionLease(c, now); err != nil {
		return "", err
	}
	if count != c.GroundingCount {
		return "", nil
	}
	return c.GroundingToken, nil
}
func (d *DB) ClearHeldCorrectionGrounding(c *HeldCorrection, now time.Time) error {
	if err := d.heldWrite(c, now, `grounding_count=0,grounding_token=''`); err != nil {
		return err
	}
	c.GroundingCount, c.GroundingToken = 0, ""
	return nil
}
func (d *DB) BeginHeldCorrectionDispatch(c *HeldCorrection, key string, now time.Time) (bool, error) {
	if !validHeldDigest(key) {
		return false, fmt.Errorf("invalid correction dispatch key")
	}
	if err := d.CheckHeldCorrectionLease(c, now); err != nil {
		return false, err
	}
	if c.DispatchKey != "" {
		if c.DispatchKey != key {
			return false, ErrHeldCorrectionAmbiguous
		}
		return c.DispatchOwner != c.Owner, nil
	}
	if err := d.heldWrite(c, now, `dispatch_key=?,dispatch_owner=?`, key, c.Owner); err != nil {
		return false, err
	}
	c.DispatchKey, c.DispatchOwner = key, c.Owner
	return false, nil
}
func (d *DB) RecordHeldCorrectionEvent(c *HeldCorrection, stage, outcome string, now time.Time) error {
	return d.heldWrite(c, now, `history=json_insert(history,'$[#]',json_object('stage',?,'outcome',?,'at_ms',?))`, stage, outcome, now.UnixMilli())
}
func (d *DB) CompleteHeldCorrection(c *HeldCorrection, revised, notes string, publish bool, now time.Time) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var ok bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM held_corrections WHERE `+heldLeaseWhere+`)`, heldLeaseArgs(c, now)...).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrHeldCorrectionLease
	}
	if err := checkHeldCorrectionDraft(tx, c.HeldCorrectionProposal); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE drafts SET brief_yaml=?,validation_notes=?,correlation=NULL WHERE id=?`, revised, notes, c.DraftID); err != nil {
		return err
	}
	if publish {
		if err := insertPublicationIntent(tx, c.DraftID, revised, "", true); err != nil {
			return err
		}
		if err := d.captureEditorialNotice(tx, c.DraftID, revised); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE held_corrections SET state='completed',revised_yaml=?,lease_owner='',lease_until_ms=0,updated_ms=? WHERE id=?`, revised, now.UnixMilli(), c.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// All ages remain eligible. The probe row is read-only acquisition pacing,
// never a model budget, lease or substitute for the immutable intent identity.
const heldCorrectionFallbackEvery = 4

func (d *DB) HeldCorrectionDrafts(now time.Time, priorityIDs ...string) ([]*Draft, error) {
	raw, _ := json.Marshal(priorityIDs)
	var cycle int64
	if err := d.db.QueryRow(`UPDATE held_correction_probes SET cycle=cycle+1 WHERE probe_key='scheduler' RETURNING cycle`).Scan(&cycle); err != nil {
		return nil, err
	}
	preferPriority := cycle%heldCorrectionFallbackEvery != 0
	var out []*Draft
	for draft, err := range d.draftRows(`WITH priority AS (SELECT value AS draft_id FROM json_each(?))
 SELECT id,status,score,source,source_ids,brief_yaml,reject_reason,validation_notes,created_at,reviewed_at,lastmod,update_count,update_log,last_l3_dispatch FROM drafts
 WHERE status=? AND reviewed_at IS NULL AND COALESCE(update_count,0)=0 AND instr(COALESCE(validation_notes,''),?)>0
 AND NOT EXISTS(SELECT 1 FROM draft_editorial_corrections e WHERE e.draft_id=drafts.id)
 AND NOT EXISTS(SELECT 1 FROM held_corrections c WHERE c.draft_id=drafts.id AND c.state IN ('ready','running','waiting','retry','review'))
 AND NOT EXISTS(SELECT 1 FROM held_correction_probes p WHERE p.draft_id=drafts.id AND p.retry_ms>?)
 ORDER BY CASE WHEN EXISTS(SELECT 1 FROM priority p WHERE p.draft_id=drafts.id)=? THEN 0 ELSE 1 END,
 COALESCE((SELECT retry_ms FROM held_correction_probes p WHERE p.draft_id=drafts.id),0),created_at,id LIMIT 25`, string(raw), StatusPending, EditorialHoldNotePrefix, now.UnixMilli(), preferPriority) {
		if err != nil {
			return nil, err
		}
		out = append(out, draft)
	}
	return out, nil
}
func (d *DB) PaceHeldCorrectionProbe(id string, retry time.Time) error {
	_, err := d.db.Exec(`INSERT INTO held_correction_probes(probe_key,draft_id,retry_ms) VALUES('draft:'||?,?,?) ON CONFLICT(draft_id) DO UPDATE SET retry_ms=excluded.retry_ms`, id, id, retry.UnixMilli())
	return err
}

// HeldCorrectionDraft binds the shared automatic eligibility fence to the
// exact native draft snapshot before read-only evidence acquisition begins.
func (d *DB) HeldCorrectionDraft(id, briefID string, subjects []string) (*Draft, string, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tx.Rollback() }()
	snapshot, err := pendingCorrectionSnapshot(tx, id)
	if err != nil {
		return nil, "", err
	}
	if err := checkHeldCorrectionDraft(tx, HeldCorrectionProposal{DraftID: id, BriefID: briefID, SnapshotSHA256: snapshot, Subjects: subjects}); err != nil {
		return nil, "", err
	}
	draft, err := getDraft(tx, id)
	if err != nil {
		return nil, "", err
	}
	return draft, snapshot, tx.Commit()
}

// Completed calls belong only to this frozen full attempt. They are private
// typed stage results, not globally reusable verdicts. The same fenced write
// retains the successful result and clears its exact dispatch marker.
func (d *DB) CompleteHeldCorrectionCall(c *HeldCorrection, key, response string, now time.Time) error {
	if !validHeldDigest(key) || !json.Valid([]byte(response)) || len(response) > maxHeldCorrectionBytes {
		return fmt.Errorf("invalid held completion")
	}
	record, _ := json.Marshal(struct {
		Version  int             `json:"version"`
		SHA256   string          `json:"sha256"`
		Response json.RawMessage `json:"response"`
	}{1, fmt.Sprintf("%x", sha256.Sum256([]byte(response))), json.RawMessage(response)})
	path := `$."` + key + `"`
	args := []any{path, string(record), now.UnixMilli()}
	args = append(args, heldLeaseArgs(c, now)...)
	args = append(args, key, path, path, string(record))
	result, err := d.db.Exec(`UPDATE held_corrections SET completed_calls=json_set(completed_calls,?,json(?)),dispatch_key='',dispatch_owner='',updated_ms=? WHERE `+heldLeaseWhere+` AND dispatch_key=? AND (json_type(completed_calls,?) IS NULL OR json_extract(completed_calls,?)=?)`, args...)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return ErrHeldCorrectionLease
	}
	c.DispatchKey, c.DispatchOwner = "", ""
	var saved string
	if err := d.db.QueryRow(`SELECT completed_calls FROM held_corrections WHERE id=?`, c.ID).Scan(&saved); err != nil {
		return err
	}
	c.CompletedCalls = saved
	return nil
}
func (d *DB) HeldCorrectionCompletedCall(c *HeldCorrection, key string, now time.Time) (string, bool, error) {
	if err := d.CheckHeldCorrectionLease(c, now); err != nil {
		return "", false, err
	}
	if !validHeldDigest(key) {
		return "", false, fmt.Errorf("invalid held completion identity")
	}
	var calls map[string]json.RawMessage
	if json.Unmarshal([]byte(c.CompletedCalls), &calls) != nil {
		return "", false, fmt.Errorf("malformed held completion journal")
	}
	raw, ok := calls[key]
	if !ok {
		return "", false, nil
	}
	var record struct {
		Version  int             `json:"version"`
		SHA256   string          `json:"sha256"`
		Response json.RawMessage `json:"response"`
	}
	if json.Unmarshal(raw, &record) != nil || record.Version != 1 || !json.Valid(record.Response) || fmt.Sprintf("%x", sha256.Sum256(record.Response)) != record.SHA256 {
		return "", false, fmt.Errorf("malformed held completed response")
	}
	return string(record.Response), true, nil
}

// The lease and exact selected row are checked before each actual POST.
// Admission and settlement independently fence decoded ordinary target owners;
// this cheap dispatch check detects intervening manual/content decisions.
func (d *DB) CheckHeldCorrectionCurrent(c *HeldCorrection) error {
	if err := d.CheckHeldCorrectionLease(c, time.Now()); err != nil {
		return err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	snapshot, err := pendingCorrectionSnapshot(tx, c.DraftID)
	if err != nil {
		return err
	}
	if snapshot != c.SnapshotSHA256 {
		return ErrDraftChanged
	}
	return tx.Commit()
}

// HeldCorrectionStatus is a scalar operator projection. Raw retained errors,
// candidate bodies, requests and provider responses stay in the durable owner.
type HeldCorrectionStatus struct {
	State, EvidenceKey, Reason string
	Attempts                   int
	RetryAt                    time.Time
}

// LatestHeldCorrectionStatus includes terminal owners, which no longer appear
// in the due-work selector. A legacy draft with no intent returns nil.
func (d *DB) LatestHeldCorrectionStatus(draftID string) (*HeldCorrectionStatus, error) {
	var status HeldCorrectionStatus
	var retry int64
	var dispatched bool
	err := d.db.QueryRow(`SELECT state,attempts,evidence_sha256,retry_ms,dispatch_key<>'' FROM held_corrections WHERE draft_id=? ORDER BY created_ms DESC,id DESC LIMIT 1`, draftID).Scan(&status.State, &status.Attempts, &status.EvidenceKey, &retry, &dispatched)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if retry > 0 {
		status.RetryAt = time.UnixMilli(retry).UTC()
	}
	// Only typed state/ownership classes are public. Provider failures can carry
	// response bodies, so never use free-form history errors as header text.
	switch status.State {
	case "ready":
		status.Reason = "complete current evidence admitted"
	case "running":
		status.Reason = "leased correction in progress"
	case "waiting":
		status.Reason = "retained checkpoint or paid work awaiting resumption"
	case "retry":
		status.Reason = "full correction attempt failed; bounded retry pending"
	case "review":
		status.Reason = "technical review required; no new inference authorized"
		if dispatched {
			status.Reason = "unresolved paid dispatch requires technical review"
		}
	case "exhausted":
		status.Reason = "full correction attempt budget exhausted"
	case "superseded":
		status.Reason = "held snapshot or ownership changed"
	case "completed":
		status.Reason = "current-evidence correction passed publication gates"
	}
	return &status, nil
}

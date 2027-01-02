package storage

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	SourceReviewVersion           = 1
	SourceReviewMaxPayload        = 2 << 20
	SourceReviewGrounding         = "grounding_contract"
	SourceReviewDiscovery         = "discovery_claim"
	SourceReviewOpen              = "open_technical"
	SourceReviewNegative          = "completed_source_negative"
	SourceReviewClosed            = "operator_closed"
	SourceReviewContextIncomplete = "discovery_context_incomplete"
	sourceReviewDecision          = "source_not_actionable"
)

// SourceReviewPayload is a private, versioned archive, never validated grounding
// evidence. Candidate retains the opaque pipeline checkpoint for inspection.
type SourceReviewPayload struct {
	Version   int    `json:"version"`
	Kind      string `json:"kind"`
	SourceID  string `json:"source_id"`
	Source    string `json:"source"`
	Revision  string `json:"revision"`
	InputKey  string `json:"input_key"`
	AttemptID string `json:"attempt_id"`
	Reason    string `json:"reason"`
	Subcode   string `json:"subcode"`
	Candidate string `json:"candidate"`
}

type SourceReview struct {
	ID            string    `json:"review_id"`
	SourceID      string    `json:"source_id"`
	Source        string    `json:"source"`
	Revision      string    `json:"revision"`
	InputKey      string    `json:"-"`
	AttemptID     string    `json:"-"`
	EvidenceKey   string    `json:"-"`
	Payload       string    `json:"-"`
	PayloadSHA256 string    `json:"sha256"`
	Kind          string    `json:"kind"`
	Disposition   string    `json:"disposition"`
	ObservedAt    time.Time `json:"observed_at"`
	CreatedAt     time.Time `json:"created_at"`
	ResolvedAt    time.Time `json:"resolved_at,omitempty"`
}

func migrateSourceReviews(db *sql.DB) error {
	_, err := db.Exec(`
 CREATE TABLE IF NOT EXISTS source_reviews (
 id TEXT PRIMARY KEY CHECK(length(id)=64), source_id TEXT NOT NULL, source TEXT NOT NULL,
 revision TEXT NOT NULL, input_key TEXT NOT NULL, attempt_id TEXT NOT NULL,
 payload TEXT NOT NULL CHECK(length(CAST(payload AS BLOB))<=2097152 AND json_valid(payload) AND COALESCE(json_type(payload,'$.version')='integer' AND json_extract(payload,'$.version')=1,0)),
 payload_sha256 TEXT NOT NULL CHECK(payload_sha256=id),
 kind TEXT NOT NULL CHECK(kind IN ('grounding_contract','discovery_claim')),
 disposition TEXT NOT NULL CHECK(disposition IN ('open_technical','completed_source_negative','operator_closed')),
 evidence_key TEXT NOT NULL DEFAULT '', observed_at TEXT NOT NULL, created_at TEXT NOT NULL, resolved_at TEXT NOT NULL DEFAULT ''
 );
 CREATE INDEX IF NOT EXISTS source_reviews_source ON source_reviews(source_id,created_at,id);
 CREATE INDEX IF NOT EXISTS source_reviews_open ON source_reviews(disposition,id);
 CREATE TABLE IF NOT EXISTS source_review_decisions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, review_id TEXT NOT NULL UNIQUE REFERENCES source_reviews(id),
 decision TEXT NOT NULL CHECK(decision='source_not_actionable'), operator TEXT NOT NULL, reason TEXT NOT NULL,
 original_sha256 TEXT NOT NULL, receipt_sha256 TEXT NOT NULL, receipt_path TEXT NOT NULL, created_at TEXT NOT NULL
 );
 CREATE TRIGGER IF NOT EXISTS source_reviews_no_closed_insert BEFORE INSERT ON source_reviews WHEN NEW.disposition='operator_closed' BEGIN SELECT RAISE(ABORT,'source review must start without a human decision'); END;
 CREATE TRIGGER IF NOT EXISTS source_reviews_no_delete BEFORE DELETE ON source_reviews BEGIN SELECT RAISE(ABORT,'source reviews are retained'); END;
 CREATE TRIGGER IF NOT EXISTS source_reviews_immutable BEFORE UPDATE ON source_reviews
 WHEN NEW.id IS NOT OLD.id OR NEW.source_id IS NOT OLD.source_id OR NEW.source IS NOT OLD.source OR NEW.revision IS NOT OLD.revision
 OR NEW.input_key IS NOT OLD.input_key OR NEW.attempt_id IS NOT OLD.attempt_id OR NEW.payload IS NOT OLD.payload
 OR NEW.payload_sha256 IS NOT OLD.payload_sha256 OR NEW.kind IS NOT OLD.kind OR NEW.evidence_key IS NOT OLD.evidence_key
 OR NEW.observed_at IS NOT OLD.observed_at OR NEW.created_at IS NOT OLD.created_at
 OR NOT (OLD.disposition='open_technical' AND NEW.disposition='operator_closed' AND NEW.resolved_at<>''
 AND EXISTS(SELECT 1 FROM source_review_decisions d WHERE d.review_id=OLD.id AND d.original_sha256=OLD.payload_sha256))
 BEGIN SELECT RAISE(ABORT,'source review payload is immutable and closing requires a decision'); END;
 CREATE TRIGGER IF NOT EXISTS source_review_decisions_guard BEFORE INSERT ON source_review_decisions
 WHEN NOT EXISTS(SELECT 1 FROM source_reviews r WHERE r.id=NEW.review_id AND r.disposition='open_technical' AND r.payload_sha256=NEW.original_sha256)
 BEGIN SELECT RAISE(ABORT,'decision requires the exact open source review'); END;
 CREATE TRIGGER IF NOT EXISTS source_review_decisions_no_update BEFORE UPDATE ON source_review_decisions BEGIN SELECT RAISE(ABORT,'source review decisions are append-only'); END;
 CREATE TRIGGER IF NOT EXISTS source_review_decisions_no_delete BEFORE DELETE ON source_review_decisions BEGIN SELECT RAISE(ABORT,'source review decisions are append-only'); END;
 `)
	if err != nil {
		return err
	}
	return migrateSourceReviewAliases(db)
}

func DecodeSourceReview(r SourceReview) (SourceReviewPayload, error) {
	var p SourceReviewPayload
	if len(r.Payload) > SourceReviewMaxPayload || len(r.Payload) == 0 {
		return p, fmt.Errorf("source review payload exceeds bounds or is missing")
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(r.Payload))) != r.PayloadSHA256 || r.ID != r.PayloadSHA256 {
		return p, fmt.Errorf("source review digest mismatch")
	}
	if err := json.Unmarshal([]byte(r.Payload), &p); err != nil {
		return p, fmt.Errorf("source review protocol is invalid")
	}
	if p.Version != SourceReviewVersion || p.SourceID != r.SourceID || p.Source != r.Source || p.Revision != r.Revision || p.InputKey != r.InputKey || p.AttemptID != r.AttemptID || p.Kind != r.Kind || p.Candidate == "" || p.SourceID == "" || p.Revision == "" || p.InputKey == "" {
		return p, fmt.Errorf("source review identity/version is invalid")
	}
	if r.Kind != SourceReviewGrounding && r.Kind != SourceReviewDiscovery {
		return p, fmt.Errorf("source review kind is unknown")
	}
	if r.Disposition != SourceReviewOpen && r.Disposition != SourceReviewNegative && r.Disposition != SourceReviewClosed {
		return p, fmt.Errorf("source review disposition is unknown")
	}
	switch p.Reason {
	case "unknown", "checker_metadata_unusable", "source_claim_unsupported", SourceReviewContextIncomplete:
	default:
		return p, fmt.Errorf("source review reason is unknown")
	}
	if p.Reason == SourceReviewContextIncomplete && (r.Kind != SourceReviewDiscovery || r.Disposition == SourceReviewNegative) {
		return p, fmt.Errorf("incomplete context requires a technical discovery review")
	}
	if p.Subcode != "unknown" {
		return p, fmt.Errorf("source review subcode is unknown")
	}
	return p, nil
}

// CompleteSourceReview archives an exact checkpoint and finishes only its
// source revision. It never writes a draft, quarantine, outbox or remote owner.
func (d *DB) CompleteSourceReview(r SourceReview, cp ProcessingCheckpoint, title, evidenceKey string) error {
	body, err := DecodeSourceReview(r)
	if err != nil {
		return err
	}
	if cp.SourceID != r.SourceID || cp.InputKey != r.InputKey || cp.Payload != body.Candidate || r.Disposition == SourceReviewClosed {
		return fmt.Errorf("source review does not bind its checkpoint")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM processing_checkpoints WHERE source_id=? AND input_key=? AND payload=? AND retry_at=?`, cp.SourceID, cp.InputKey, cp.Payload, cp.RetryAt.UTC().Format(time.RFC3339Nano)).Scan(&n); err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("source review checkpoint changed")
	}
	// If the exact revision is queued, its immutable source identity must agree.
	var queuedSource, queuedAt string
	err = tx.QueryRow(`SELECT source,queued_at FROM ingestion_candidates WHERE source_id=? AND revision=?`, r.SourceID, r.Revision).Scan(&queuedSource, &queuedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		if queuedSource != r.Source {
			return fmt.Errorf("source review queued revision identity changed")
		}
		r.ObservedAt, err = time.Parse(time.RFC3339Nano, queuedAt)
		if err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	if r.ObservedAt.IsZero() {
		r.ObservedAt = now
	}
	r.CreatedAt = now
	_, err = tx.Exec(`INSERT INTO source_reviews(id,source_id,source,revision,input_key,attempt_id,payload,payload_sha256,kind,disposition,evidence_key,observed_at,created_at,resolved_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'')`, r.ID, r.SourceID, r.Source, r.Revision, r.InputKey, r.AttemptID, r.Payload, r.PayloadSHA256, r.Kind, r.Disposition, evidenceKey, r.ObservedAt.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO processing_history(source_id,input_key,attempt_id,stage,outcome,created_at) VALUES(?,?,?,'source_review',?,?)`, r.SourceID, r.InputKey, r.ID, r.Disposition, now.Format(time.RFC3339Nano)); err != nil {
		return err
	}
	if err := completeSeenRevision(tx, r.SourceID, r.Source, title, r.Revision, evidenceKey); err != nil {
		return err
	}
	if r.Disposition == SourceReviewOpen {
		if err := keepQuarantinedItem(tx, r.SourceID); err != nil {
			return err
		}
	}
	if err := setSourceReviewSeenAt(tx, r.SourceID, r.ObservedAt.UTC()); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM grounding_attempts WHERE source_id=?`, r.SourceID); err != nil {
		return err
	}
	return tx.Commit()
}

// Review completion preserves the original observation, rather than renewing
// news coverage. Initial handoff uses the native time.Time storage encoding;
// canonical reuse restores its exact CAS-captured SQL representation.
func setSourceReviewSeenAt(tx *sql.Tx, sourceID string, seenAt any) error {
	_, err := tx.Exec(`UPDATE seen_items SET seen_at=? WHERE source_id=?`, seenAt, sourceID)
	return err
}

const sourceReviewColumns = `id,source_id,source,revision,input_key,attempt_id,payload,payload_sha256,kind,disposition,evidence_key,observed_at,created_at,resolved_at`

type reviewScanner interface{ Scan(...any) error }

func scanSourceReviewRow(row reviewScanner) (SourceReview, error) {
	var r SourceReview
	var observed, created, resolved string
	err := row.Scan(&r.ID, &r.SourceID, &r.Source, &r.Revision, &r.InputKey, &r.AttemptID, &r.Payload, &r.PayloadSHA256, &r.Kind, &r.Disposition, &r.EvidenceKey, &observed, &created, &resolved)
	if err != nil {
		return r, err
	}
	r.ObservedAt, err = time.Parse(time.RFC3339Nano, observed)
	if err != nil {
		return r, err
	}
	r.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return r, err
	}
	if resolved != "" {
		r.ResolvedAt, err = time.Parse(time.RFC3339Nano, resolved)
	}
	return r, err
}

func scanSourceReview(row reviewScanner) (SourceReview, error) {
	r, err := scanSourceReviewRow(row)
	if err == nil {
		_, err = DecodeSourceReview(r)
	}
	return r, err
}
func (d *DB) SourceReview(id string) (*SourceReview, error) {
	r, err := scanSourceReview(d.db.QueryRow(`SELECT `+sourceReviewColumns+` FROM source_reviews WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}
func (d *DB) SourceReviews(after string, limit int) ([]SourceReview, error) {
	if limit < 1 || limit > 101 {
		return nil, fmt.Errorf("review page limit must be between 1 and 101")
	}
	rows, err := d.db.Query(`SELECT `+sourceReviewColumns+` FROM source_reviews WHERE disposition=? AND id>? ORDER BY id LIMIT ?`, SourceReviewOpen, after, limit)
	if err != nil {
		return nil, err
	}
	defer discardClose(rows)
	out := []SourceReview{}
	for rows.Next() {
		r, err := scanSourceReview(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
func (d *DB) LatestNegativeSourceReview(id string) (*SourceReview, error) {
	r, err := scanSourceReview(d.db.QueryRow(`SELECT `+sourceReviewColumns+` FROM source_reviews WHERE source_id=? AND disposition=? ORDER BY created_at DESC,id DESC LIMIT 1`, id, SourceReviewNegative))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// StreamSourceReviewEvidence visits the archives bound to each currently seen
// source revision and semantic evidence. All dispositions retain observation
// membership; only an open technical review is actionable. A payload outlives
// neither its callback nor the bounded row iteration. fn must not use the DB.
func (d *DB) StreamSourceReviewEvidence(since time.Time, fn func(SourceReview, SourceReviewPayload) error) error {
	if err := d.validateCurrentSourceReviewAliases(); err != nil {
		return err
	}
	columns := "r." + strings.ReplaceAll(sourceReviewColumns, ",", ",r.")
	rows, err := d.db.Query(`SELECT `+columns+` FROM source_reviews r
 JOIN seen_items s USING(source_id) JOIN seen_revisions v USING(source_id) JOIN seen_evidence e USING(source_id)
 WHERE s.source=r.source AND e.evidence_key=r.evidence_key AND (v.revision=r.revision OR EXISTS
 (SELECT 1 FROM source_review_aliases a WHERE a.source_id=r.source_id AND a.source=r.source AND a.revision=v.revision AND a.review_id=r.id AND a.evidence_key=r.evidence_key)) AND s.seen_at>=?
 ORDER BY r.created_at,r.id LIMIT ?`, since.UTC(), evidenceSeenLimit+1)
	if err != nil {
		return err
	}
	defer discardClose(rows)
	count := 0
	for rows.Next() {
		count++
		if count > evidenceSeenLimit {
			return fmt.Errorf("source review evidence exceeds bounded monitor coverage; use review list")
		}
		r, err := scanSourceReviewRow(rows)
		if err != nil {
			return err
		}
		body, err := DecodeSourceReview(r)
		if err != nil {
			return err
		}
		if err := fn(r, body); err != nil {
			return err
		}
	}
	return rows.Err()
}

type SourceReviewDecision struct {
	ReviewID       string `json:"review_id"`
	Decision       string `json:"decision"`
	Operator       string `json:"operator"`
	Reason         string `json:"reason"`
	OriginalSHA256 string `json:"original_sha256"`
	ReceiptSHA256  string `json:"-"`
	ReceiptPath    string `json:"-"`
}

// ResolveSourceReview checks the already-synced receipt before beginning its
// transaction. Receipt creation/directory fsync is owned by the explicit CLI.
func (d *DB) ResolveSourceReview(v SourceReviewDecision) error {
	if v.Decision != sourceReviewDecision || strings.TrimSpace(v.Operator) == "" || len(v.Operator) > 128 || strings.TrimSpace(v.Reason) == "" || len(v.Reason) > 1024 {
		return fmt.Errorf("source review decision is incomplete or exceeds bounds")
	}
	info, err := os.Lstat(v.ReceiptPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > SourceReviewMaxPayload {
		return fmt.Errorf("private durable decision receipt is unavailable")
	}
	raw, err := os.ReadFile(v.ReceiptPath)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != v.ReceiptSHA256 {
		return fmt.Errorf("decision receipt digest mismatch")
	}
	var receipt SourceReviewDecision
	if json.Unmarshal(raw, &receipt) != nil || receipt.ReviewID != v.ReviewID || receipt.Decision != v.Decision || receipt.Operator != v.Operator || receipt.Reason != v.Reason || receipt.OriginalSHA256 != v.OriginalSHA256 {
		return fmt.Errorf("decision receipt does not bind the requested disposition")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec(`INSERT INTO source_review_decisions(review_id,decision,operator,reason,original_sha256,receipt_sha256,receipt_path,created_at) VALUES(?,?,?,?,?,?,?,?)`, v.ReviewID, v.Decision, v.Operator, v.Reason, v.OriginalSHA256, v.ReceiptSHA256, v.ReceiptPath, now); err != nil {
		return err
	}
	res, err := tx.Exec(`UPDATE source_reviews SET disposition=?,resolved_at=? WHERE id=? AND payload_sha256=? AND disposition=?`, SourceReviewClosed, now, v.ReviewID, v.OriginalSHA256, SourceReviewOpen)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("source review changed or is already closed")
	}
	if _, err := tx.Exec(`INSERT INTO processing_history(source_id,input_key,attempt_id,stage,outcome,created_at) SELECT source_id,input_key,?,'source_review','operator_closed',? FROM source_reviews WHERE id=?`, v.ReceiptSHA256, now, v.ReviewID); err != nil {
		return err
	}
	return tx.Commit()
}

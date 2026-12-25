package storage

import (
	"fmt"
	"time"
)

// MergeReviewHold identifies the durable evidence and one completed review.
// AttemptID retains the assessment identity across restarts. InputKey records
// delivery attribution; its timestamp may change without a new assessment.
type MergeReviewHold struct {
	SourceID, Source, Title string
	RawOutput, Reason       string
	InputKey, AttemptID     string
}

// EnsureMergeReviewHold repairs review visibility without duplicate history.
// Quarantine and history commit together; the caller retains its checkpoint
// until this succeeds and can retry without repeating a model assessment.
func (d *DB) EnsureMergeReviewHold(hold MergeReviewHold) (bool, error) {
	return d.ensureEditorialHold(hold, "merge_editorial", "")
}

// EnsureSourceReviewHold updates the visible evidence for a new source
// revision and can repair an interrupted checkpoint-to-review handoff.
func (d *DB) EnsureSourceReviewHold(hold MergeReviewHold, expectedCheckpoint string) (bool, error) {
	if expectedCheckpoint == "" {
		return false, fmt.Errorf("source review requires the current checkpoint")
	}
	return d.ensureEditorialHold(hold, "source_editorial", expectedCheckpoint)
}

func (d *DB) ensureEditorialHold(hold MergeReviewHold, stage, expectedCheckpoint string) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if expectedCheckpoint != "" {
		var current int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM processing_checkpoints WHERE source_id=? AND input_key=? AND payload=?`, hold.SourceID, hold.InputKey, expectedCheckpoint).Scan(&current); err != nil {
			return false, err
		}
		if current != 1 {
			return false, fmt.Errorf("source review checkpoint changed")
		}
	}
	now := time.Now().UTC()
	result, err := tx.Exec(`INSERT INTO processing_history(source_id,input_key,attempt_id,stage,outcome,created_at)
		SELECT ?,?,?,?,'held',? WHERE NOT EXISTS (
			SELECT 1 FROM processing_history WHERE source_id=? AND attempt_id=? AND stage=? AND outcome='held'
		)`, hold.SourceID, hold.InputKey, hold.AttemptID, stage, now.Format(time.RFC3339Nano), hold.SourceID, hold.AttemptID, stage)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	// A distinct assessment replaces the operator-visible evidence. A repeated
	// assessment only repairs a missing row, so it cannot overwrite a later hold.
	if _, err := tx.Exec(`INSERT INTO pipeline_quarantine
		(source_id,source,title,raw_output,error_message,created_at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(source_id) DO UPDATE SET
			source=excluded.source,title=excluded.title,raw_output=excluded.raw_output,
			error_message=excluded.error_message,created_at=excluded.created_at
		WHERE ?`, hold.SourceID, hold.Source, hold.Title, hold.RawOutput, hold.Reason, now, n != 0 || expectedCheckpoint != ""); err != nil {
		return false, err
	}
	// The item waits for a person now, also if the pipeline had given it up.
	if _, err := tx.Exec(`UPDATE pipeline_quarantine SET given_up_build='' WHERE source_id=?`, hold.SourceID); err != nil {
		return false, err
	}
	if err := keepQuarantinedItem(tx, hold.SourceID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n != 0, nil
}

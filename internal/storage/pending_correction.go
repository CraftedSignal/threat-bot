package storage

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
)

// The token binds every authoritative selected-row value in its SQLite
// representation, including NULL, raw source IDs and exact YAML. Correlation is
// a derived cache and is intentionally excluded. This is state CAS, not an ABA
// counter; all other database writers must be quiesced for pending maintenance.
const pendingCorrectionSnapshotSQL = `SELECT json_array(id,status,score,source,source_ids,brief_yaml,reject_reason,validation_notes,created_at,reviewed_at,lastmod,update_count,update_log,last_l3_dispatch) FROM drafts WHERE id = ?`

func pendingCorrectionSnapshot(tx *sql.Tx, id string) (string, error) {
	var raw string
	if err := tx.QueryRow(pendingCorrectionSnapshotSQL, id).Scan(&raw); err != nil {
		return "", fmt.Errorf("reading pending correction snapshot: %w", err)
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), nil
}

func checkPendingCorrection(tx *sql.Tx, id, briefID, expectedSnapshot string) error {
	var status string
	if err := tx.QueryRow(`SELECT status FROM drafts WHERE id=?`, id).Scan(&status); err != nil {
		return fmt.Errorf("reading pending draft: %w", err)
	}
	if status != StatusPending {
		return fmt.Errorf("draft %q must be pending; current status is %s", id, status)
	}
	if expectedSnapshot != "" {
		actual, err := pendingCorrectionSnapshot(tx, id)
		if err != nil {
			return err
		}
		if actual != expectedSnapshot {
			return fmt.Errorf("pending draft snapshot changed since preview; re-preview required: %w", ErrDraftChanged)
		}
	}
	active, _, err := draftCandidateOwnership(tx, id)
	if err != nil {
		return err
	}
	if active {
		return fmt.Errorf("pending correction refused: active ordinary candidate owns selected draft")
	}
	checks := []struct {
		query, message string
		args           []any
	}{
		{`SELECT EXISTS(SELECT 1 FROM publication_intents WHERE draft_id=?)`, "selected draft has a publication intent", []any{id}},
		{`SELECT EXISTS(SELECT 1 FROM publish_outbox WHERE brief_id IN (?,?))`, "selected brief has an outbox payload, completion receipt or retirement", []any{briefID, OutboxRetirementPrefix + briefID}},
		{`SELECT EXISTS(SELECT 1 FROM publication_attempts WHERE namespace='feed' AND state NOT IN ('complete','aborted'))`, "unresolved feed publication attempt", nil},
	}
	for _, check := range checks {
		var blocked bool
		if err := tx.QueryRow(check.query, check.args...).Scan(&blocked); err != nil {
			return fmt.Errorf("checking pending publication boundary: %w", err)
		}
		if blocked {
			return fmt.Errorf("pending correction refused: %s", check.message)
		}
	}
	return nil
}

// PendingCorrectionDraft reads a coherent selected-row preview and checks local
// publication fences. briefID is taken from the selected YAML; the caller must
// recheck it against the returned YAML before presenting/using this snapshot.
// The publication lock is brief local exclusion, not a fence for all producers.
func (d *DB) PendingCorrectionDraft(id, briefID string) (*Draft, string, error) {
	release, err := d.LockPublication()
	if err != nil {
		return nil, "", err
	}
	defer release()
	tx, err := d.db.Begin()
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tx.Rollback() }()
	if err := checkPendingCorrection(tx, id, briefID, ""); err != nil {
		return nil, "", err
	}
	draft, err := getDraft(tx, id)
	if err != nil {
		return nil, "", err
	}
	snapshot, err := pendingCorrectionSnapshot(tx, id)
	if err != nil {
		return nil, "", err
	}
	return draft, snapshot, tx.Commit()
}

// PendingEditorialCorrection edits candidate bytes only. No caller-supplied
// status or merge metadata can cross this fixed pending-only entrypoint.
type PendingEditorialCorrection struct {
	DraftID, BriefID, PreviousYAML, RevisedYAML string
	ExpectedSnapshotSHA256                      string
	Operator, Reason, BackupPath                string
}

// ApplyPendingEditorialCorrection requires offline/quiesced writers. Snapshot,
// publication fences, exact YAML/status CAS, cache invalidation and append-only
// audit share one SQLite transaction. It does not publish or resolve ReviewHold.
func (d *DB) ApplyPendingEditorialCorrection(c PendingEditorialCorrection) error {
	if c.ExpectedSnapshotSHA256 == "" || c.PreviousYAML == c.RevisedYAML {
		return fmt.Errorf("pending correction requires a reviewed snapshot and changed YAML")
	}
	release, err := d.LockPublication()
	if err != nil {
		return err
	}
	defer release()
	return d.applyEditorialCorrection(EditorialCorrection{
		DraftID: c.DraftID, BriefID: c.BriefID, PreviousYAML: c.PreviousYAML,
		RevisedYAML: c.RevisedYAML, Operator: c.Operator, Reason: c.Reason, BackupPath: c.BackupPath,
	}, StatusPending, c.ExpectedSnapshotSHA256)
}

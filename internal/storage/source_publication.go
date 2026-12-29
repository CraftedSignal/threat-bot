package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// UpdateDraftYAMLWithPublication commits a source-derived snapshot and its
// publication intent together. Existing draft-completion receipts survive
// later metadata updates to the same still-pending publication.
func (d *DB) UpdateDraftYAMLWithPublication(id, briefYAML string, publish, complete bool) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.Exec("UPDATE drafts SET brief_yaml=?, correlation=NULL WHERE id=?", briefYAML, id)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return fmt.Errorf("draft %q not found", id)
	}
	if publish {
		if err := insertPublicationIntent(tx, id, briefYAML, "", complete); err != nil {
			return err
		}
		if err := d.captureEditorialNotice(tx, id, briefYAML); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RetargetPublicationIntent aims the queued first publication of a pending
// draft at its current content, after an update that queues nothing itself
// replaced the queued snapshot. It reports false when the intent or the draft
// moved on, and then writes nothing.
func (d *DB) RetargetPublicationIntent(id, queued, current string) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.Exec(`UPDATE publication_intents SET brief_yaml=? WHERE draft_id=? AND brief_yaml=? AND complete_draft=1
		AND EXISTS (SELECT 1 FROM drafts WHERE id=? AND status=? AND brief_yaml=?)`, current, id, queued, id, StatusPending, current)
	if err != nil {
		return false, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	if err := d.captureEditorialNotice(tx, id, current); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// HoldPublicationIntent removes only the exact failed queue snapshot and keeps
// its evidence visible to editorial review. Unrelated publications can proceed.
func (d *DB) HoldPublicationIntent(id, payload, reason string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = manualIntentGuard(tx, id); err != nil {
		return err
	}
	var source, title string
	err = tx.QueryRow(`SELECT d.source,d.id FROM drafts d JOIN publication_intents p ON p.draft_id=d.id WHERE d.id=? AND d.brief_yaml=? AND p.brief_yaml=?`, id, payload, payload).Scan(&source, &title)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	// No item copy is kept: this record is keyed by a draft, not a source item.
	if _, err = tx.Exec(`INSERT INTO pipeline_quarantine(source_id,source,title,raw_output,error_message,created_at) VALUES(?,?,?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET raw_output=excluded.raw_output,error_message=excluded.error_message,created_at=excluded.created_at`, "publication:"+id, source, title, payload, "publication requires editorial review: "+reason, time.Now().UTC()); err != nil {
		return err
	}
	notes, _ := json.Marshal([]string{EditorialHoldNotePrefix + reason})
	if _, err = tx.Exec("UPDATE drafts SET status=?,validation_notes=? WHERE id=? AND brief_yaml=?", StatusPending, string(notes), id, payload); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM publication_intents WHERE draft_id=? AND brief_yaml=?", id, payload); err != nil {
		return err
	}
	return tx.Commit()
}

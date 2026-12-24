package storage

import (
	"iter"
	"time"
)

// A validation note with EditorialHoldNotePrefix holds a draft for editorial
// review. EditorialHoldClearedPrefix replaces it when the checks no longer
// raise the finding, so the history stays in the notes.
const (
	EditorialHoldNotePrefix    = "editorial review: "
	EditorialHoldClearedPrefix = "editorial review cleared: "
)

// HeldDraftsSince yields the pending drafts created at or after since that
// carry an editorial hold and were never decided, oldest first. A draft an
// operator has corrected is left out: its approval stays a separately
// reviewed step. So is a draft that was approved before and went back to
// pending: it is a held update of a published brief, not a first publication.
func (d *DB) HeldDraftsSince(since time.Time) iter.Seq2[*Draft, error] {
	return d.draftRows(
		`SELECT id, status, score, source, source_ids, brief_yaml, reject_reason, validation_notes, created_at, reviewed_at, lastmod, update_count, update_log, last_l3_dispatch
		 FROM drafts WHERE status = ? AND reviewed_at IS NULL AND created_at >= ? AND instr(COALESCE(validation_notes, ''), ?) > 0
		 AND NOT EXISTS (SELECT 1 FROM draft_editorial_corrections c WHERE c.draft_id = drafts.id AND c.draft_status = ?)
		 ORDER BY created_at, id`,
		StatusPending, since, `"`+EditorialHoldNotePrefix, StatusPending,
	)
}

// ReleaseHeldDraft replaces the notes of the exact held draft and queues it
// for publication, in one transaction. It reports false and writes nothing
// when the draft changed, was decided or was released since it was read.
func (d *DB) ReleaseHeldDraft(draft *Draft, notes string) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.Exec(`UPDATE drafts SET validation_notes = ? WHERE id = ? AND status = ? AND reviewed_at IS NULL AND brief_yaml = ? AND COALESCE(validation_notes, '') = ?`,
		notes, draft.ID, StatusPending, draft.BriefYAML, draft.ValidationNotes)
	if err != nil {
		return false, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	// A draft that came from a social discovery keeps its claim, so the
	// publication completes that claim as an unheld draft does.
	var claim string
	if err := tx.QueryRow(`SELECT COALESCE(MAX(claim_key), '') FROM content_index WHERE draft_id = ?`, draft.ID).Scan(&claim); err != nil {
		return false, err
	}
	if err := insertPublicationIntent(tx, draft.ID, draft.BriefYAML, claim, true); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

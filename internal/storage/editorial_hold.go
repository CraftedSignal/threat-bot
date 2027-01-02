package storage

import (
	"database/sql"
	"errors"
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

// heldDraftUnchangedSQL matches the exact held draft that was read: pending,
// never decided, with the brief and the notes it was read with.
const heldDraftUnchangedSQL = `id = ? AND status = ? AND reviewed_at IS NULL AND brief_yaml = ? AND COALESCE(validation_notes, '') = ?`

// ReviseHeldDraft replaces the brief and the notes of the exact held draft
// and queues nothing: the draft stays held until the release of cleared holds
// reads it. It reports false and writes nothing when the draft changed, was
// decided or was released since it was read.
func (d *DB) ReviseHeldDraft(draft *Draft, briefYAML, notes string) (bool, error) {
	result, err := d.db.Exec(`UPDATE drafts SET brief_yaml = ?, correlation = NULL, validation_notes = ? WHERE `+heldDraftUnchangedSQL,
		briefYAML, notes, draft.ID, StatusPending, draft.BriefYAML, draft.ValidationNotes)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// untouchedDraftSQL matches a draft that only the pipeline run that wrote it
// has worked on: no other source updated it, no operator corrected it, no
// correction of it is under way and its publication is not queued.
const untouchedDraftSQL = `COALESCE(update_count, 0) = 0
	 AND NOT EXISTS (SELECT 1 FROM draft_editorial_corrections c WHERE c.draft_id = drafts.id)
	 AND NOT EXISTS (SELECT 1 FROM held_corrections h WHERE h.draft_id = drafts.id AND h.state IN ('ready','running','waiting','retry','review'))
	 AND NOT EXISTS (SELECT 1 FROM publication_intents i WHERE i.draft_id = drafts.id)`

// UntouchedHeldDraftsSince yields the drafts of HeldDraftsSince that
// DiscardHeldDraft accepts.
func (d *DB) UntouchedHeldDraftsSince(since time.Time) iter.Seq2[*Draft, error] {
	return d.draftRows(
		`SELECT id, status, score, source, source_ids, brief_yaml, reject_reason, validation_notes, created_at, reviewed_at, lastmod, update_count, update_log, last_l3_dispatch
		 FROM drafts WHERE status = ? AND reviewed_at IS NULL AND created_at >= ? AND instr(COALESCE(validation_notes, ''), ?) > 0
		 AND `+untouchedDraftSQL+` ORDER BY created_at, id`,
		StatusPending, since, `"`+EditorialHoldNotePrefix,
	)
}

// DiscardHeldDraft rejects the exact held draft that was read. It reports false
// and writes nothing when the draft changed, was decided or was released since,
// or when anything but its own run has worked on it.
func (d *DB) DiscardHeldDraft(draft *Draft, reason string) (bool, error) {
	result, err := d.db.Exec(`UPDATE drafts SET status = ?, reject_reason = ?, reviewed_at = ? WHERE `+heldDraftUnchangedSQL+` AND `+untouchedDraftSQL,
		StatusRejected, reason, time.Now().UTC(), draft.ID, StatusPending, draft.BriefYAML, draft.ValidationNotes)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// ReleaseHeldDraft replaces the notes of the exact held draft and queues its
// first publication with the subscriber notice, in one transaction. It reports
// false and writes nothing when the draft changed, was decided or was released
// since it was read.
func (d *DB) ReleaseHeldDraft(draft *Draft, notes string) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.Exec(`UPDATE drafts SET validation_notes = ? WHERE `+heldDraftUnchangedSQL,
		notes, draft.ID, StatusPending, draft.BriefYAML, draft.ValidationNotes)
	if err != nil {
		return false, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	// The publication completes the claim the draft was created for, as that
	// of an unheld draft does: the first claim in its index rows. A claim a
	// source merged later brought comes after it.
	var claim string
	err = tx.QueryRow(`SELECT claim_key FROM content_index WHERE draft_id = ? AND COALESCE(claim_key, '') <> '' ORDER BY id LIMIT 1`, draft.ID).Scan(&claim)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err := insertPublicationIntent(tx, draft.ID, draft.BriefYAML, claim, true); err != nil {
		return false, err
	}
	if err := d.captureEditorialNotice(tx, draft.ID, draft.BriefYAML); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

package storage

import (
	"database/sql"
	"errors"
	"fmt"
)

// DraftStatus returns a draft's status, and whether the draft exists. A
// missing draft is not an error; any other failure is.
func (d *DB) DraftStatus(id string) (status string, found bool, err error) {
	err = d.db.QueryRow("SELECT status FROM drafts WHERE id = ?", id).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return status, true, nil
}

// ImportOperatorDraft stores an operator-imported draft and its duplicate
// detection rows in one transaction: either all of them exist afterwards or
// none do. Every row must belong to the draft.
func (d *DB) ImportOperatorDraft(draft *Draft, entries []ContentIndexEntry) error {
	if draft == nil || draft.ID == "" {
		return fmt.Errorf("importing a draft requires a draft with an ID")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := insertDraft(tx, draft); err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.DraftID != draft.ID {
			return fmt.Errorf("content index row for %q does not belong to draft %q", entry.CVEID, draft.ID)
		}
		if err := insertContentIndex(tx, &entry); err != nil {
			return err
		}
	}
	return tx.Commit()
}

package storage

import (
	"database/sql"
	"time"
)

// migrateHuntLeadRetries creates the record of the build that last asked a
// model again for the hunt lead of a held draft.
func migrateHuntLeadRetries(db *sql.DB) error {
	_, err := db.Exec(`
 CREATE TABLE IF NOT EXISTS hunt_lead_retries (draft_id TEXT PRIMARY KEY, build TEXT NOT NULL, asked_at DATETIME NOT NULL);
 CREATE INDEX IF NOT EXISTS idx_hunt_lead_retries_asked_at ON hunt_lead_retries(asked_at);`)
	return err
}

// HuntLeadRetriedBy reports whether build already asked again for the hunt
// lead of the held draft.
func (d *DB) HuntLeadRetriedBy(draftID, build string) (bool, error) {
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM hunt_lead_retries WHERE draft_id = ? AND build = ?`, draftID, build).Scan(&n)
	return n > 0, err
}

// RecordHuntLeadRetry records that build asked again for the hunt lead of the
// held draft, in place of the record of an earlier build. Records last
// written before keepSince are removed: their drafts are older than the
// drafts the pipeline still asks for.
func (d *DB) RecordHuntLeadRetry(draftID, build string, at, keepSince time.Time) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM hunt_lead_retries WHERE asked_at < ?`, keepSince.UTC()); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO hunt_lead_retries (draft_id, build, asked_at) VALUES (?, ?, ?)
		ON CONFLICT(draft_id) DO UPDATE SET build = excluded.build, asked_at = excluded.asked_at`, draftID, build, at.UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

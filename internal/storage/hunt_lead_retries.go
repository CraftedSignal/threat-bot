package storage

import (
	"database/sql"
	"time"
)

// migrateHuntLeadRetries creates the record of the build that last asked the
// model again for the hunt lead of a held draft. The first release of the
// table recorded a request only when it was answered and had no count of the
// unanswered ones: the count is added to it, and its records read as answered.
func migrateHuntLeadRetries(db *sql.DB) error {
	if _, err := db.Exec(`
 CREATE TABLE IF NOT EXISTS hunt_lead_retries (draft_id TEXT PRIMARY KEY, build TEXT NOT NULL, asked_at DATETIME NOT NULL);
 CREATE INDEX IF NOT EXISTS idx_hunt_lead_retries_asked_at ON hunt_lead_retries(asked_at);`); err != nil {
		return err
	}
	var counted int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('hunt_lead_retries') WHERE name='unanswered'`).Scan(&counted); err != nil || counted > 0 {
		return err
	}
	_, err := db.Exec(`ALTER TABLE hunt_lead_retries ADD COLUMN unanswered INTEGER NOT NULL DEFAULT 0`)
	return err
}

// HuntLeadRetry is what a build recorded about asking again for the hunt lead
// of one held draft.
type HuntLeadRetry struct {
	AskedAt    time.Time // its last request
	Unanswered int       // its requests in a row that got no answer; 0 once one was answered
}

// HuntLeadRetries returns, by draft, what build recorded about asking again
// for the hunt leads of held drafts. A draft that build did not ask about, or
// that a later build asked about since, has no entry.
func (d *DB) HuntLeadRetries(build string) (map[string]HuntLeadRetry, error) {
	rows, err := d.db.Query(`SELECT draft_id, asked_at, unanswered FROM hunt_lead_retries WHERE build = ?`, build)
	if err != nil {
		return nil, err
	}
	retries := map[string]HuntLeadRetry{}
	for rows.Next() {
		var draftID string
		var retry HuntLeadRetry
		if err := rows.Scan(&draftID, &retry.AskedAt, &retry.Unanswered); err != nil {
			_ = rows.Close()
			return nil, err
		}
		retries[draftID] = retry
	}
	err = rows.Err()
	_ = rows.Close()
	return retries, err
}

// RecordHuntLeadRetry records a request of build for the hunt lead of the held
// draft, in place of the record of an earlier build. A request that was not
// answered is counted with the unanswered requests of the same build before
// it; an answered one ends that count. Records last written before keepSince
// are removed: their drafts are older than the drafts the pipeline still asks
// for.
func (d *DB) RecordHuntLeadRetry(draftID, build string, answered bool, at, keepSince time.Time) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM hunt_lead_retries WHERE asked_at < ?`, keepSince.UTC()); err != nil {
		return err
	}
	unanswered := 1
	if answered {
		unanswered = 0
	}
	// The columns on the right are those of the record as it was.
	if _, err := tx.Exec(`INSERT INTO hunt_lead_retries (draft_id, build, asked_at, unanswered) VALUES (?, ?, ?, ?)
		ON CONFLICT(draft_id) DO UPDATE SET
			unanswered = CASE WHEN excluded.unanswered = 0 THEN 0 WHEN build = excluded.build THEN unanswered + 1 ELSE 1 END,
			build = excluded.build, asked_at = excluded.asked_at`, draftID, build, at.UTC(), unanswered); err != nil {
		return err
	}
	return tx.Commit()
}

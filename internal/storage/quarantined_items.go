package storage

import (
	"database/sql"
	"fmt"
	"time"
)

// quarantinedItemRetention is how long the copy of a quarantined item is kept.
// A replay follows a fix within days, and a draft that is a week old is no
// longer released as news either.
const quarantinedItemRetention = 7 * 24 * time.Hour

func migrateQuarantinedItems(db *sql.DB) error {
	_, err := db.Exec(`
 CREATE TABLE IF NOT EXISTS quarantined_items (source_id TEXT PRIMARY KEY, item_json TEXT NOT NULL, stored_at DATETIME NOT NULL);
 CREATE INDEX IF NOT EXISTS idx_quarantined_items_stored_at ON quarantined_items(stored_at);`)
	return err
}

// KeepQuarantinedItem keeps the source item the pipeline stopped on, as the
// pipeline last read it, and removes the copies that have outlived their
// retention. A feed lists an entry for a day or two: without the copy, a
// replay that is asked for after a fix finds nothing to replay. An empty item
// keeps nothing and leaves an earlier copy in place.
func (d *DB) KeepQuarantinedItem(sourceID, itemJSON string) error {
	now := time.Now().UTC()
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM quarantined_items WHERE stored_at < ?`, now.Add(-quarantinedItemRetention)); err != nil {
		return fmt.Errorf("removing expired quarantined items: %w", err)
	}
	if itemJSON != "" {
		if _, err := tx.Exec(
			`INSERT INTO quarantined_items (source_id, item_json, stored_at) VALUES (?, ?, ?)
			 ON CONFLICT(source_id) DO UPDATE SET item_json = excluded.item_json, stored_at = excluded.stored_at`,
			sourceID, itemJSON, now,
		); err != nil {
			return fmt.Errorf("keeping quarantined item: %w", err)
		}
	}
	return tx.Commit()
}

// KeptQuarantinedItem returns the kept copy of a quarantined item.
func (d *DB) KeptQuarantinedItem(sourceID string) (string, bool, error) {
	var itemJSON string
	err := d.db.QueryRow(`SELECT item_json FROM quarantined_items WHERE source_id = ?`, sourceID).Scan(&itemJSON)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("reading quarantined item: %w", err)
	}
	return itemJSON, true, nil
}

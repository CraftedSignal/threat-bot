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
 CREATE TABLE IF NOT EXISTS quarantined_items (source_id TEXT PRIMARY KEY, revision TEXT NOT NULL, item_json TEXT NOT NULL, stored_at DATETIME NOT NULL);
 CREATE INDEX IF NOT EXISTS idx_quarantined_items_stored_at ON quarantined_items(stored_at);`)
	return err
}

// keepQuarantinedItem keeps the item a quarantine record is written for, in
// the caller's transaction, and removes the copies that have outlived their
// retention. The copy is the payload of the item's most recently queued
// revision, which is the item as its source delivered it: the pipeline's own
// copy already carries the fetched article and social context, and a replay
// would add them again. An item with no queued revision gets no copy.
func keepQuarantinedItem(tx *sql.Tx, sourceID string) error {
	now := time.Now().UTC()
	if _, err := tx.Exec(`DELETE FROM quarantined_items WHERE stored_at < ?`, now.Add(-quarantinedItemRetention)); err != nil {
		return fmt.Errorf("removing expired quarantined items: %w", err)
	}
	if _, err := tx.Exec(
		`INSERT INTO quarantined_items (source_id, revision, item_json, stored_at)
		 SELECT source_id, revision, payload, ? FROM ingestion_candidates WHERE source_id = ?
		 ORDER BY julianday(queued_at) DESC, rowid DESC LIMIT 1
		 ON CONFLICT(source_id) DO UPDATE SET revision = excluded.revision, item_json = excluded.item_json, stored_at = excluded.stored_at`,
		now, sourceID,
	); err != nil {
		return fmt.Errorf("keeping quarantined item: %w", err)
	}
	return nil
}

// KeptQuarantinedItem returns the kept copy of an item that is quarantined, or
// whose replay has not been processed yet, unless the copy has outlived its
// retention and only awaits removal. A queued replay deletes the quarantine
// record and the seen state of its item, and processing marks the item seen
// again: from then on the item may be published, and its copy is not returned
// unless the item is quarantined once more. A replay the service dropped
// unprocessed leaves the copy on offer.
func (d *DB) KeptQuarantinedItem(sourceID string) (string, bool, error) {
	var itemJSON string
	err := d.db.QueryRow(
		`SELECT item_json FROM quarantined_items q WHERE source_id = ? AND stored_at >= ?
		 AND (EXISTS (SELECT 1 FROM pipeline_quarantine p WHERE p.source_id = q.source_id)
		      OR NOT EXISTS (SELECT 1 FROM seen_items s WHERE s.source_id = q.source_id))`,
		sourceID, time.Now().UTC().Add(-quarantinedItemRetention),
	).Scan(&itemJSON)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("reading quarantined item: %w", err)
	}
	return itemJSON, true, nil
}

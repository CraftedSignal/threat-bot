package storage

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
)

// GroundingAttemptToken identifies an existing reservation without changing it.
// The update timestamp distinguishes a cleared/reinserted count from the round
// retained in a candidate checkpoint. An absent or different count has no token.
func (d *DB) GroundingAttemptToken(sourceID string, attempts int) (string, error) {
	var updated string
	err := d.db.QueryRow(`SELECT CAST(updated_at AS TEXT) FROM grounding_attempts WHERE source_id = ? AND attempts = ?`, sourceID, attempts).Scan(&updated)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading grounding reservation: %w", err)
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d\x00%s", sourceID, attempts, updated)))), nil
}

package storage

import (
	"database/sql"
	"fmt"
	"time"

	"gopkg.in/yaml.v3"
)

// ShelvedItem is a source item whose report ended without being published.
// Build is the build that gave it up, if one did.
type ShelvedItem struct {
	SourceID, Source, Build string
	Since                   time.Time
}

// GivenUpItemsSince returns the items a build gave up at or after since.
func (d *DB) GivenUpItemsSince(since time.Time) ([]ShelvedItem, error) {
	var items []ShelvedItem
	err := d.streamRows(`SELECT source_id, source, given_up_build, created_at FROM pipeline_quarantine WHERE given_up_build <> '' AND created_at >= ?`,
		[]any{since.UTC()}, func(rows *sql.Rows) error {
			var item ShelvedItem
			if err := rows.Scan(&item.SourceID, &item.Source, &item.Build, &item.Since); err != nil {
				return err
			}
			items = append(items, item)
			return nil
		})
	return items, err
}

// UncheckedItemsSince returns the items whose fact check could not be
// completed at or after since, so that they ended as an open case, and that no
// draft was written from.
func (d *DB) UncheckedItemsSince(since time.Time) ([]ShelvedItem, error) {
	var items []ShelvedItem
	err := d.streamRows(`SELECT r.source_id, r.source, MAX(r.created_at) FROM source_reviews r
		 WHERE r.disposition = ? AND r.kind = ? AND julianday(r.created_at) >= julianday(?)
		 AND NOT EXISTS (SELECT 1 FROM content_index c JOIN drafts d ON d.id = c.draft_id WHERE c.source_id = r.source_id AND d.status <> ?)
		 GROUP BY r.source_id, r.source`,
		[]any{SourceReviewOpen, SourceReviewGrounding, since.UTC().Format(time.RFC3339Nano), StatusRejected}, func(rows *sql.Rows) error {
			var item ShelvedItem
			var created string
			if err := rows.Scan(&item.SourceID, &item.Source, &created); err != nil {
				return err
			}
			var err error
			if item.Since, err = time.Parse(time.RFC3339Nano, created); err != nil {
				return err
			}
			items = append(items, item)
			return nil
		})
	return items, err
}

// WasRejectedExcept reports whether a draft that names the source item was
// rejected for another reason than the given one.
func (d *DB) WasRejectedExcept(sourceID, reason string) (bool, error) {
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM content_index c JOIN drafts d ON d.id = c.draft_id
		 WHERE c.source_id = ? AND d.status = ? AND COALESCE(d.reject_reason, '') <> ?`, sourceID, StatusRejected, reason).Scan(&n)
	return n > 0, err
}

// IsInWork reports whether the pipeline has a revision of the source item to
// finish by itself: one it has not reached yet, or one it keeps for a retry. One
// that it holds for a person is not.
func (d *DB) IsInWork(sourceID string) (bool, error) { return isInWork(d.db, sourceID) }

func isInWork(q rowQueryer, sourceID string) (bool, error) {
	unfinished, err := hasUnfinishedRevision(q, sourceID)
	if err != nil || !unfinished {
		return false, err
	}
	var payload string
	err = q.QueryRow(`SELECT payload FROM processing_checkpoints WHERE source_id = ?`, sourceID).Scan(&payload)
	if err == sql.ErrNoRows {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	var saved struct {
		ReviewHold bool
		Item       struct{ Revision string }
	}
	if err := yaml.Unmarshal([]byte(payload), &saved); err != nil {
		return false, fmt.Errorf("decoding the saved state of %s: %w", sourceID, err)
	}
	if !saved.ReviewHold {
		return true, nil
	}
	var later int // revisions than the one held
	err = q.QueryRow(`SELECT COUNT(*) FROM ingestion_candidates c WHERE c.source_id=? AND c.revision<>? AND `+unfinishedRevisionSQL, sourceID, saved.Item.Revision).Scan(&later)
	return later > 0, err
}

// QueueRestart is QueueReplay for an item that nobody asked for. It reports
// false and writes nothing when the pipeline is working on the item: a replay
// would throw its work away.
func (d *DB) QueueRestart(source, sourceID, itemJSON string) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if inWork, err := isInWork(tx, sourceID); err != nil || inWork {
		return false, err
	}
	if err := queueReplay(tx, source, sourceID, itemJSON); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// DropHold deletes the exact saved state that was read and the quarantine
// record of its source item, so that the pipeline takes the item up as new.
func (d *DB) DropHold(cp ProcessingCheckpoint) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	deleted, err := tx.Exec("DELETE FROM processing_checkpoints WHERE source_id = ? AND payload = ?", cp.SourceID, cp.Payload)
	if err != nil {
		return err
	}
	if n, err := deleted.RowsAffected(); err != nil || n != 1 {
		return err
	}
	if _, err := tx.Exec("DELETE FROM pipeline_quarantine WHERE source_id = ?", cp.SourceID); err != nil {
		return err
	}
	return tx.Commit()
}

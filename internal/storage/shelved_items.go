package storage

import (
	"database/sql"
	"time"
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

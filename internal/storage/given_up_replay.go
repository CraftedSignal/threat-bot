package storage

import (
	"database/sql"
	"fmt"
	"time"
)

// replayedMarkPeriod is the period of the digest_state entry that records an
// item's first replay by the service.
const replayedMarkPeriod = "replayed"

// migrateGivenUpBuild adds to the released quarantine table the build that gave
// an item up. It is empty for a record that waits for a person, which is what
// the records of earlier releases read as.
func migrateGivenUpBuild(db *sql.DB) error {
	var present int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('pipeline_quarantine') WHERE name='given_up_build'`).Scan(&present); err != nil || present > 0 {
		return err
	}
	_, err := db.Exec(`ALTER TABLE pipeline_quarantine ADD COLUMN given_up_build TEXT NOT NULL DEFAULT ''`)
	return err
}

// GivenUpReplay is the service's own replay of an item another build gave up.
type GivenUpReplay struct {
	SourceID, Source string
	KeptJSON         string // the kept copy as the caller read it
	ItemJSON         string // what is queued
	Build            string // the running build
	MarkKey          string // digest_state entry set to Now unless it exists: the item's first such replay
	Now              time.Time
}

// ReplayGivenUpItem queues the replay and returns the reason of the record it
// removes. queued is false, and nothing is written, unless all of this holds
// inside one transaction:
//   - the item's quarantine record exists and names a build that gave it up,
//     other than r.Build;
//   - r.Build is not empty;
//   - no queued revision of the item is unfinished, as HasUnfinishedRevision
//     reports it;
//   - no processing checkpoint is saved for the item: it is not saved mid-way
//     or held;
//   - the kept copy exists, is within its retention, and equals r.KeptJSON.
func (d *DB) ReplayGivenUpItem(r GivenUpReplay) (reason string, queued bool, err error) {
	if r.Build == "" {
		return "", false, nil
	}
	tx, err := d.db.Begin()
	if err != nil {
		return "", false, fmt.Errorf("replaying a given-up item: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var givenUpBuild, why string
	err = tx.QueryRow(`SELECT given_up_build, error_message FROM pipeline_quarantine WHERE source_id = ?`, r.SourceID).Scan(&givenUpBuild, &why)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("reading the quarantine record: %w", err)
	}
	if givenUpBuild == "" || givenUpBuild == r.Build {
		return "", false, nil
	}
	if unfinished, err := hasUnfinishedRevision(tx, r.SourceID); err != nil || unfinished {
		return "", false, err
	}
	// A give-up leaves no checkpoint, and the replay would delete one.
	var saved int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM processing_checkpoints WHERE source_id = ?`, r.SourceID).Scan(&saved); err != nil {
		return "", false, fmt.Errorf("reading the checkpoint: %w", err)
	}
	if saved > 0 {
		return "", false, nil
	}
	if kept, ok, err := keptQuarantinedItem(tx, r.SourceID); err != nil || !ok || kept != r.KeptJSON {
		return "", false, err
	}
	if _, err := tx.Exec(
		`INSERT INTO digest_state (digest_type, last_published, period) VALUES (?, ?, ?) ON CONFLICT(digest_type) DO NOTHING`,
		r.MarkKey, r.Now, replayedMarkPeriod,
	); err != nil {
		return "", false, fmt.Errorf("saving the replay mark: %w", err)
	}
	if err := queueReplay(tx, r.Source, r.SourceID, r.ItemJSON); err != nil {
		return "", false, fmt.Errorf("queueing the replay: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", false, fmt.Errorf("replaying a given-up item: %w", err)
	}
	return why, true, nil
}

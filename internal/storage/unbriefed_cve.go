package storage

import (
	"database/sql"
	"fmt"
	"time"
)

// States of an item in EvidenceRow, from least to most actionable.
const (
	EvidenceSeen         = "seen"         // finished without a brief the operator can act on
	EvidenceQueued       = "queued"       // waiting in the ingestion queue
	EvidenceCheckpointed = "checkpointed" // saved mid-way: deferred, retrying or held
	EvidenceQuarantined  = "quarantined"  // held by grounding or review
)

// Bounds of one StreamCVEEvidence read: the window bounds each table by an
// indexed time column and these limits cap a flood of items within it.
const (
	evidenceQueuedLimit     = 5000
	evidenceQuarantineLimit = 5000
	evidenceSeenLimit       = 20000
	// indexedDraftsLimit caps the drafts one CVE can bring back.
	indexedDraftsLimit = 50
)

// EvidenceRow is one stored observation of a source item, handed to the
// caller one at a time. Body is the queued payload (queued, checkpointed) or
// the quarantined candidate; Title is set for quarantined and seen items.
type EvidenceRow struct {
	SourceID, Source, State, Title, Body string
	At                                   time.Time
}

// migrateUnbriefedCVE adds the time indexes that bound StreamCVEEvidence to
// its window instead of the whole history.
func migrateUnbriefedCVE(db *sql.DB) error {
	_, err := db.Exec(`
 CREATE INDEX IF NOT EXISTS ingestion_candidates_queued_at ON ingestion_candidates(queued_at);
 CREATE INDEX IF NOT EXISTS idx_pipeline_quarantine_created_at ON pipeline_quarantine(created_at);
 CREATE INDEX IF NOT EXISTS idx_seen_items_seen_at ON seen_items(seen_at);`)
	return err
}

const (
	// evidenceQueuedSQL lists queued revisions the pipeline has not finished,
	// mirroring NextIngestionCandidates, and whether a checkpoint is saved.
	evidenceQueuedSQL = `SELECT c.source_id,c.source,c.queued_at,c.payload,k.source_id IS NOT NULL
 FROM ingestion_candidates c
 LEFT JOIN processing_checkpoints k ON k.source_id=c.source_id
 WHERE c.queued_at>=? AND NOT EXISTS (SELECT 1 FROM seen_items s JOIN seen_revisions r USING(source_id) WHERE s.source_id=c.source_id AND r.revision=c.revision)
 ORDER BY c.queued_at DESC LIMIT ?`
	// evidenceReplaySQL lists the items an operator queued for replay that are
	// not finished again. A replay clears the item's other rows, so without
	// this the item would be missing until it is fetched again. A finished
	// item keeps its row here until the replay source next polls, so it is
	// left out the way that prune leaves it out. The table is small and has no
	// time index.
	evidenceReplaySQL     = `SELECT source_id,source,queued_at,item_json FROM replay_items WHERE queued_at>=? AND source_id NOT IN (SELECT source_id FROM seen_items) ORDER BY queued_at DESC LIMIT ?`
	evidenceQuarantineSQL = `SELECT source_id,source,created_at,IFNULL(title,''),raw_output FROM pipeline_quarantine WHERE created_at>=? ORDER BY created_at DESC LIMIT ?`
	evidenceSeenSQL       = `SELECT source_id,source,seen_at,IFNULL(title,'') FROM seen_items WHERE seen_at>=? ORDER BY seen_at DESC LIMIT ?`
	indexedDraftsSQL      = `SELECT DISTINCT dr.id,dr.status,dr.created_at,dr.brief_yaml FROM content_index c JOIN drafts dr ON dr.id=c.draft_id WHERE c.cve_id=? AND dr.status<>? ORDER BY dr.status,dr.created_at,dr.id LIMIT ?`
)

// StreamCVEEvidence hands fn every item queued, replayed, quarantined or finished since
// the given time, one row at a time, so no payload outlives its callback. An
// item may arrive once per table it is in. fn must not use the database.
func (d *DB) StreamCVEEvidence(since time.Time, fn func(EvidenceRow) error) error {
	since = since.UTC()
	err := d.streamRows(evidenceQueuedSQL, []any{since.Format(time.RFC3339Nano), evidenceQueuedLimit}, func(rows *sql.Rows) error {
		var r EvidenceRow
		var queuedAt string
		var checkpointed bool
		if err := rows.Scan(&r.SourceID, &r.Source, &queuedAt, &r.Body, &checkpointed); err != nil {
			return err
		}
		at, err := time.Parse(time.RFC3339Nano, queuedAt)
		if err != nil {
			return err
		}
		r.At, r.State = at, EvidenceQueued
		if checkpointed {
			r.State = EvidenceCheckpointed
		}
		return fn(r)
	})
	if err != nil {
		return fmt.Errorf("reading queued items: %w", err)
	}
	err = d.streamRows(evidenceReplaySQL, []any{since, evidenceQueuedLimit}, func(rows *sql.Rows) error {
		r := EvidenceRow{State: EvidenceQueued}
		if err := rows.Scan(&r.SourceID, &r.Source, &r.At, &r.Body); err != nil {
			return err
		}
		return fn(r)
	})
	if err != nil {
		return fmt.Errorf("reading replayed items: %w", err)
	}
	err = d.streamRows(evidenceQuarantineSQL, []any{since, evidenceQuarantineLimit}, func(rows *sql.Rows) error {
		r := EvidenceRow{State: EvidenceQuarantined}
		if err := rows.Scan(&r.SourceID, &r.Source, &r.At, &r.Title, &r.Body); err != nil {
			return err
		}
		return fn(r)
	})
	if err != nil {
		return fmt.Errorf("reading quarantined items: %w", err)
	}
	err = d.streamRows(evidenceSeenSQL, []any{since, evidenceSeenLimit}, func(rows *sql.Rows) error {
		r := EvidenceRow{State: EvidenceSeen}
		if err := rows.Scan(&r.SourceID, &r.Source, &r.At, &r.Title); err != nil {
			return err
		}
		return fn(r)
	})
	if err != nil {
		return fmt.Errorf("reading seen items: %w", err)
	}
	return nil
}

func (d *DB) streamRows(query string, args []any, each func(*sql.Rows) error) error {
	rows, err := d.db.Query(query, args...)
	if err != nil {
		return err
	}
	defer discardClose(rows)
	for rows.Next() {
		if err := each(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// IndexedDraft is a draft the content index ties to a CVE.
type IndexedDraft struct {
	ID, Status, BriefYAML string
	CreatedAt             time.Time
}

// NonRejectedDraftsIndexedForCVE returns the approved and undecided drafts
// the content index ties to the CVE, roundups included, approved ones first
// so the row limit cannot hide the brief that covers it. The caller decides
// whether a draft still lists the CVE.
func (d *DB) NonRejectedDraftsIndexedForCVE(cve string) ([]IndexedDraft, error) {
	var out []IndexedDraft
	err := d.streamRows(indexedDraftsSQL, []any{cve, StatusRejected, indexedDraftsLimit}, func(rows *sql.Rows) error {
		var dr IndexedDraft
		if err := rows.Scan(&dr.ID, &dr.Status, &dr.CreatedAt, &dr.BriefYAML); err != nil {
			return err
		}
		out = append(out, dr)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading drafts for %s: %w", cve, err)
	}
	return out, nil
}

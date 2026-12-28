package storage

import (
	"database/sql"
	"errors"
	"fmt"
)

func migrateSourceReviewAliases(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS source_review_aliases (
 source_id TEXT PRIMARY KEY REFERENCES seen_items(source_id) ON DELETE CASCADE,
 source TEXT NOT NULL, revision TEXT NOT NULL, review_id TEXT NOT NULL REFERENCES source_reviews(id), evidence_key TEXT NOT NULL
 );`)
	return err
}

// SourceReviewReuse captures the current source identity before acquisition.
// The private fields are a CAS token, not another archive or factual verdict.
type SourceReviewReuse struct {
	Review                                      SourceReview
	source, revision, evidence, seenAt, aliasID string
	queued                                      *IngestionCandidate
	queueID                                     int64
	deliveredAt                                 string
}

func sourceReviewReuse(q rowQueryer, sourceID, revision string) (*SourceReviewReuse, error) {
	v := &SourceReviewReuse{}
	err := q.QueryRow(`SELECT s.source,v.revision,e.evidence_key,CAST(s.seen_at AS TEXT) FROM seen_items s JOIN seen_revisions v USING(source_id) JOIN seen_evidence e USING(source_id) WHERE s.source_id=?`, sourceID).Scan(&v.source, &v.revision, &v.evidence, &v.seenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var aliasSource, aliasRevision, aliasEvidence string
	err = q.QueryRow(`SELECT source,revision,review_id,evidence_key FROM source_review_aliases WHERE source_id=?`, sourceID).Scan(&aliasSource, &aliasRevision, &v.aliasID, &aliasEvidence)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		if aliasSource != v.source || aliasRevision != v.revision || aliasEvidence != v.evidence {
			return nil, fmt.Errorf("source review alias identity changed")
		}
		v.Review, err = scanSourceReview(q.QueryRow(`SELECT `+sourceReviewColumns+` FROM source_reviews WHERE id=?`, v.aliasID))
	} else {
		v.Review, err = scanSourceReview(q.QueryRow(`SELECT `+sourceReviewColumns+` FROM source_reviews WHERE source_id=? AND source=? AND revision=? AND evidence_key=? ORDER BY created_at DESC,id DESC LIMIT 1`, sourceID, v.source, v.revision, v.evidence))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	if v.aliasID != "" && !reusableDiscoveryReview(v.Review) {
		return nil, fmt.Errorf("source review alias assessment is ineligible")
	}
	if v.Review.SourceID != sourceID || v.Review.Source != v.source || v.Review.EvidenceKey != v.evidence {
		return nil, fmt.Errorf("source review alias archive changed")
	}
	var c IngestionCandidate
	err = q.QueryRow(`SELECT rowid,source_id,source,revision,payload,delivered_at FROM ingestion_candidates WHERE source_id=? AND revision=?`, sourceID, revision).Scan(&v.queueID, &c.SourceID, &c.Source, &c.Revision, &c.Payload, &v.deliveredAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		if c.Source != v.source {
			return nil, fmt.Errorf("source review delivery identity changed")
		}
		v.queued = &c
	}
	var newer bool
	if err := q.QueryRow(`SELECT EXISTS(SELECT 1 FROM ingestion_candidates c WHERE c.source_id=? AND c.rowid>? AND `+unfinishedRevisionSQL+`)`, sourceID, v.queueID).Scan(&newer); err != nil {
		return nil, err
	}
	if newer {
		return nil, fmt.Errorf("source review delivery superseded")
	}
	return v, nil
}

// CurrentSourceReviewReuse reads one consistent seen/review/delivery snapshot.
// Absence is ordinary new work; a corrupt explicit alias is an error.
func (d *DB) CurrentSourceReviewReuse(sourceID, revision string) (*SourceReviewReuse, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	v, err := sourceReviewReuse(tx, sourceID, revision)
	if err != nil {
		return nil, err
	}
	return v, tx.Commit()
}

func reusableDiscoveryReview(r SourceReview) bool {
	body, err := DecodeSourceReview(r)
	return err == nil && r.Kind == SourceReviewDiscovery &&
		((r.Disposition == SourceReviewNegative && body.Reason == "source_claim_unsupported") ||
			(body.Reason == SourceReviewContextIncomplete && (r.Disposition == SourceReviewOpen || r.Disposition == SourceReviewClosed)))
}

func (d *DB) validateCurrentSourceReviewAliases() error {
	var invalid bool
	err := d.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM source_review_aliases a
 LEFT JOIN seen_items s ON s.source_id=a.source_id LEFT JOIN seen_revisions v ON v.source_id=a.source_id
 LEFT JOIN seen_evidence e ON e.source_id=a.source_id LEFT JOIN source_reviews r ON r.id=a.review_id
 WHERE s.source_id IS NULL OR v.source_id IS NULL OR e.source_id IS NULL OR r.id IS NULL
 OR a.source<>s.source OR a.revision<>v.revision OR a.evidence_key<>e.evidence_key
 OR r.source_id<>a.source_id OR r.source<>a.source OR r.evidence_key<>a.evidence_key
 OR r.kind<>'discovery_claim' OR NOT ((r.disposition='completed_source_negative' AND json_extract(r.payload,'$.reason')='source_claim_unsupported')
 OR (r.disposition IN ('open_technical','operator_closed') AND json_extract(r.payload,'$.reason')='discovery_context_incomplete')))`).Scan(&invalid)
	if err != nil {
		return err
	}
	if invalid {
		return fmt.Errorf("source review alias identity is invalid")
	}
	return nil
}

// CompleteSourceReviewReuse is called only after the pipeline proves identical
// canonical evidence. It binds that proof to the still-current seen identity
// and immutable delivered revision, then completes and aliases atomically.
func (d *DB) CompleteSourceReviewReuse(expected SourceReviewReuse, sourceID, source, title, revision, evidence string) error {
	if !reusableDiscoveryReview(expected.Review) || sourceID != expected.Review.SourceID || source != expected.Review.Source || evidence != expected.Review.EvidenceKey || revision == "" {
		return fmt.Errorf("source review reuse identity is invalid")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	current, err := sourceReviewReuse(tx, sourceID, revision)
	if err != nil {
		return err
	}
	if current == nil || current.source != expected.source || current.revision != expected.revision || current.evidence != expected.evidence || current.seenAt != expected.seenAt || current.aliasID != expected.aliasID || current.Review.ID != expected.Review.ID || current.Review.Payload != expected.Review.Payload || !reusableDiscoveryReview(current.Review) || current.queueID != expected.queueID || current.deliveredAt != expected.deliveredAt {
		return fmt.Errorf("source review current identity changed")
	}
	if (current.queued == nil) != (expected.queued == nil) || (current.queued != nil && *current.queued != *expected.queued) {
		return fmt.Errorf("source review queued revision changed")
	}
	var active int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM processing_checkpoints WHERE source_id=?`, sourceID).Scan(&active); err != nil {
		return err
	}
	if active != 0 {
		return fmt.Errorf("source review reuse has active checkpoint")
	}
	if err := completeSeenRevision(tx, sourceID, source, title, revision, evidence); err != nil {
		return err
	}
	// Canonical query reuse is the original observation, not fresh coverage.
	// Keep its exact prior timestamp after the ordinary completion cleanup.
	if err := setSourceReviewSeenAt(tx, sourceID, current.seenAt); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO source_review_aliases(source_id,source,revision,review_id,evidence_key) VALUES(?,?,?,?,?)`, sourceID, source, revision, current.Review.ID, evidence); err != nil {
		return err
	}
	return tx.Commit()
}

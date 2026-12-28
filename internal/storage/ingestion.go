package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Bound only unresolved ingestion payloads. Reaching this bound rejects the
// entire handoff, leaving the source cursor unchanged for replay after drain.
// This reserves most of the 1 GiB volume for the rest of the database and WAL.
const MaxIngestionQueueBytes = 128 << 20

const maxIngestionDeliveryBytes = 4 << 20

var ErrIngestionBackpressure = errors.New("ingestion queue is full; retaining source cursor")

type IngestionCandidate struct{ SourceID, Source, Revision, Payload string }

// IngestionIdentity identifies one immutable queued observation.
type IngestionIdentity struct {
	SourceID string `json:"source_id"`
	Revision string `json:"revision"`
}

// IngestionPrioritySet keeps exact revision matching shared by delivery and
// admission. Empty identities cannot identify an immutable observation.
func IngestionPrioritySet(identities []IngestionIdentity) map[IngestionIdentity]bool {
	set := make(map[IngestionIdentity]bool, len(identities))
	for _, id := range identities {
		if id.SourceID != "" && id.Revision != "" {
			set[id] = true
		}
	}
	return set
}

const supersededIngestionRevisionSQL = `EXISTS (SELECT 1 FROM ingestion_candidates newer WHERE newer.source_id=c.source_id AND (julianday(newer.queued_at)>julianday(c.queued_at) OR (julianday(newer.queued_at)=julianday(c.queued_at) AND newer.rowid>c.rowid)))`

// CurrentIngestionCandidate returns only the latest unfinished queued revision.
// This shares the delivery owner's supersession and completion predicates.
func (d *DB) CurrentIngestionCandidate(id string) (*IngestionCandidate, error) {
	var c IngestionCandidate
	err := d.db.QueryRow(`SELECT c.source_id,c.source,c.revision,c.payload FROM ingestion_candidates c WHERE c.source_id=? AND NOT `+supersededIngestionRevisionSQL+` AND `+unfinishedRevisionSQL, id).Scan(&c.SourceID, &c.Source, &c.Revision, &c.Payload)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// IngestionCandidateForRevision retrieves the immutable payload that owns an
// already queued revision, including any paid requests derived from it.
func (d *DB) IngestionCandidateForRevision(id, revision string) (*IngestionCandidate, error) {
	var c IngestionCandidate
	err := d.db.QueryRow(`SELECT source_id,source,revision,payload FROM ingestion_candidates WHERE source_id=? AND revision=?`, id, revision).Scan(&c.SourceID, &c.Source, &c.Revision, &c.Payload)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// unfinishedRevisionSQL holds for a queued revision, aliased c, that the
// pipeline has not finished. NextIngestionCandidates removes the others.
const unfinishedRevisionSQL = `NOT EXISTS (SELECT 1 FROM seen_items s JOIN seen_revisions r USING(source_id) WHERE s.source_id=c.source_id AND r.revision=c.revision)`

// HasUnfinishedRevision reports whether a revision of the source item is
// queued that the pipeline has not finished: one it has not reached yet, or
// one it keeps for a retry or for review.
func (d *DB) HasUnfinishedRevision(sourceID string) (bool, error) {
	return hasUnfinishedRevision(d.db, sourceID)
}

// rowQueryer is the database or a transaction on it.
type rowQueryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

func hasUnfinishedRevision(q rowQueryer, sourceID string) (bool, error) {
	var n int
	err := q.QueryRow(`SELECT COUNT(*) FROM ingestion_candidates c WHERE c.source_id=? AND `+unfinishedRevisionSQL, sourceID).Scan(&n)
	return n > 0, err
}

func migrateIngestion(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS ingestion_candidates (
 source_id TEXT NOT NULL, revision TEXT NOT NULL, source TEXT NOT NULL,
 payload TEXT NOT NULL, payload_bytes INTEGER NOT NULL, queued_at TEXT NOT NULL,
 delivered_at TEXT NOT NULL DEFAULT '', PRIMARY KEY(source_id,revision));
 DROP INDEX IF EXISTS ingestion_delivery;
 CREATE INDEX IF NOT EXISTS ingestion_delivery_fair ON ingestion_candidates(COALESCE(NULLIF(delivered_at,''),queued_at),queued_at,source_id,revision);`)
	return err
}

// HasIngestionCandidate keeps replay overlap from consuming the candidate cap.
// Callers check this only after relevance filtering, never per firehose event.
func (d *DB) HasIngestionCandidate(id, revision string) (bool, error) {
	var n int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM ingestion_candidates WHERE source_id=? AND revision=?`, id, revision).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	return d.HasSeenRevision(id, revision)
}

// CommitIngestion atomically stores every selected candidate and the consumed
// stream watermark. A crash, full disk, queue bound or failed checkpoint writes
// neither part. Candidates are immutable and retry insertion is idempotent.
func (d *DB) CommitIngestion(source string, watermark time.Time, candidates []IngestionCandidate) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = queueIngestionCandidates(tx, candidates); err != nil {
		return err
	}
	if !watermark.IsZero() {
		var old scraperLastPoll
		err = tx.QueryRow(`SELECT last_poll FROM scraper_state WHERE source=?`, source).Scan(&old)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		if err == sql.ErrNoRows || watermark.After(time.Time(old)) {
			if _, err = tx.Exec(`INSERT INTO scraper_state(source,last_poll,cursor) VALUES(?,?,?) ON CONFLICT(source) DO UPDATE SET last_poll=excluded.last_poll,cursor=excluded.cursor`, source, watermark.UTC(), fmt.Sprint(watermark.UnixMicro())); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// CommitPolledIngestion queues a polled source's unprocessed items and records
// how far the source was read, in one transaction. The queue keeps each item
// until it is processed or superseded, so the cursor can move past work that is
// still held without losing it. The state is written exactly as
// SaveScraperState writes it; callers keep their cursor from moving backwards.
func (d *DB) CommitPolledIngestion(source string, lastPoll time.Time, cursor string, candidates []IngestionCandidate) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = queueIngestionCandidates(tx, candidates); err != nil {
		return err
	}
	if _, err = tx.Exec(
		`INSERT INTO scraper_state (source, last_poll, cursor) VALUES (?, ?, ?)
		 ON CONFLICT(source) DO UPDATE SET last_poll = excluded.last_poll, cursor = excluded.cursor`,
		source, lastPoll, cursor,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// queueIngestionCandidates inserts candidates not yet queued. Candidates are
// immutable, so a retried insertion is idempotent.
func queueIngestionCandidates(tx *sql.Tx, candidates []IngestionCandidate) error {
	var size int64
	if err := tx.QueryRow(`SELECT COALESCE(SUM(payload_bytes),0) FROM ingestion_candidates`).Scan(&size); err != nil {
		return err
	}
	for _, c := range candidates {
		var exists int
		err := tx.QueryRow(`SELECT 1 FROM ingestion_candidates WHERE source_id=? AND revision=?`, c.SourceID, c.Revision).Scan(&exists)
		if err == nil {
			continue
		}
		if err != sql.ErrNoRows {
			return err
		}
		// Check before writing, so a rejected batch cannot transiently grow
		// the WAL beyond the unresolved payload budget.
		if int64(len(c.Payload)) > int64(MaxIngestionQueueBytes)-size {
			return ErrIngestionBackpressure
		}
		if _, err = tx.Exec(`INSERT INTO ingestion_candidates(source_id,revision,source,payload,payload_bytes,queued_at) VALUES(?,?,?,?,?,?)`, c.SourceID, c.Revision, c.Source, c.Payload, len(c.Payload), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return err
		}
		size += int64(len(c.Payload))
	}
	return nil
}

// rotationSQL serves waiting candidates by their last service time, using
// the enqueue time for candidates that were never delivered.
const rotationSQL = `SELECT source_id,source,revision,payload FROM ingestion_candidates ORDER BY COALESCE(NULLIF(delivered_at,''),queued_at),queued_at,source_id,revision LIMIT ?`

// dueRetrySQL lists candidates whose saved retry time has passed since they
// were last served, oldest due first. A hold saved with the zero retry time
// and a retry already served after it fell due are ordinary waiting work.
const dueRetrySQL = `SELECT c.source_id,c.source,c.revision,c.payload FROM ingestion_candidates c
 JOIN processing_checkpoints k ON k.source_id=c.source_id
 WHERE julianday(k.retry_at)<=julianday(?) AND julianday(k.retry_at)>julianday(COALESCE(NULLIF(c.delivered_at,''),c.queued_at))
 ORDER BY julianday(k.retry_at),c.queued_at,c.source_id,c.revision LIMIT ?`

// First admission remains eligible until processing saves a checkpoint or
// finishes the revision. Dispatch alone is not proof that processing started.
const firstAdmissionSQL = `SELECT c.source_id,c.source,c.revision,c.payload FROM ingestion_candidates c
 WHERE NOT EXISTS (SELECT 1 FROM processing_checkpoints k WHERE k.source_id=c.source_id)
 ORDER BY COALESCE(NULLIF(c.delivered_at,''),c.queued_at),c.queued_at,c.source_id,c.revision LIMIT ?`

// One JSON parameter carries the complete exact identity set, avoiding SQLite
// parameter-count limits. Current revisions and completions are pruned in the
// same transaction before this query; future or malformed deadlines fail closed.
const ingestionPrioritySQL = `WITH priorities AS (SELECT json_extract(value,'$.source_id') source_id,json_extract(value,'$.revision') revision FROM json_each(?) GROUP BY source_id,revision)
 SELECT c.source_id,c.source,c.revision,c.payload FROM priorities p
 JOIN ingestion_candidates c ON c.source_id=p.source_id AND c.revision=p.revision
 LEFT JOIN processing_checkpoints k ON k.source_id=c.source_id
 WHERE k.source_id IS NULL OR julianday(k.retry_at)<=julianday(?)
 ORDER BY COALESCE(NULLIF(c.delivered_at,''),c.queued_at),c.queued_at,c.source_id,c.revision LIMIT ?`

const ingestionReservedShareDivisor = 4

// NextIngestionCandidates rotates bounded delivery by the last service time,
// using enqueue time for candidates that have not yet been delivered. First
// admission reserves a quarter of the count and a soft quarter of the bytes.
// The rotation receives its quarter first and fills unused shares afterward,
// preserving progress for held work. A first-admission payload may exceed its
// soft share when it fits the bytes the due retries and rotation left.
// Limits below four retain the ordinary rotation rather than divide its slot.
//
// A retry whose saved retry time has passed does not wait for that rotation:
// with thousands of held candidates a turn comes round once a day, long after
// a retry saved for minutes or hours. Due retries are served first, in at most
// half of the batch and half of its bytes so that the rotation is never
// starved, and once each: delivery moves a candidate behind its retry time
// until the pipeline saves a later one. A candidate that is deferred without
// a later retry time waits for the rotation, as before.
func (d *DB) NextIngestionCandidates(limit int) ([]IngestionCandidate, error) {
	return d.NextIngestionCandidatesWithPriority(limit, nil)
}

// NextIngestionCandidatesWithPriority lends at most one quarter of the retry
// half to qualified coverage work. The protected rotation and first admission
// quarters, shared byte budget, and original oversized-item escapes stay owned
// by this selector. A nil priority set retains the ordinary selector behavior.
func (d *DB) NextIngestionCandidatesWithPriority(limit int, priorities []IngestionIdentity) ([]IngestionCandidate, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("ingestion delivery limit must be positive")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	// A source has one current state: its most recently observed revision.
	// Older queued observations are superseded. Delivering them after the
	// current one would rebuild the candidate from stale evidence, and held
	// candidates would rebuild on every rotation between their revisions.
	// julianday has millisecond precision; insertion order breaks ties. This
	// runs before completed revisions leave the queue, so completing the
	// current revision cannot resurrect an older one.
	if _, err = tx.Exec(`DELETE FROM ingestion_candidates AS c WHERE ` + supersededIngestionRevisionSQL); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(`DELETE FROM ingestion_candidates WHERE EXISTS (SELECT 1 FROM seen_items s JOIN seen_revisions r USING(source_id) WHERE s.source_id=ingestion_candidates.source_id AND r.revision=ingestion_candidates.revision)`); err != nil {
		return nil, err
	}
	var out []IngestionCandidate
	taken := map[IngestionCandidate]bool{}
	// take appends rows until out holds upTo candidates or the added payloads
	// reach byteBudget. firstByteBudget bounds one candidate permitted to
	// exceed that soft share. The rotation retains its existing single-candidate
	// escape hatch once per delivery.
	take := func(upTo, byteBudget, firstByteBudget int, query string, args ...any) (int, error) {
		if len(out) >= upTo {
			return 0, nil
		}
		rows, err := tx.Query(query, args...)
		if err != nil {
			return 0, err
		}
		added, first := 0, true
		for rows.Next() && len(out) < upTo {
			var c IngestionCandidate
			if err = rows.Scan(&c.SourceID, &c.Source, &c.Revision, &c.Payload); err != nil {
				break
			}
			key := IngestionCandidate{SourceID: c.SourceID, Revision: c.Revision}
			if taken[key] {
				continue
			}
			if added+len(c.Payload) > byteBudget && (!first || len(c.Payload) > firstByteBudget) {
				break
			}
			first = false
			taken[key] = true
			out = append(out, c)
			added += len(c.Payload)
		}
		if err == nil {
			err = rows.Err()
		}
		if closeErr := rows.Close(); err == nil {
			err = closeErr
		}
		return added, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	dueBytes := 0
	if limit >= ingestionReservedShareDivisor && len(priorities) > 0 {
		raw, marshalErr := json.Marshal(priorities)
		if marshalErr != nil {
			return nil, marshalErr
		}
		dueBytes, err = take(limit/ingestionReservedShareDivisor, maxIngestionDeliveryBytes/ingestionReservedShareDivisor, MaxIngestionQueueBytes, ingestionPrioritySQL, string(raw), now, limit/ingestionReservedShareDivisor)
		if err != nil {
			return nil, err
		}
	}
	// Priority and due retries share one half and one first-item escape.
	dueFirstBytes := MaxIngestionQueueBytes
	if len(out) > 0 {
		dueFirstBytes = 0
	}
	if remaining := maxIngestionDeliveryBytes/2 - dueBytes; remaining > 0 {
		added, takeErr := take(limit/2, remaining, dueFirstBytes, dueRetrySQL, now, limit/2+len(out))
		if takeErr != nil {
			return nil, takeErr
		}
		dueBytes += added
	}
	share := limit / ingestionReservedShareDivisor
	shareBytes := maxIngestionDeliveryBytes / ingestionReservedShareDivisor
	beforeRotation := len(out)
	rotationBytes, err := take(len(out)+share, shareBytes, MaxIngestionQueueBytes, rotationSQL, share+len(out))
	if err != nil {
		return nil, err
	}
	rotationDelivered := len(out) > beforeRotation
	remainingBytes := maxIngestionDeliveryBytes - dueBytes - rotationBytes
	if share > 0 && remainingBytes > 0 {
		admissionBytes, err := take(len(out)+share, min(shareBytes, remainingBytes), remainingBytes, firstAdmissionSQL, share+len(out))
		if err != nil {
			return nil, err
		}
		remainingBytes -= admissionBytes
	}
	firstByteBudget := 0
	if !rotationDelivered {
		firstByteBudget = MaxIngestionQueueBytes
	}
	if _, err = take(limit, remainingBytes, firstByteBudget, rotationSQL, limit+len(out)); err != nil {
		return nil, err
	}
	for _, c := range out {
		if _, err = tx.Exec(`UPDATE ingestion_candidates SET delivered_at=? WHERE source_id=? AND revision=?`, time.Now().UTC().Format(time.RFC3339Nano), c.SourceID, c.Revision); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

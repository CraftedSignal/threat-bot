package storage

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

func migrateProcessingState(db *sql.DB) error {
	_, err := db.Exec(`
 CREATE TABLE IF NOT EXISTS llm_batch_jobs (request_key TEXT PRIMARY KEY, job_name TEXT NOT NULL, created_at DATETIME NOT NULL);
 CREATE TABLE IF NOT EXISTS llm_source_batch_work (source_id TEXT NOT NULL, stage TEXT NOT NULL, input_key TEXT NOT NULL, request_key TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(source_id,stage));
 CREATE TABLE IF NOT EXISTS llm_source_batch_identity (stage TEXT NOT NULL, identity_key TEXT NOT NULL, source_id TEXT NOT NULL, PRIMARY KEY(stage,identity_key));
 CREATE TABLE IF NOT EXISTS llm_source_batch_revision (source_id TEXT NOT NULL, stage TEXT NOT NULL, revision TEXT NOT NULL, PRIMARY KEY(source_id,stage));
 CREATE TABLE IF NOT EXISTS grounding_attempt_reservations (source_id TEXT NOT NULL, token TEXT NOT NULL, attempts INTEGER NOT NULL, PRIMARY KEY(source_id,token));
 CREATE TABLE IF NOT EXISTS processing_checkpoints (source_id TEXT PRIMARY KEY, input_key TEXT NOT NULL, payload TEXT NOT NULL, retry_at TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS processing_history (id INTEGER PRIMARY KEY AUTOINCREMENT, source_id TEXT NOT NULL, input_key TEXT NOT NULL, attempt_id TEXT NOT NULL, stage TEXT NOT NULL, outcome TEXT NOT NULL, created_at TEXT NOT NULL);
 CREATE INDEX IF NOT EXISTS processing_history_source ON processing_history(source_id,created_at);
 CREATE TABLE IF NOT EXISTS seen_evidence (source_id TEXT PRIMARY KEY, evidence_key TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS seen_revisions (source_id TEXT PRIMARY KEY, revision TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS publication_intents (draft_id TEXT PRIMARY KEY REFERENCES drafts(id), brief_yaml TEXT NOT NULL, claim_key TEXT NOT NULL DEFAULT '', complete_draft INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
 `)
	return err
}

// ReserveGroundingAttemptOnce charges the durable attempt budget once per
// stable token, including when a process dies immediately after reservation.
func (d *DB) ReserveGroundingAttemptOnce(sourceID, token string, limit int) (int, bool, error) {
	if sourceID == "" || token == "" || limit < 1 {
		return 0, false, fmt.Errorf("grounding attempt requires source, token and positive limit")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.Exec(`INSERT OR IGNORE INTO grounding_attempt_reservations(source_id,token,attempts) VALUES(?,?,0)`, sourceID, token)
	if err != nil {
		return 0, false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, false, err
	}
	var attempts int
	if n == 0 {
		if err := tx.QueryRow(`SELECT attempts FROM grounding_attempt_reservations WHERE source_id=? AND token=?`, sourceID, token).Scan(&attempts); err != nil {
			return 0, false, err
		}
		// A negative count is a completed token; it can never start another
		// factual check even when the rejected budget remains in force.
		if attempts < 0 {
			return -attempts, false, nil
		}
		if attempts == 0 {
			return 0, false, fmt.Errorf("invalid grounding attempt reservation")
		}
		var current int
		if err := tx.QueryRow(`SELECT attempts FROM grounding_attempts WHERE source_id=?`, sourceID).Scan(&current); err == sql.ErrNoRows {
			return attempts, false, nil
		} else if err != nil {
			return 0, false, err
		}
		if current != attempts {
			return attempts, false, nil
		}
		return attempts, true, tx.Commit()
	}
	err = tx.QueryRow(`INSERT INTO grounding_attempts(source_id,attempts,updated_at) VALUES(?,1,?)
		ON CONFLICT(source_id) DO UPDATE SET attempts=attempts+1,updated_at=excluded.updated_at
		WHERE grounding_attempts.attempts < ? RETURNING attempts`, sourceID, time.Now().UTC(), limit).Scan(&attempts)
	if err == sql.ErrNoRows {
		if err := tx.QueryRow(`SELECT attempts FROM grounding_attempts WHERE source_id=?`, sourceID).Scan(&attempts); err != nil {
			return 0, false, err
		}
		return attempts, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if _, err := tx.Exec(`UPDATE grounding_attempt_reservations SET attempts=? WHERE source_id=? AND token=?`, attempts, sourceID, token); err != nil {
		return 0, false, err
	}
	return attempts, true, tx.Commit()
}

// CompleteGroundingAttempt atomically records the next checkpoint and, for an
// accepted verdict, clears the budget. A stale snapshot cannot consume another
// process's pending work or clear its attempts.
func (d *DB) CompleteGroundingAttempt(token string, expected, replacement ProcessingCheckpoint, clearBudget bool) (bool, error) {
	if token == "" || expected.SourceID == "" || expected.SourceID != replacement.SourceID {
		return false, fmt.Errorf("grounding completion requires a token and matching source")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var reserved int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM grounding_attempt_reservations r JOIN grounding_attempts a ON a.source_id=r.source_id AND a.attempts=r.attempts WHERE r.source_id=? AND r.token=? AND r.attempts>0`, expected.SourceID, token).Scan(&reserved); err != nil {
		return false, err
	}
	if reserved != 1 {
		return false, nil
	}
	var outstanding int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM llm_source_batch_work WHERE source_id=? AND stage='grounding'`, expected.SourceID).Scan(&outstanding); err != nil {
		return false, err
	}
	if outstanding > 0 {
		return false, fmt.Errorf("cannot complete an attempt while grounding batch work is outstanding")
	}
	result, err := tx.Exec(`UPDATE processing_checkpoints SET input_key=?,payload=?,retry_at=? WHERE source_id=? AND input_key=? AND payload=? AND retry_at=?`, replacement.InputKey, replacement.Payload, replacement.RetryAt.UTC().Format(time.RFC3339Nano), expected.SourceID, expected.InputKey, expected.Payload, expected.RetryAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return false, err
	}
	if clearBudget {
		if _, err := tx.Exec(`DELETE FROM grounding_attempts WHERE source_id=?`, expected.SourceID); err != nil {
			return false, err
		}
		if _, err := tx.Exec(`DELETE FROM grounding_attempt_reservations WHERE source_id=?`, expected.SourceID); err != nil {
			return false, err
		}
	} else {
		if _, err := tx.Exec(`UPDATE grounding_attempt_reservations SET attempts=-attempts WHERE source_id=? AND token=? AND attempts>0`, expected.SourceID, token); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// SourceBatchWork fences a source and stage while the exact paid request is
// being submitted or recovered. Payload is a private, durable request snapshot.
type SourceBatchWork struct {
	SourceID, Stage, Revision, InputKey, RequestKey, Payload string
}

func (d *DB) GetSourceBatchWork(sourceID, stage string) (*SourceBatchWork, error) {
	work := &SourceBatchWork{SourceID: sourceID, Stage: stage}
	err := d.db.QueryRow(`SELECT w.input_key,w.request_key,w.payload,COALESCE(r.revision,'') FROM llm_source_batch_work w LEFT JOIN llm_source_batch_revision r ON r.source_id=w.source_id AND r.stage=w.stage WHERE w.source_id=? AND w.stage=?`, sourceID, stage).Scan(&work.InputKey, &work.RequestKey, &work.Payload, &work.Revision)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return work, nil
}

// HasSourceBatchIdentity checks whether any supplied incident identity is
// owned by unfinished work. Chunk queries to respect SQLite parameter limits.
func (d *DB) HasSourceBatchIdentity(stage string, identities []string) (bool, error) {
	const maxKeys = 400
	for start := 0; start < len(identities); start += maxKeys {
		chunk := identities[start:min(start+maxKeys, len(identities))]
		args := make([]any, 0, len(chunk)+1)
		args = append(args, stage)
		for _, key := range chunk {
			args = append(args, key)
		}
		query := `SELECT COUNT(*) FROM llm_source_batch_identity WHERE stage=? AND identity_key IN (` + strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",") + `)`
		var count int
		if err := d.db.QueryRow(query, args...).Scan(&count); err != nil {
			return false, err
		}
		if count > 0 {
			return true, nil
		}
	}
	return false, nil
}

// ClaimSourceBatchWork inserts an immutable request only if the source/stage
// has no earlier owner. Changed evidence must first settle the earlier work.
func (d *DB) ClaimSourceBatchWork(work SourceBatchWork) (SourceBatchWork, bool, error) {
	return d.ClaimSourceBatchWorkWithIdentities(work, nil)
}

// ClaimSourceBatchWorkWithIdentities reserves all known incident identities
// with the source in one transaction. Competing sources cannot both buy work
// for the same identity, even in separate chunks or service processes.
func (d *DB) ClaimSourceBatchWorkWithIdentities(work SourceBatchWork, identities []string) (SourceBatchWork, bool, error) {
	if work.SourceID == "" || work.Stage == "" || work.InputKey == "" || work.RequestKey == "" || work.Payload == "" {
		return SourceBatchWork{}, false, fmt.Errorf("source batch work requires a complete identity and snapshot")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return SourceBatchWork{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.Exec(`INSERT OR IGNORE INTO llm_source_batch_work(source_id,stage,input_key,request_key,payload) VALUES(?,?,?,?,?)`, work.SourceID, work.Stage, work.InputKey, work.RequestKey, work.Payload)
	if err != nil {
		return SourceBatchWork{}, false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return SourceBatchWork{}, false, err
	}
	if n == 1 {
		if work.Revision != "" {
			if _, err := tx.Exec(`INSERT INTO llm_source_batch_revision(source_id,stage,revision) VALUES(?,?,?)`, work.SourceID, work.Stage, work.Revision); err != nil {
				return SourceBatchWork{}, false, err
			}
		}
		seen := map[string]bool{}
		for _, identity := range identities {
			if identity == "" {
				return SourceBatchWork{}, false, fmt.Errorf("source batch identity must not be empty")
			}
			if seen[identity] {
				continue
			}
			seen[identity] = true
			claim, err := tx.Exec(`INSERT OR IGNORE INTO llm_source_batch_identity(stage,identity_key,source_id) VALUES(?,?,?)`, work.Stage, identity, work.SourceID)
			if err != nil {
				return SourceBatchWork{}, false, err
			}
			claimed, err := claim.RowsAffected()
			if err != nil || claimed != 1 {
				return SourceBatchWork{}, false, err
			}
		}
	}
	current := SourceBatchWork{SourceID: work.SourceID, Stage: work.Stage}
	if err := tx.QueryRow(`SELECT w.input_key,w.request_key,w.payload,COALESCE(r.revision,'') FROM llm_source_batch_work w LEFT JOIN llm_source_batch_revision r ON r.source_id=w.source_id AND r.stage=w.stage WHERE w.source_id=? AND w.stage=?`, work.SourceID, work.Stage).Scan(&current.InputKey, &current.RequestKey, &current.Payload, &current.Revision); err != nil {
		return SourceBatchWork{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return SourceBatchWork{}, false, err
	}
	return current, n == 1, nil
}

// SourceBatchWorkReady reports whether the exact snapshot has a durable answer
// and no unresolved remote job, without releasing its source or identities.
func (d *DB) SourceBatchWorkReady(work SourceBatchWork) (bool, error) {
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM llm_source_batch_work WHERE source_id=? AND stage=? AND input_key=? AND request_key=? AND payload=?
		AND COALESCE((SELECT revision FROM llm_source_batch_revision WHERE source_id=? AND stage=?),'')=?
		AND EXISTS (SELECT 1 FROM llm_cache WHERE cache_key=?)
		AND NOT EXISTS (SELECT 1 FROM llm_batch_jobs WHERE request_key=?)`, work.SourceID, work.Stage, work.InputKey, work.RequestKey, work.Payload, work.SourceID, work.Stage, work.Revision, work.RequestKey, work.RequestKey).Scan(&n)
	return n == 1, err
}

// ResolveSourceBatchWork releases only the exact snapshot and only after its
// validated answer is durable and no paid job reference remains outstanding.
func (d *DB) ResolveSourceBatchWork(work SourceBatchWork) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.Exec(`DELETE FROM llm_source_batch_work WHERE source_id=? AND stage=? AND input_key=? AND request_key=? AND payload=?
		AND COALESCE((SELECT revision FROM llm_source_batch_revision WHERE source_id=? AND stage=?),'')=?
		AND EXISTS (SELECT 1 FROM llm_cache WHERE cache_key=?)
		AND NOT EXISTS (SELECT 1 FROM llm_batch_jobs WHERE request_key=?)`, work.SourceID, work.Stage, work.InputKey, work.RequestKey, work.Payload, work.SourceID, work.Stage, work.Revision, work.RequestKey, work.RequestKey)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM llm_source_batch_identity WHERE stage=? AND source_id=?`, work.Stage, work.SourceID); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM llm_source_batch_revision WHERE stage=? AND source_id=?`, work.Stage, work.SourceID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// ResolveSeenSourceBatchWork repairs a crash after a source was marked seen
// but before its settled assembly ownership was released.
func (d *DB) ResolveSeenSourceBatchWork() error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	condition := `w.stage='assembly' AND EXISTS (SELECT 1 FROM llm_source_batch_revision r JOIN seen_revisions s ON s.source_id=r.source_id AND s.revision=r.revision WHERE r.source_id=w.source_id AND r.stage=w.stage AND r.revision<>'')
		AND EXISTS (SELECT 1 FROM llm_cache c WHERE c.cache_key=w.request_key)
		AND NOT EXISTS (SELECT 1 FROM llm_batch_jobs j WHERE j.request_key=w.request_key)`
	if _, err := tx.Exec(`DELETE FROM llm_source_batch_identity WHERE EXISTS (SELECT 1 FROM llm_source_batch_work w WHERE w.source_id=llm_source_batch_identity.source_id AND w.stage=llm_source_batch_identity.stage AND ` + condition + `)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM llm_source_batch_work AS w WHERE ` + condition); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM llm_source_batch_revision WHERE NOT EXISTS (SELECT 1 FROM llm_source_batch_work w WHERE w.source_id=llm_source_batch_revision.source_id AND w.stage=llm_source_batch_revision.stage)`); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) GetBatchJob(key string) (string, bool, error) {
	var job string
	err := d.db.QueryRow("SELECT job_name FROM llm_batch_jobs WHERE request_key = ?", key).Scan(&job)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return job, err == nil, err
}
func (d *DB) PutBatchJob(keys []string, job string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, key := range keys {
		if _, err = tx.Exec(`INSERT INTO llm_batch_jobs(request_key,job_name,created_at) VALUES(?,?,?) ON CONFLICT(request_key) DO UPDATE SET job_name=excluded.job_name,created_at=excluded.created_at`, key, job, time.Now().UTC()); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (d *DB) DeleteBatchJob(keys []string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, key := range keys {
		if _, err = tx.Exec("DELETE FROM llm_batch_jobs WHERE request_key = ?", key); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type ProcessingCheckpoint struct {
	SourceID, InputKey, Payload string
	RetryAt                     time.Time
}

// GetProcessingCheckpoint returns the saved work for a source, including the
// stored InputKey. Policy and evidence compatibility are decided by the caller.
func (d *DB) GetProcessingCheckpoint(id string) (*ProcessingCheckpoint, error) {
	cp := &ProcessingCheckpoint{SourceID: id}
	var retry string
	err := d.db.QueryRow("SELECT payload,retry_at,input_key FROM processing_checkpoints WHERE source_id=?", id).Scan(&cp.Payload, &retry, &cp.InputKey)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cp.RetryAt, err = time.Parse(time.RFC3339Nano, retry)
	return cp, err
}
func (d *DB) PutProcessingCheckpoint(cp ProcessingCheckpoint) error {
	_, err := d.db.Exec(`INSERT INTO processing_checkpoints(source_id,input_key,payload,retry_at) VALUES(?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET input_key=excluded.input_key,payload=excluded.payload,retry_at=excluded.retry_at`, cp.SourceID, cp.InputKey, cp.Payload, cp.RetryAt.UTC().Format(time.RFC3339Nano))
	return err
}
func (d *DB) DeleteProcessingCheckpoint(id string) error {
	_, err := d.db.Exec("DELETE FROM processing_checkpoints WHERE source_id=?", id)
	return err
}

// DeleteProcessingCheckpointIfUnchanged removes only the exact snapshot read
// by the caller. A replacement can share the same source and input key.
func (d *DB) DeleteProcessingCheckpointIfUnchanged(cp ProcessingCheckpoint) error {
	_, err := d.db.Exec("DELETE FROM processing_checkpoints WHERE source_id=? AND input_key=? AND payload=? AND retry_at=?", cp.SourceID, cp.InputKey, cp.Payload, cp.RetryAt.UTC().Format(time.RFC3339Nano))
	return err
}
func (d *DB) RecordProcessingEvent(id, key, attempt, stage, outcome string) error {
	_, err := d.db.Exec("INSERT INTO processing_history(source_id,input_key,attempt_id,stage,outcome,created_at) VALUES(?,?,?,?,?,?)", id, key, attempt, stage, outcome, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

// HasSeenRevision bootstraps legacy seen rows without replaying the entire feed.
// Once a baseline is stored, changed evidence is eligible under the same ID.
func (d *DB) HasSeenRevision(id, revision string) (bool, error) {
	if revision == "" {
		return d.HasSeen(id)
	}
	var old sql.NullString
	err := d.db.QueryRow("SELECT r.revision FROM seen_items s LEFT JOIN seen_revisions r USING(source_id) WHERE s.source_id=?", id).Scan(&old)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !old.Valid {
		_, err = d.db.Exec("INSERT INTO seen_revisions(source_id,revision) VALUES(?,?) ON CONFLICT(source_id) DO NOTHING", id, revision)
		return true, err
	}
	return old.String == revision, nil
}

// MarkSeenRevision completes a source revision and removes its saved candidate
// in one transaction. A cleanup failure leaves the revision eligible for retry.
func (d *DB) MarkSeenRevision(id, source, title, revision string, evidenceKeys ...string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := completeSeenRevision(tx, id, source, title, revision, evidenceKeys...); err != nil {
		return err
	}
	return tx.Commit()
}

func completeSeenRevision(tx *sql.Tx, id, source, title, revision string, evidenceKeys ...string) error {
	if _, err := tx.Exec(`INSERT INTO seen_items(source_id,source,title,seen_at) VALUES(?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET source=excluded.source,title=excluded.title,seen_at=excluded.seen_at`, id, source, title, time.Now().UTC()); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO seen_revisions(source_id,revision) VALUES(?,?) ON CONFLICT(source_id) DO UPDATE SET revision=excluded.revision`, id, revision); err != nil {
		return err
	}
	if len(evidenceKeys) > 0 {
		if _, err := tx.Exec(`INSERT INTO seen_evidence(source_id,evidence_key) VALUES(?,?) ON CONFLICT(source_id) DO UPDATE SET evidence_key=excluded.evidence_key`, id, evidenceKeys[0]); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("DELETE FROM processing_checkpoints WHERE source_id=?", id); err != nil {
		return err
	}
	return nil
}

type PublicationIntent struct {
	DraftID, BriefYAML, ClaimKey string
	CompleteDraft                bool
}

func (d *DB) ListPublicationIntents() ([]PublicationIntent, error) {
	rows, err := d.db.Query("SELECT draft_id,brief_yaml,claim_key,complete_draft FROM publication_intents ORDER BY created_at,draft_id")
	if err != nil {
		return nil, err
	}
	defer discardClose(rows)
	var out []PublicationIntent
	for rows.Next() {
		var p PublicationIntent
		if err := rows.Scan(&p.DraftID, &p.BriefYAML, &p.ClaimKey, &p.CompleteDraft); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
func (d *DB) DeletePublicationIntent(id, payload string) error {
	_, err := d.db.Exec("DELETE FROM publication_intents WHERE draft_id=? AND brief_yaml=?", id, payload)
	return err
}
func insertPublicationIntent(tx *sql.Tx, id, payload, claim string, complete bool) error {
	_, err := tx.Exec(`INSERT INTO publication_intents(draft_id,brief_yaml,claim_key,complete_draft,created_at) VALUES(?,?,?,?,?) ON CONFLICT(draft_id) DO UPDATE SET brief_yaml=excluded.brief_yaml,claim_key=CASE WHEN excluded.claim_key<>'' THEN excluded.claim_key ELSE publication_intents.claim_key END,complete_draft=MAX(publication_intents.complete_draft,excluded.complete_draft),created_at=excluded.created_at`, id, payload, claim, complete, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}
func (d *DB) CreateDraftWithPublication(draft *Draft, claim string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = insertDraft(tx, draft); err != nil {
		return err
	}
	if err = insertPublicationIntent(tx, draft.ID, draft.BriefYAML, claim, true); err != nil {
		return err
	}
	return tx.Commit()
}

// ClaimBatchJob prevents overlapping service instances from submitting paid
// work twice. Every key is reserved together, or none are changed.
func (d *DB) ClaimBatchJob(keys []string, intent string) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, key := range keys {
		var n int
		if err := tx.QueryRow("SELECT COUNT(*) FROM llm_batch_jobs WHERE request_key=?", key).Scan(&n); err != nil {
			return false, err
		}
		if n > 0 {
			return false, nil
		}
	}
	for _, key := range keys {
		if _, err := tx.Exec("INSERT INTO llm_batch_jobs(request_key,job_name,created_at) VALUES(?,?,?)", key, intent, time.Now().UTC()); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// ClaimUncachedBatchJob reserves all keys only when neither a paid job nor a
// decoded response exists. The cache and job checks share the write transaction
// so a just-completed job cannot be mistaken for new work during handoff.
func (d *DB) ClaimUncachedBatchJob(keys []string, intent string) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, key := range keys {
		result, err := tx.Exec(`INSERT INTO llm_batch_jobs(request_key,job_name,created_at)
			SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM llm_cache WHERE cache_key=?)
			AND NOT EXISTS (SELECT 1 FROM llm_batch_jobs WHERE request_key=?)`, key, intent, time.Now().UTC(), key, key)
		if err != nil {
			return false, err
		}
		n, err := result.RowsAffected()
		if err != nil || n != 1 {
			return false, err
		}
	}
	return true, tx.Commit()
}

// PruneProcessingArtifacts bounds completed local artifacts. Unresolved remote
// jobs and candidate checkpoints remain recoverable and are never age-pruned.
func (d *DB) PruneProcessingArtifacts(now time.Time) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM llm_cache WHERE created_at < ?
		AND cache_key NOT IN (SELECT request_key FROM llm_source_batch_work)
		AND cache_key NOT IN (SELECT request_key FROM llm_batch_jobs)`, now.Add(-30*24*time.Hour)); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM llm_cache WHERE cache_key IN (
		SELECT cache_key FROM llm_cache WHERE cache_key NOT IN (SELECT request_key FROM llm_source_batch_work)
		AND cache_key NOT IN (SELECT request_key FROM llm_batch_jobs)
		ORDER BY created_at DESC,cache_key LIMIT -1 OFFSET 50000)`); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM processing_history WHERE created_at < ?", now.Add(-90*24*time.Hour).UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) CompareAndSwapBatchJob(keys []string, expected, replacement string) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, key := range keys {
		var current string
		if err := tx.QueryRow("SELECT job_name FROM llm_batch_jobs WHERE request_key=?", key).Scan(&current); err == sql.ErrNoRows {
			return false, nil
		} else if err != nil {
			return false, err
		}
		if current != expected {
			return false, nil
		}
	}
	for _, key := range keys {
		if replacement == "" {
			_, err = tx.Exec("DELETE FROM llm_batch_jobs WHERE request_key=? AND job_name=?", key, expected)
		} else {
			_, err = tx.Exec("UPDATE llm_batch_jobs SET job_name=? WHERE request_key=? AND job_name=?", replacement, key, expected)
		}
		if err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

func (d *DB) SeenEvidenceMatches(id, key string) (bool, error) {
	var n int
	err := d.db.QueryRow("SELECT COUNT(*) FROM seen_items s JOIN seen_evidence e USING(source_id) WHERE s.source_id=? AND e.evidence_key=?", id, key).Scan(&n)
	return n > 0, err
}

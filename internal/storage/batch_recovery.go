package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/batchrecovery"
)

// OpenReadOnly never migrates or changes journal mode. Both SQLite mode=ro and
// query_only are applied to every connection; planning cannot mutate the source.
func OpenReadOnly(path string) (*DB, error) {
	dsn, err := sqliteDSN(path)
	if err != nil {
		return nil, err
	}
	filename, query, _ := strings.Cut(dsn, "?")
	// SQLite honors mode=ro only for a file: URI. A plain filename would still
	// create a missing database before query_only could prevent SQL writes.
	if !strings.HasPrefix(filename, "file:") {
		absolute, err := filepath.Abs(filename)
		if err != nil {
			return nil, err
		}
		filename = (&url.URL{Scheme: "file", Path: absolute}).String()
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return nil, err
	}
	q.Set("mode", "ro")
	q.Set("_txlock", "deferred")
	q.Add("_pragma", "query_only(ON)")
	db, err := sql.Open("sqlite", filename+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &DB{db: db}, nil
}

type recoveryQuery interface{ QueryRow(string, ...any) *sql.Row }

func recoveryCandidate(q recoveryQuery, item batchrecovery.Item) (*IngestionCandidate, error) {
	var c IngestionCandidate
	if err := q.QueryRow("SELECT source_id,source,revision,payload FROM ingestion_candidates WHERE source_id=? AND revision=?", item.SourceID, item.Revision).Scan(&c.SourceID, &c.Source, &c.Revision, &c.Payload); err != nil {
		return nil, fmt.Errorf("retained recovery input unavailable: %w", err)
	}
	if item.PayloadSHA256 != "" && batchrecovery.Digest([]byte(c.Payload)) != item.PayloadSHA256 {
		return nil, fmt.Errorf("retained recovery payload changed")
	}
	var n int
	if err := q.QueryRow("SELECT COUNT(*) FROM ingestion_candidates WHERE source_id=?", item.SourceID).Scan(&n); err != nil {
		return nil, err
	}
	if n != 1 {
		return nil, fmt.Errorf("recovery source has multiple retained revisions")
	}
	var ref string
	if err := q.QueryRow("SELECT job_name FROM llm_batch_jobs WHERE request_key=?", item.RequestKey).Scan(&ref); err != nil {
		return nil, err
	}
	if ref != item.ExpectedReference {
		return nil, fmt.Errorf("recovery reference changed")
	}
	// A conservative hold is preferable to a paid duplicate. Match the exact
	// source lineage and, for NVD, any already accepted outcome for its CVE.
	term := item.SourceID
	if strings.HasPrefix(term, "nvd:CVE-") {
		term = strings.TrimPrefix(term, "nvd:")
	}
	checks := []struct {
		sql  string
		args []any
	}{
		{"SELECT COUNT(*) FROM seen_items s JOIN seen_revisions r USING(source_id) WHERE s.source_id=? AND r.revision=?", []any{item.SourceID, item.Revision}},
		{"SELECT COUNT(*) FROM seen_items s JOIN seen_evidence e USING(source_id) WHERE s.source_id=? AND e.evidence_key=?", []any{item.SourceID, item.EvidenceKey}},
		{"SELECT COUNT(*) FROM llm_cache WHERE cache_key=?", []any{item.RequestKey}},
		{"SELECT COUNT(*) FROM processing_checkpoints WHERE source_id=?", []any{item.SourceID}},
		{"SELECT COUNT(*) FROM content_index WHERE source_id=? OR cve_id=?", []any{item.SourceID, term}},
		{"SELECT COUNT(*) FROM drafts WHERE instr(COALESCE(source_ids,''),?)>0 OR instr(brief_yaml,?)>0", []any{item.SourceID, term}},
		{"SELECT COUNT(*) FROM publication_intents WHERE instr(brief_yaml,?)>0", []any{term}},
		{"SELECT COUNT(*) FROM publish_outbox WHERE instr(brief_yaml,?)>0", []any{term}},
		{"SELECT COUNT(*) FROM replay_items WHERE source_id=?", []any{item.SourceID}},
	}
	for _, check := range checks {
		if err := q.QueryRow(check.sql, check.args...).Scan(&n); err != nil {
			return nil, err
		}
		if n != 0 {
			return nil, fmt.Errorf("recovery source already has cached, checkpointed, queued or accepted work")
		}
	}
	return &c, nil
}

// BatchRecoveryCandidate performs the same no-duplicate checks as execution.
// A blank PayloadSHA256 is allowed only while preparing the plan.
func (d *DB) BatchRecoveryCandidate(item batchrecovery.Item) (*IngestionCandidate, error) {
	return recoveryCandidate(d.db, item)
}

func existingRecovery(q recoveryQuery, p batchrecovery.Plan, sha string) (bool, error) {
	var n int
	if err := q.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='batch_recovery_audit'").Scan(&n); err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	found := 0
	for _, item := range p.Items {
		var oldSHA, ref string
		err := q.QueryRow("SELECT plan_sha256,original_reference FROM batch_recovery_audit WHERE request_key=?", item.RequestKey).Scan(&oldSHA, &ref)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return false, err
		}
		if oldSHA != sha || ref != item.ExpectedReference {
			return false, fmt.Errorf("request already has an audited replacement under a different plan")
		}
		found++
	}
	if found != 0 && found != len(p.Items) {
		return false, fmt.Errorf("incomplete existing recovery scope")
	}
	return found == len(p.Items), nil
}

// ExistingBatchRecovery remains true after normal typed completion deletes the
// live association. Re-executing a plan can never reserve another paid attempt.
func (d *DB) ExistingBatchRecovery(p batchrecovery.Plan, sha string) (bool, error) {
	return existingRecovery(d.db, p, sha)
}

// BatchRetryApproved lets normal typed consumption preserve the operator's
// one-attempt limit if a replacement returns unusable output.
func (d *DB) BatchRetryApproved(key string) (bool, error) {
	var n int
	err := d.db.QueryRow("SELECT COUNT(*) FROM batch_recovery_audit WHERE request_key=?", key).Scan(&n)
	return n > 0, err
}

// ClaimBatchRecovery archives the original references and exact approval in the
// same immediate transaction that reserves the replacement creation intent.
func (d *DB) ClaimBatchRecovery(p batchrecovery.Plan, raw, sha string, approval batchrecovery.Approval, intent string) (bool, error) {
	decoded, err := batchrecovery.Decode([]byte(raw), sha, time.Now())
	if err != nil {
		return false, err
	}
	if !reflect.DeepEqual(decoded, p) {
		return false, fmt.Errorf("plan data differs from reviewed bytes")
	}
	if err := approval.Validate(); err != nil {
		return false, err
	}
	if !strings.HasPrefix(intent, "creating:") || len(intent) <= len("creating:") || len(intent) > 128 || strings.ContainsAny(intent, " \r\n\x00") {
		return false, fmt.Errorf("exact creation intent required")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if exists, err := existingRecovery(tx, p, sha); err != nil || exists {
		return false, err
	}
	for _, item := range p.Items {
		if _, err := recoveryCandidate(tx, item); err != nil {
			return false, err
		}
	}
	approvalJSON, err := json.Marshal(approval)
	if err != nil {
		return false, err
	}
	for _, item := range p.Items {
		if _, err := tx.Exec("INSERT INTO batch_recovery_audit(request_key,source_id,original_reference,intent,plan_sha256,plan_json,approval_json,created_at) VALUES(?,?,?,?,?,?,?,?)", item.RequestKey, item.SourceID, item.ExpectedReference, intent, sha, raw, string(approvalJSON), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return false, err
		}
		result, err := tx.Exec("UPDATE llm_batch_jobs SET job_name=?,created_at=? WHERE request_key=? AND job_name=?", intent, time.Now().UTC(), item.RequestKey, item.ExpectedReference)
		if err != nil {
			return false, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return false, err
		}
		if n != 1 {
			return false, fmt.Errorf("recovery reference changed during reservation")
		}
	}
	return true, tx.Commit()
}

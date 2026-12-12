package storage

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

// NoticeIntent is an immutable source event. Delivery state is kept separately.
// A revision is the SHA-256 of the exact source YAML, never a mutable draft ID.
var ErrNoticeSuperseded = errors.New("notice source or public content superseded")

type NoticeIntent struct {
	EventID, Kind, DraftID, Revision, SourceYAML, Summary, Source, Authority string
	CreatedAt                                                                time.Time
}
type NoticeUpdate struct{ Summary, Source string }
type NoticeHistory struct{ BriefID, PublicPath string }
type NoticeBacklogRow struct {
	BriefID, PublicPath, Provenance, EvidenceSHA256 string
	Adoption                                        *NoticeAdoption
	ID, Kind                                        string
	Seq                                             int64
	PayloadSHA256, Classification                   string
}
type NoticeBootstrap struct {
	History                                          []NoticeHistory
	Authority, Epoch, BaselineSource, ManifestDigest string
	Baseline                                         feedstore.Source
	Complete                                         bool
	Backlog                                          []NoticeBacklogRow
}
type NoticeBinding struct {
	BriefID                                   string
	Intent                                    NoticeIntent
	PublicPath                                string
	Ref                                       feedstore.Ref
	Body                                      []byte
	AttemptID, Digest, PublicationFingerprint string
	Root                                      feedstore.Ref
	Sequence                                  uint64
	Decision                                  string // empty means awaiting-served; skipped decisions remain audited.
}
type DueNotice struct {
	NoticeBinding
	Attempts  int
	Attempted bool
}

func NoticeHash(raw string) string                    { h := sha256.Sum256([]byte(raw)); return hex.EncodeToString(h[:]) }
func (d *DB) ConfigureNoticeCapture(authority string) { d.noticeAuthority.Store(authority) }
func (d *DB) NoticeCaptureAuthority() string {
	v := d.noticeAuthority.Load()
	if v == nil {
		return ""
	}
	return v.(string)
}

func migrateNoticeLedger(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS notice_intents (
 event_id TEXT PRIMARY KEY,kind TEXT NOT NULL,draft_id TEXT NOT NULL,revision TEXT NOT NULL,
 source_yaml TEXT NOT NULL,summary TEXT NOT NULL,source TEXT NOT NULL,authority TEXT NOT NULL,created_at TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS notice_delivery (
 event_id TEXT PRIMARY KEY REFERENCES notice_intents(event_id),state TEXT NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0,next_attempt TEXT NOT NULL DEFAULT '',reason TEXT NOT NULL DEFAULT '',accepted_at TEXT);
 CREATE INDEX IF NOT EXISTS notice_due ON notice_delivery(state,next_attempt);
 CREATE TABLE IF NOT EXISTS notice_candidates (attempt_id TEXT NOT NULL REFERENCES publication_attempts(id),event_id TEXT NOT NULL REFERENCES notice_intents(event_id),binding BLOB NOT NULL,PRIMARY KEY(attempt_id,event_id));
 CREATE TABLE IF NOT EXISTS notice_bindings (event_id TEXT PRIMARY KEY REFERENCES notice_intents(event_id),binding BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS public_notice_history (authority TEXT NOT NULL,brief_id TEXT NOT NULL,public_path TEXT NOT NULL,PRIMARY KEY(authority,brief_id,public_path));
 CREATE TABLE IF NOT EXISTS notice_bootstrap (authority TEXT PRIMARY KEY,manifest_digest TEXT NOT NULL,bootstrap BLOB NOT NULL);`)
	if err != nil {
		return err
	}
	return migrateNoticeAdoption(db)
}
func (d *DB) insertNoticeIntent(tx *sql.Tx, id, payload, kind, summary, source string) error {
	_, err := d.insertNoticeIntentOrigin(tx, id, payload, kind, summary, source, "")
	return err
}
func (d *DB) insertNoticeIntentOrigin(tx *sql.Tx, id, payload, kind, summary, source, origin string) (string, error) {
	authority := d.NoticeCaptureAuthority()
	if authority == "" {
		return "", nil
	}
	revision := NoticeHash(payload)
	key, _ := json.Marshal([]string{"durable-notice-v1", authority, kind, id, revision, summary, source})
	if origin != "" {
		key, _ = json.Marshal([]string{"durable-notice-adoption-v1", authority, kind, id, revision, summary, source, origin})
	}
	event := NoticeHash(string(key))
	if _, err := tx.Exec(`INSERT INTO notice_intents(event_id,kind,draft_id,revision,source_yaml,summary,source,authority,created_at) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(event_id) DO NOTHING`, event, kind, id, revision, payload, summary, source, authority, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`INSERT INTO notice_delivery(event_id,state) VALUES(?,'awaiting-publication') ON CONFLICT(event_id) DO NOTHING`, event); err != nil {
		return "", err
	}
	// Only unbound snapshots may be superseded here. Bound events retain their exact
	// bytes and are cancelled against current source/Feed by the served gate.
	_, err := tx.Exec(`UPDATE notice_delivery SET state='skipped',reason='superseded source revision' WHERE state='awaiting-publication' AND event_id IN (SELECT event_id FROM notice_intents WHERE authority=? AND draft_id=? AND revision<>?)`, authority, id, revision)
	return event, err
}
func (d *DB) captureEditorialNotice(tx *sql.Tx, id, payload string) error {
	return d.insertNoticeIntent(tx, id, payload, "new", "", "")
}
func (d *DB) NoticeIntentsForRevision(id, payload string) ([]NoticeIntent, error) {
	rows, err := d.db.Query(`SELECT i.event_id,i.kind,i.draft_id,i.revision,i.source_yaml,i.summary,i.source,i.authority,i.created_at FROM notice_intents i JOIN notice_delivery d USING(event_id) WHERE i.draft_id=? AND i.revision=? AND i.authority=? AND d.state='awaiting-publication' ORDER BY i.created_at,i.event_id`, id, NoticeHash(payload), d.NoticeCaptureAuthority())
	if err != nil {
		return nil, err
	}
	defer discardClose(rows)
	var out []NoticeIntent
	for rows.Next() {
		var n NoticeIntent
		var at string
		if err := rows.Scan(&n.EventID, &n.Kind, &n.DraftID, &n.Revision, &n.SourceYAML, &n.Summary, &n.Source, &n.Authority, &at); err != nil {
			return nil, err
		}
		n.CreatedAt, err = time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ApproveDraftWithPublication is the GCS editorial transaction. An exact source
// comparison prevents an approval from publishing an operator's concurrent edit.
func (d *DB) ApproveDraftWithPublication(id, expected string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.Exec(`UPDATE drafts SET status=?,reviewed_at=? WHERE id=? AND brief_yaml=? AND status IN (?,?)`, StatusApproved, time.Now().UTC(), id, expected, StatusPending, StatusApproved)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return ErrDraftChanged
	}
	if err := insertPublicationIntent(tx, id, expected, "", false); err != nil {
		return err
	}
	if err := d.captureEditorialNotice(tx, id, expected); err != nil {
		return err
	}
	return tx.Commit()
}

// SeedNoticeHistory is write-once and never inserts notice intents. The reviewed
// manifest classifies every retained row by full identity, including digests.
func (d *DB) SeedNoticeHistory(b NoticeBootstrap, history []NoticeHistory) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := d.seedNoticeHistoryTx(tx, b, history); err != nil {
		return err
	}
	return tx.Commit()
}
func (d *DB) seedNoticeHistoryTx(tx *sql.Tx, b NoticeBootstrap, history []NoticeHistory) error {
	if b.Authority == "" || b.Epoch == "" || b.BaselineSource == "" || len(b.ManifestDigest) != 64 || !b.Complete || b.Baseline.Sequence == 0 || b.Baseline.Root.Size <= 0 || len(b.Baseline.Root.SHA256) != 64 {
		return errors.New("incomplete notice bootstrap")
	}
	b.History = append([]NoticeHistory(nil), history...)
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	var old []byte
	err = tx.QueryRow(`SELECT bootstrap FROM notice_bootstrap WHERE authority=?`, b.Authority).Scan(&old)
	if err == nil {
		if string(old) != string(raw) {
			return errors.New("immutable notice bootstrap mismatch")
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	rows, err := tx.Query(`SELECT brief_id,kind,seq,brief_yaml FROM publish_outbox WHERE brief_id<>? AND kind<>? ORDER BY brief_id`, paidAdmissionID, paidAdmissionKind)
	if err != nil {
		return err
	}
	actual := map[string]NoticeBacklogRow{}
	for rows.Next() {
		var r NoticeBacklogRow
		var payload string
		if err := rows.Scan(&r.ID, &r.Kind, &r.Seq, &payload); err != nil {
			_ = rows.Close()
			return err
		}
		r.PayloadSHA256 = NoticeHash(payload)
		actual[r.ID] = r
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return err
	}
	if len(actual) != len(b.Backlog) {
		return errors.New("retained outbox requires exact classification")
	}
	for _, r := range b.Backlog {
		a, ok := actual[r.ID]
		if !ok || a.Kind != r.Kind || a.Seq != r.Seq || a.PayloadSHA256 != r.PayloadSHA256 {
			return errors.New("backlog manifest does not match retained row")
		}
		switch r.Classification {
		case "already-public", "owed-first-publication", "owed-l3", "digest", "unresolved":
		default:
			return errors.New("unknown backlog classification")
		}
		if (r.Kind == OutboxKindDigest) != (r.Classification == "digest") {
			return errors.New("digest cannot create a notice")
		}
		delete(actual, r.ID)
	}
	for _, h := range history {
		if h.BriefID == "" || h.PublicPath == "" {
			return errors.New("invalid public history")
		}
		if _, err := tx.Exec(`INSERT INTO public_notice_history(authority,brief_id,public_path) VALUES(?,?,?) ON CONFLICT DO NOTHING`, b.Authority, h.BriefID, h.PublicPath); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO notice_bootstrap(authority,manifest_digest,bootstrap) VALUES(?,?,?)`, b.Authority, b.ManifestDigest, raw); err != nil {
		return err
	}
	return nil
}
func (d *DB) NoticeBootstrap(authority string) (*NoticeBootstrap, error) {
	var raw []byte
	err := d.db.QueryRow(`SELECT bootstrap FROM notice_bootstrap WHERE authority=?`, authority).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var b NoticeBootstrap
	if err = json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	return &b, nil
}
func (d *DB) NoticeHistoryContains(authority, id, path string) (bool, error) {
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM public_notice_history WHERE authority=? AND (brief_id=? OR public_path=?)`, authority, id, path).Scan(&n)
	return n > 0, err
}
func (d *DB) NoticeActivationReady(authority, digest string) error {
	b, err := d.NoticeBootstrap(authority)
	if err != nil {
		return err
	}
	if b == nil || !b.Complete || b.ManifestDigest != digest {
		return errors.New("reviewed complete notice bootstrap missing")
	}
	for _, r := range b.Backlog {
		if r.Classification == "unresolved" {
			return fmt.Errorf("backlog %s remains unresolved", r.ID)
		}
		if r.Classification == "owed-first-publication" || r.Classification == "owed-l3" {
			if err := d.noticeAdoptionReady(authority, digest, r); err != nil {
				return err
			}
		}
	}
	return nil
}

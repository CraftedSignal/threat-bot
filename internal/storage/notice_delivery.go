package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"golang.org/x/sys/unix"
)

func (d *DB) NoticeIntentsForPayload(payload string) ([]NoticeIntent, error) {
	rows, err := d.db.Query(`SELECT DISTINCT draft_id FROM notice_intents WHERE revision=? AND authority=?`, NoticeHash(payload), d.NoticeCaptureAuthority())
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return nil, err
	}
	var out []NoticeIntent
	for _, id := range ids {
		ns, err := d.NoticeIntentsForRevision(id, payload)
		if err != nil {
			return nil, err
		}
		out = append(out, ns...)
	}
	return out, nil
}

// SealNoticeCandidate captures the payload before Commit. A proven noncommit
// can restage this logical intent in a different attempt, never in this one.
func (d *DB) SealNoticeCandidate(id string, b NoticeBinding) error {
	if id == "" || b.AttemptID != id || b.Intent.Authority != d.NoticeCaptureAuthority() || b.Ref.Size <= 0 || len(b.Ref.SHA256) != 64 || b.PublicPath == "" || b.BriefID == "" || b.Digest != "" || b.Sequence != 0 {
		return errors.New("invalid notice candidate")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	var count int
	err = d.db.QueryRow(`SELECT COUNT(*) FROM notice_intents WHERE event_id=? AND authority=? AND draft_id=? AND revision=? AND source_yaml=? AND kind=? AND summary=? AND source=?`, b.Intent.EventID, b.Intent.Authority, b.Intent.DraftID, b.Intent.Revision, b.Intent.SourceYAML, b.Intent.Kind, b.Intent.Summary, b.Intent.Source).Scan(&count)
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("notice candidate differs from immutable intent")
	}
	_, err = d.db.Exec(`INSERT INTO notice_candidates(attempt_id,event_id,binding) VALUES(?,?,?) ON CONFLICT(attempt_id,event_id) DO NOTHING`, id, b.Intent.EventID, raw)
	if err != nil {
		return err
	}
	var old []byte
	if err = d.db.QueryRow(`SELECT binding FROM notice_candidates WHERE attempt_id=? AND event_id=?`, id, b.Intent.EventID).Scan(&old); err != nil {
		return err
	}
	if !bytes.Equal(raw, old) {
		return errors.New("immutable notice candidate mismatch")
	}
	return nil
}

// BindCommittedNotices reads only the saved immutable plan/receipt. Binding is
// atomic and precedes callbacks or exact outbox deletion, including on restart.
func (d *DB) BindCommittedNotices(id string) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var plan, receipt []byte
	var state, digest, fingerprint string
	if err := tx.QueryRow(`SELECT state,plan,receipt,digest,fingerprint FROM publication_attempts WHERE id=?`, id).Scan(&state, &plan, &receipt, &digest, &fingerprint); err != nil {
		return err
	}
	if state != "committed" && state != "complete" {
		return errors.New("notice publication is not committed")
	}
	var p struct {
		Notices         []NoticeBinding
		NoticeHistory   []NoticeHistory
		NoticeAuthority string
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return err
	}
	if len(p.Notices) == 0 && len(p.NoticeHistory) == 0 {
		return nil
	}
	if p.NoticeAuthority == "" || p.NoticeAuthority != d.NoticeCaptureAuthority() {
		return errors.New("notice authority changed")
	}
	var out feedstore.CommitOutcome
	if err := json.Unmarshal(receipt, &out); err != nil {
		return err
	}
	if out.Status != "committed" || out.Sequence == 0 || out.Root.Size <= 0 || digest == "" {
		return errors.New("invalid committed notice receipt")
	}
	for _, b := range p.Notices {
		raw, err := json.Marshal(b)
		if err != nil {
			return err
		}
		var sealed []byte
		if err := tx.QueryRow(`SELECT binding FROM notice_candidates WHERE attempt_id=? AND event_id=?`, id, b.Intent.EventID).Scan(&sealed); err != nil {
			return err
		}
		if !bytes.Equal(raw, sealed) || b.AttemptID != id || b.Intent.Authority != p.NoticeAuthority || b.PublicationFingerprint != fingerprint {
			return errors.New("notice plan/candidate mismatch")
		}
		b.Digest = digest
		b.Root = out.Root
		b.Sequence = out.Sequence
		raw, err = json.Marshal(b)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO notice_bindings(event_id,binding) VALUES(?,?) ON CONFLICT(event_id) DO NOTHING`, b.Intent.EventID, raw); err != nil {
			return err
		}
		var old []byte
		if err := tx.QueryRow(`SELECT binding FROM notice_bindings WHERE event_id=?`, b.Intent.EventID).Scan(&old); err != nil {
			return err
		}
		if !bytes.Equal(old, raw) {
			return errors.New("immutable committed notice mismatch")
		}
		state := "awaiting-served"
		if b.Decision != "" {
			state = "skipped"
		}
		if _, err := tx.Exec(`UPDATE notice_delivery SET state=?,reason=? WHERE event_id=? AND state='awaiting-publication'`, state, b.Decision, b.Intent.EventID); err != nil {
			return err
		}
	}
	for _, h := range p.NoticeHistory {
		if _, err := tx.Exec(`INSERT INTO public_notice_history(authority,brief_id,public_path) VALUES(?,?,?) ON CONFLICT DO NOTHING`, p.NoticeAuthority, h.BriefID, h.PublicPath); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (d *DB) ListDueNotices(now time.Time, limit int) ([]DueNotice, error) {
	if limit < 1 || limit > 100 {
		return nil, errors.New("notice drain limit must be 1..100")
	}
	rows, err := d.db.Query(`SELECT b.binding,d.attempts FROM notice_bindings b JOIN notice_delivery d USING(event_id) JOIN notice_intents i USING(event_id) WHERE d.state IN ('awaiting-served','retry') AND (d.next_attempt='' OR d.next_attempt<=?) AND i.authority=? AND NOT EXISTS (SELECT 1 FROM notice_intents prior JOIN notice_delivery pd USING(event_id) WHERE prior.authority=i.authority AND prior.draft_id=i.draft_id AND pd.state IN ('awaiting-served','retry','conflict') AND (prior.created_at<i.created_at OR (prior.created_at=i.created_at AND prior.event_id<i.event_id))) ORDER BY i.created_at,i.event_id LIMIT ?`, now.UTC().Format(time.RFC3339Nano), d.NoticeCaptureAuthority(), limit)
	if err != nil {
		return nil, err
	}
	defer discardClose(rows)
	var out []DueNotice
	for rows.Next() {
		var n DueNotice
		var raw []byte
		if err := rows.Scan(&raw, &n.Attempts); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &n.NoticeBinding); err != nil {
			return nil, err
		}
		n.Attempted = n.Attempts > 0
		out = append(out, n)
	}
	return out, rows.Err()
}
func (d *DB) noticeTransitionExact(b NoticeBinding, state, reason string, next time.Time, attempt bool) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	when := ""
	if !next.IsZero() {
		when = next.UTC().Format(time.RFC3339Nano)
	}
	inc := 0
	if attempt {
		inc = 1
	}
	result, err := d.db.Exec(`UPDATE notice_delivery SET state=?,reason=?,next_attempt=?,attempts=attempts+? WHERE event_id=? AND state IN ('awaiting-served','retry') AND EXISTS(SELECT 1 FROM notice_bindings WHERE event_id=? AND binding=?)`, state, reason, when, inc, b.Intent.EventID, b.Intent.EventID, raw)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return errors.New("notice delivery changed")
	}
	return nil
}
func (d *DB) MarkNoticeAttemptExact(b NoticeBinding) error {
	return d.noticeTransitionExact(b, "retry", "HTTP outcome pending", time.Now().UTC().Add(time.Minute), true)
}
func (d *DB) SkipNoticeExact(b NoticeBinding, reason string) error {
	return d.noticeTransitionExact(b, "skipped", reason, time.Time{}, false)
}
func (d *DB) ConflictNoticeExact(b NoticeBinding, reason string) error {
	return d.noticeTransitionExact(b, "conflict", reason, time.Time{}, false)
}
func (d *DB) ScheduleNoticeRetryExact(b NoticeBinding, at time.Time, reason string) error {
	return d.noticeTransitionExact(b, "retry", reason, at, false)
}
func (d *DB) AcceptNoticeExact(b NoticeBinding, at time.Time) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.Exec(`UPDATE notice_delivery SET state='accepted',reason='',accepted_at=? WHERE event_id=? AND state IN ('awaiting-served','retry') AND EXISTS(SELECT 1 FROM notice_bindings WHERE event_id=? AND binding=?)`, at.UTC().Format(time.RFC3339Nano), b.Intent.EventID, b.Intent.EventID, raw)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return errors.New("notice acceptance changed")
	}
	if b.Intent.Kind == "l3" {
		result, err = tx.Exec(`UPDATE drafts SET last_l3_dispatch=? WHERE id=?`, at.UTC(), b.Intent.DraftID)
		if err != nil {
			return err
		}
		n, _ = result.RowsAffected()
		if n != 1 {
			return errors.New("accepted notice source missing")
		}
	}
	return tx.Commit()
}
func (d *DB) LockNotifications() (func(), error) {
	filename, err := d.PublicationJournalPath()
	if err != nil {
		return nil, err
	}
	if filename == "" {
		return nil, errors.New("notifications require durable file-backed journal")
	}
	f, err := os.OpenFile(filename+".notices.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrPublicationBusy
		}
		return nil, err
	}
	return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN); _ = f.Close() }, nil
}

// HeldNotice is a bounded operator status projection. Private source, request
// body, credentials and subscriber data are deliberately absent.
type HeldNotice struct {
	EventID, DraftID, Authority, Kind, Reason string
	Attempts                                  int
}

// ListHeldNotices reads all authority epochs so an authority transfer cannot
// hide a permanent conflict. Event-ID pagination is stable across restarts.
func (d *DB) ListHeldNotices(after string, limit int) ([]HeldNotice, error) {
	if limit < 1 || limit > 100 || (after != "" && !validNoticeHash(after)) {
		return nil, errors.New("held notice limit must be 1..100 and cursor a lowercase event hash")
	}
	var present int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='notice_delivery'`).Scan(&present); err != nil {
		return nil, err
	}
	out := []HeldNotice{}
	if present == 0 {
		return out, nil
	}
	rows, err := d.db.Query(`SELECT i.event_id,i.draft_id,i.authority,i.kind,d.reason,d.attempts FROM notice_intents i JOIN notice_delivery d USING(event_id) WHERE d.state='conflict' AND i.event_id>? ORDER BY i.event_id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer discardClose(rows)
	for rows.Next() {
		var n HeldNotice
		if err := rows.Scan(&n.EventID, &n.DraftID, &n.Authority, &n.Kind, &n.Reason, &n.Attempts); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

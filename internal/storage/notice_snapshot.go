package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type NoticeBacklogSnapshot struct {
	Schema       string
	CapturedAt   time.Time
	Rows         []OutboxRow
	Drafts       []*Draft
	KnownHistory []NoticeHistory
	Bootstrap    *NoticeBootstrap
}

// SnapshotNoticeBacklog reads the SQLite WAL through one consistent transaction,
// never by copying database/WAL files. decodeBrief is the publisher's pure local
// outbox decoder. Opening this handle read-only works before notice migrations.
func (d *DB) SnapshotNoticeBacklog(decodeBrief func(string) (string, error)) (*NoticeBacklogSnapshot, error) {
	unlock, err := d.LockPublication()
	if err != nil {
		return nil, err
	}
	defer unlock()
	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	out := &NoticeBacklogSnapshot{Schema: "durable-notice-backlog-snapshot-v1", CapturedAt: time.Now().UTC()}
	rows, err := tx.Query(`SELECT brief_id,kind,seq,enqueued_at,brief_yaml FROM publish_outbox WHERE brief_id<>? AND kind<>? ORDER BY seq,brief_id`, paidAdmissionID, paidAdmissionKind)
	if err != nil {
		return nil, err
	}
	total := 0
	for rows.Next() {
		var r OutboxRow
		var at string
		if err := rows.Scan(&r.ID, &r.Kind, &r.Seq, &at, &r.Payload); err != nil {
			_ = rows.Close()
			return nil, err
		}
		r.EnqueuedAt, err = time.Parse(time.RFC3339Nano, at)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		total += len(r.Payload)
		if len(out.Rows) >= 10000 || total > 64<<20 {
			_ = rows.Close()
			return nil, errors.New("backlog snapshot exceeds bounded export")
		}
		out.Rows = append(out.Rows, r)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, r := range out.Rows {
		if r.Kind != OutboxKindBrief {
			continue
		}
		source, err := decodeBrief(r.Payload)
		if err != nil {
			return nil, fmt.Errorf("decoding retained row %s: %w", r.ID, err)
		}
		drafts, err := tx.Query(`SELECT id,status,score,source,source_ids,brief_yaml,reject_reason,validation_notes,created_at,reviewed_at,lastmod,update_count,update_log,last_l3_dispatch FROM drafts WHERE brief_yaml=? ORDER BY id`, source)
		if err != nil {
			return nil, err
		}
		for drafts.Next() {
			draft, err := scanDraft(drafts)
			if err != nil {
				_ = drafts.Close()
				return nil, err
			}
			if !seen[draft.ID] {
				seen[draft.ID] = true
				out.Drafts = append(out.Drafts, draft)
			}
		}
		err = drafts.Err()
		_ = drafts.Close()
		if err != nil {
			return nil, err
		}
	}
	var present int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='public_notice_history'`).Scan(&present); err != nil {
		return nil, err
	}
	if present > 0 {
		history, err := tx.Query(`SELECT brief_id,public_path FROM public_notice_history WHERE authority=? ORDER BY brief_id,public_path`, d.NoticeCaptureAuthority())
		if err != nil {
			return nil, err
		}
		for history.Next() {
			var h NoticeHistory
			if err := history.Scan(&h.BriefID, &h.PublicPath); err != nil {
				_ = history.Close()
				return nil, err
			}
			out.KnownHistory = append(out.KnownHistory, h)
		}
		err = history.Err()
		_ = history.Close()
		if err != nil {
			return nil, err
		}
		var raw []byte
		err = tx.QueryRow(`SELECT bootstrap FROM notice_bootstrap WHERE authority=?`, d.NoticeCaptureAuthority()).Scan(&raw)
		if err == nil {
			var b NoticeBootstrap
			if err := json.Unmarshal(raw, &b); err != nil {
				return nil, err
			}
			out.Bootstrap = &b
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

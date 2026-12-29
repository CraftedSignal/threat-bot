package storage

import (
	"time"

	_ "modernc.org/sqlite"
)

// Publish outbox entry kinds.
const (
	OutboxKindBrief  = "brief"
	OutboxKindDigest = "digest"
	// OutboxKindRetirement is a duplicate brief queued for removal. Its row ID
	// is "retire:<retired brief ID>" and its payload is JSON.
	OutboxKindRetirement = "retirement"
	// OutboxRetirementPrefix is the persisted retirement wire identity.
	OutboxRetirementPrefix = "retire:"
)

// OutboxRow is one buffered publication awaiting a feed flush. For briefs
// Payload is the brief YAML; for digests it is the digest JSON.
type OutboxRow struct {
	ID         string
	Kind       string
	Payload    string
	Seq        int64
	EnqueuedAt time.Time
}

// UpsertPublishOutbox stores payload as the latest snapshot for id and returns
// its new sequence number, which is greater than every sequence in the table.
func (d *DB) UpsertPublishOutbox(id, kind, payload string) (int64, error) {
	if isAdmissionControl(id, kind) {
		return 0, errReservedAdmissionControl
	}
	if ManualPublicationWire(payload) {
		return 0, manualError("typed_outbox_requires_authority")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if err = manualGenericOutboxGuard(tx, id); err != nil {
		return 0, err
	}
	var seq int64
	err = tx.QueryRow(
		`INSERT INTO publish_outbox (brief_id, kind, brief_yaml, seq, enqueued_at)
		 VALUES (?, ?, ?, (SELECT COALESCE(MAX(seq), 0) + 1 FROM publish_outbox), ?)
		 ON CONFLICT(brief_id) DO UPDATE SET kind = excluded.kind, brief_yaml = excluded.brief_yaml,
		   seq = excluded.seq, enqueued_at = excluded.enqueued_at
           WHERE publish_outbox.kind <> ?
		 RETURNING seq`,
		id, kind, payload, time.Now().UTC().Format(time.RFC3339Nano), paidAdmissionKind,
	).Scan(&seq)
	if err != nil {
		return 0, err
	}
	return seq, tx.Commit()
}

// ListPublishOutbox returns publication data only, oldest first. Reserved
// control identities stay invisible even when malformed; initialization owns them.
func (d *DB) ListPublishOutbox() ([]OutboxRow, error) {
	rows, err := d.db.Query(`SELECT brief_id, kind, seq, enqueued_at, brief_yaml FROM publish_outbox WHERE brief_id<>? AND kind<>? ORDER BY seq`, paidAdmissionID, paidAdmissionKind)
	if err != nil {
		return nil, err
	}
	defer discardClose(rows)
	var out []OutboxRow
	for rows.Next() {
		var r OutboxRow
		var enqueued string
		if err := rows.Scan(&r.ID, &r.Kind, &r.Seq, &enqueued, &r.Payload); err != nil {
			return nil, err
		}
		r.EnqueuedAt, _ = time.Parse(time.RFC3339Nano, enqueued)
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeletePublishOutboxIfSeq removes the row for id only while it still carries
// seq. A newer snapshot buffered meanwhile has a higher seq and is kept.
func (d *DB) DeletePublishOutboxIfSeq(id string, seq int64) error {
	if id == paidAdmissionID {
		return errReservedAdmissionControl
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = manualGenericOutboxGuard(tx, id); err != nil {
		return err
	}
	result, err := tx.Exec(`DELETE FROM publish_outbox WHERE brief_id = ? AND seq = ? AND kind<>?`, id, seq, paidAdmissionKind)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 0 {
		return tx.Commit()
	}
	var reserved bool
	if err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM publish_outbox WHERE brief_id=? AND kind=?)`, id, paidAdmissionKind).Scan(&reserved); err != nil {
		return err
	}
	if reserved {
		return errReservedAdmissionControl
	}
	return tx.Commit()
}

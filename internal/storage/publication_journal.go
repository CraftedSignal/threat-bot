package storage

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var ErrPublicationBusy = errors.New("publication journal is busy")

// PublicationAttempt is an immutable logical input capture plus a sealed remote
// plan. Terminal attempts remain as an audit trail; only one may be unresolved.
type PublicationAttempt struct {
	ID          string
	Namespace   string
	Fingerprint string
	RenderTime  time.Time
	State       string
	Rows        []OutboxRow
	Plan        []byte
	Digest      string
	Receipt     []byte
}

func migratePublicationJournal(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS publication_attempts (
 id TEXT PRIMARY KEY, namespace TEXT NOT NULL, fingerprint TEXT NOT NULL,
 render_time TEXT NOT NULL, state TEXT NOT NULL, frozen_rows BLOB NOT NULL,
 plan BLOB, digest TEXT NOT NULL DEFAULT '', receipt BLOB);
 CREATE UNIQUE INDEX IF NOT EXISTS publication_unresolved ON publication_attempts(namespace)
 WHERE state NOT IN ('complete','aborted');`)
	return err
}

// mainFilename is the canonical database file; in-memory databases have none.
func (d *DB) mainFilename() (string, error) {
	rows, err := d.db.Query(`PRAGMA database_list`)
	if err != nil {
		return "", err
	}
	filename := ""
	for rows.Next() {
		var seq int
		var name, file string
		if err = rows.Scan(&seq, &name, &file); err != nil {
			_ = rows.Close()
			return "", err
		}
		if name == "main" {
			filename = file
		}
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return "", err
	}
	if filename == "" {
		return "", fmt.Errorf("publication requires a file-backed durable journal")
	}
	return filename, nil
}

// SidecarPath names a file next to the canonical database file, on the same
// persistent volume. It fails for in-memory databases. suffix must be a plain
// file-name suffix such as ".feed-object-prune.json".
func (d *DB) SidecarPath(suffix string) (string, error) {
	if suffix == "" || strings.ContainsAny(suffix, "/\\") {
		return "", fmt.Errorf("invalid sidecar suffix")
	}
	filename, err := d.mainFilename()
	if err != nil {
		return "", err
	}
	return filename + suffix, nil
}

// LockPublication is an OS advisory lock on a sidecar of the canonical database path, shared across
// handles/processes and automatically released on process death. It deliberately
// does not hold a SQLite transaction across provider calls. No memory DB fallback.
func (d *DB) LockPublication() (func(), error) {
	filename, err := d.mainFilename()
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filename+".publication.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrPublicationBusy
		}
		return nil, err
	}
	return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN); _ = f.Close() }, nil
}
func (d *DB) BeginPublicationAttempt(namespace, id, fingerprint string, expected []OutboxRow) (*PublicationAttempt, error) {
	for _, r := range expected {
		if isAdmissionControl(r.ID, r.Kind) {
			return nil, errReservedAdmissionControl
		}
	}
	if id == "" || (namespace != "feed" && namespace != "web") || namespace == "web" && len(expected) != 0 || fingerprint == "" {
		return nil, fmt.Errorf("invalid publication attempt identity")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var count int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM publication_attempts WHERE namespace=? AND state NOT IN ('complete','aborted')`, namespace).Scan(&count); err != nil {
		return nil, err
	}
	if count != 0 {
		return nil, ErrPublicationBusy
	}
	// Compare full identities while holding the same transaction that freezes them.
	for _, r := range expected {
		var found int
		if err = tx.QueryRow(`SELECT COUNT(*) FROM publish_outbox WHERE brief_id=? AND kind=? AND seq=? AND brief_yaml=?`, r.ID, r.Kind, r.Seq, r.Payload).Scan(&found); err != nil {
			return nil, err
		}
		if found != 1 {
			return nil, fmt.Errorf("publication input changed: %s", r.ID)
		}
	}
	a := &PublicationAttempt{ID: id, Namespace: namespace, Fingerprint: fingerprint, RenderTime: time.Now().UTC(), State: "preparing", Rows: expected}
	raw, err := json.Marshal(expected)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(`INSERT INTO publication_attempts(id,namespace,fingerprint,render_time,state,frozen_rows) VALUES(?,?,?,?,'preparing',?)`, id, namespace, fingerprint, a.RenderTime.Format(time.RFC3339Nano), raw)
	if err != nil {
		return nil, err
	}
	return a, tx.Commit()
}

// BeginWebPublicationAttempt freezes a web identity without feed outbox rows.
func (d *DB) BeginWebPublicationAttempt(id, fingerprint string) (*PublicationAttempt, error) {
	return d.BeginPublicationAttempt("web", id, fingerprint, nil)
}

// LoadPublicationAttempt includes terminal records and always scopes by namespace.
func (d *DB) LoadPublicationAttempt(namespace, id string) (*PublicationAttempt, error) {
	return d.loadPublicationAttempt(`WHERE namespace=? AND id=?`, namespace, id)
}

func (d *DB) UnresolvedPublicationAttempt(namespace string) (*PublicationAttempt, error) {
	return d.loadPublicationAttempt(`WHERE namespace=? AND state NOT IN ('complete','aborted')`, namespace)
}
func (d *DB) loadPublicationAttempt(where string, args ...any) (*PublicationAttempt, error) {
	a := &PublicationAttempt{}
	var raw []byte
	var rendered string
	err := d.db.QueryRow(`SELECT id,namespace,fingerprint,render_time,state,frozen_rows,plan,digest,receipt FROM publication_attempts `+where, args...).Scan(&a.ID, &a.Namespace, &a.Fingerprint, &rendered, &a.State, &raw, &a.Plan, &a.Digest, &a.Receipt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.RenderTime, err = time.Parse(time.RFC3339Nano, rendered)
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(raw, &a.Rows); err != nil {
		return nil, err
	}
	for _, r := range a.Rows {
		if isAdmissionControl(r.ID, r.Kind) {
			return nil, errReservedAdmissionControl
		}
	}
	return a, nil
}

// SealPublicationAttempt is write-once. A retry may only repeat identical bytes.
func (d *DB) SealPublicationAttempt(id string, plan []byte, digest string) error {
	if len(plan) == 0 || digest == "" {
		return fmt.Errorf("empty publication plan")
	}
	result, err := d.db.Exec(`UPDATE publication_attempts SET plan=?,digest=?,state='sealed' WHERE id=? AND state='preparing'`, plan, digest, id)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 1 {
		return nil
	}
	var old []byte
	var hash string
	if err = d.db.QueryRow(`SELECT plan,digest FROM publication_attempts WHERE id=?`, id).Scan(&old, &hash); err != nil {
		return err
	}
	if !bytes.Equal(old, plan) || hash != digest {
		return fmt.Errorf("immutable publication plan mismatch")
	}
	return nil
}
func (d *DB) MarkPublicationUnknown(id string) error {
	return d.transitionPublication(id, "sealed", "unknown", nil)
}
func (d *DB) ConfirmPublicationAttempt(id string, receipt []byte) error {
	return d.transitionPublication(id, "unknown", "committed", receipt)
}
func (d *DB) CompletePublicationAttempt(id string) error {
	return d.transitionPublication(id, "committed", "complete", nil)
}

// AbortPublicationAttempt is called only under the OS lock after proof of
// noncommit. It retains frozen work and plan for audit; it never acknowledges rows.
func (d *DB) AbortPublicationAttempt(id string) error {
	result, err := d.db.Exec(`UPDATE publication_attempts SET state='aborted' WHERE id=? AND state IN ('preparing','sealed','unknown')`, id)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return fmt.Errorf("attempt cannot be aborted")
	}
	return nil
}
func (d *DB) transitionPublication(id, from, to string, receipt []byte) error {
	result, err := d.db.Exec(`UPDATE publication_attempts SET state=?,receipt=COALESCE(?,receipt) WHERE id=? AND state=?`, to, receipt, id, from)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n != 1 {
		return fmt.Errorf("invalid publication transition %s to %s", from, to)
	}
	return nil
}

// Exact comparisons include payload bytes, because seq resets on an empty table.
func (d *DB) DeletePublishOutboxExact(r OutboxRow) error {
	if isAdmissionControl(r.ID, r.Kind) {
		return errReservedAdmissionControl
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = manualGenericOutboxGuard(tx, r.ID); err != nil {
		return err
	}
	_, err = tx.Exec(`DELETE FROM publish_outbox WHERE brief_id=? AND kind=? AND seq=? AND brief_yaml=?`, r.ID, r.Kind, r.Seq, r.Payload)
	if err != nil {
		return err
	}
	return tx.Commit()
}
func (d *DB) ReplacePublishOutboxExact(r OutboxRow, payload string) (bool, error) {
	if isAdmissionControl(r.ID, r.Kind) {
		return false, errReservedAdmissionControl
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if ManualPublicationWire(payload) {
		return false, manualError("typed_outbox_requires_authority")
	}
	if err = manualGenericOutboxGuard(tx, r.ID); err != nil {
		return false, err
	}
	result, err := tx.Exec(`UPDATE publish_outbox SET brief_yaml=? WHERE brief_id=? AND kind=? AND seq=? AND brief_yaml=?`, payload, r.ID, r.Kind, r.Seq, r.Payload)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, tx.Commit()
}

// PublicationJournalPath returns the SQLite canonical file path without taking a transaction.
// Transient publication bodies must reside on this same durable volume.
func (d *DB) PublicationJournalPath() (string, error) {
	rows, err := d.db.Query(`PRAGMA database_list`)
	if err != nil {
		return "", err
	}
	filename := ""
	for rows.Next() {
		var seq int
		var name, file string
		if err = rows.Scan(&seq, &name, &file); err != nil {
			_ = rows.Close()
			return "", err
		}
		if name == "main" {
			filename = file
		}
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return "", err
	}
	if filename == "" {
		return "", fmt.Errorf("publication requires a file-backed durable journal")
	}
	return filename, nil
}

// RestoreWebPublicationAttempt reconstructs only a compact sealed web attempt
// from verified immutable remote control evidence. It never refreshes its clock
// or overwrites an existing attempt, including terminal records.
func (d *DB) RestoreWebPublicationAttempt(id, fingerprint string, rendered time.Time, plan []byte, digest string) (*PublicationAttempt, error) {
	if id == "" || fingerprint == "" || rendered.IsZero() || len(plan) == 0 || len(plan) > 1024 || digest == "" {
		return nil, fmt.Errorf("invalid restored web attempt")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`INSERT INTO publication_attempts(id,namespace,fingerprint,render_time,state,frozen_rows,plan,digest) VALUES(?,'web',?,?,'sealed','null',?,?) ON CONFLICT(id) DO NOTHING`, id, fingerprint, rendered.UTC().Format(time.RFC3339Nano), plan, digest)
	if err != nil {
		return nil, err
	}
	// A verified remote seal may have preceded a lost local Seal response.
	// Repair only the original empty preparing identity; never mutate a plan.
	_, err = tx.Exec(`UPDATE publication_attempts SET state='sealed',plan=?,digest=? WHERE id=? AND namespace='web' AND state='preparing' AND fingerprint=? AND render_time=? AND plan IS NULL AND digest='' AND CAST(frozen_rows AS TEXT)='null'`, plan, digest, id, fingerprint, rendered.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	a, err := d.LoadPublicationAttempt("web", id)
	if err != nil {
		return nil, err
	}
	if a == nil || a.Fingerprint != fingerprint || !a.RenderTime.Equal(rendered) || !bytes.Equal(a.Plan, plan) || a.Digest != digest || len(a.Rows) != 0 {
		return nil, fmt.Errorf("restored web attempt mismatch")
	}
	return a, nil
}

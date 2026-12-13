package storage

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"time"

	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

// PaidServedReceipt is an obligation, never an acknowledgment. Incident is the
// stable marker nonce, separate from its exact, rotating row CAS token.
type PaidServedReceipt struct {
	Incident    string        `json:"incident"`
	Fingerprint string        `json:"fingerprint"`
	AttemptID   string        `json:"attempt_id"`
	Digest      string        `json:"digest"`
	Root        feedstore.Ref `json:"root"`
	Sequence    uint64        `json:"sequence"`
}
type paidServedEnvelope struct {
	// Nonempty only when this incident was introduced atomically for a sealed
	// publication fence. Existing quota incidents can never acquire this right.
	ProvisionalAttempt string              `json:"provisional_attempt,omitempty"`
	Version            int                 `json:"version"`
	Receipts           []PaidServedReceipt `json:"receipts"`
}

const maxPaidServedReceipts = 128

func admissionHash(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func validateServedEnvelope(w *paidAdmissionWire) error {
	if w.Served == nil {
		return nil
	}
	if len(w.Served.ProvisionalAttempt) > 256 || w.Served.Version != 1 || w.Served.Receipts == nil || len(w.Served.Receipts) > maxPaidServedReceipts {
		return errInvalidPaidAdmission
	}
	seen := map[string]bool{}
	for _, r := range w.Served.Receipts {
		if r.Incident != w.Nonce || !admissionHash(r.Fingerprint) || !admissionHash(r.Digest) || !admissionHash(r.Root.SHA256) || r.Root.Size <= 0 || r.Root.Size > feedstore.MaxMetadata || r.Sequence == 0 || r.AttemptID == "" || len(r.AttemptID) > 256 || seen[r.AttemptID] {
			return errInvalidPaidAdmission
		}
		seen[r.AttemptID] = true
	}
	return nil
}

// Loading receipts also verifies the exact journal binding. An old operation,
// a root hash alone, or a terminal attempt from another incident is not proof.
func (d *DB) LoadPaidServedReceipts() (string, []PaidServedReceipt, error) {
	tx, e := d.db.Begin()
	if e != nil {
		return "", nil, e
	}
	defer func() { _ = tx.Rollback() }()
	w, _, e := loadPaidAdmission(tx)
	if e != nil || w == nil {
		return "", nil, e
	}
	if w.Served == nil {
		return w.Nonce, nil, nil
	}
	for _, r := range w.Served.Receipts {
		if e = checkServedAttempt(tx, r, false); e != nil {
			return "", nil, e
		}
	}
	return w.Nonce, append([]PaidServedReceipt(nil), w.Served.Receipts...), nil
}
func checkServedAttempt(tx *sql.Tx, r PaidServedReceipt, complete bool) error {
	var fingerprint, digest, state string
	var raw []byte
	e := tx.QueryRow(`SELECT fingerprint,digest,state,receipt FROM publication_attempts WHERE id=? AND namespace='feed'`, r.AttemptID).Scan(&fingerprint, &digest, &state, &raw)
	if e != nil {
		return e
	}
	var out feedstore.CommitOutcome
	if fingerprint != r.Fingerprint || digest != r.Digest || (state != "complete" && (complete || state != "committed")) || json.Unmarshal(raw, &out) != nil || out.Status != "committed" || out.Root != r.Root || out.Sequence != r.Sequence {
		return errors.New("served receipt journal binding mismatch")
	}
	return nil
}
func writeServedWire(tx *sql.Tx, w *paidAdmissionWire) (string, error) {
	if e := validateServedEnvelope(w); e != nil {
		return "", e
	}
	raw, e := json.Marshal(w)
	if e != nil {
		return "", e
	}
	if len(raw) > maxPaidAdmissionPayload {
		return "", errInvalidPaidAdmission
	}
	var seq int64
	e = tx.QueryRow(`UPDATE publish_outbox SET brief_yaml=?,seq=(SELECT COALESCE(MAX(seq),0)+1 FROM publish_outbox),enqueued_at=? WHERE brief_id=? AND kind=? RETURNING seq`, string(raw), time.Now().UTC().Format(time.RFC3339Nano), paidAdmissionID, paidAdmissionKind).Scan(&seq)
	if e != nil {
		return "", e
	}
	return paidAdmissionToken(OutboxRow{ID: paidAdmissionID, Kind: paidAdmissionKind, Seq: seq, Payload: string(raw)}), nil
}

// SavePaidServedReceipt must precede callbacks and CompletePublicationAttempt.
// The new envelope is deliberately unknown to old strict marker readers: a
// rollback cannot silently release an obligation it does not understand.
func (d *DB) SavePaidServedReceipt(expectedToken string, a *PublicationAttempt) (string, error) {
	if expectedToken == "" || a == nil || a.State != "committed" {
		return "", ErrPaidAdmissionConflict
	}
	tx, e := d.db.Begin()
	if e != nil {
		return "", e
	}
	defer func() { _ = tx.Rollback() }()
	w, current, e := loadPaidAdmission(tx)
	if e != nil {
		return "", e
	}
	if w == nil || current != expectedToken {
		return "", ErrPaidAdmissionConflict
	}
	var out feedstore.CommitOutcome
	if json.Unmarshal(a.Receipt, &out) != nil || out.Status != "committed" {
		return "", errInvalidPaidAdmission
	}
	r := PaidServedReceipt{Incident: w.Nonce, Fingerprint: a.Fingerprint, AttemptID: a.ID, Digest: a.Digest, Root: out.Root, Sequence: out.Sequence}
	if e = checkServedAttempt(tx, r, false); e != nil {
		return "", e
	}
	// Only the currently committed attempt may establish a new obligation.
	var state string
	var raw []byte
	if e = tx.QueryRow(`SELECT state,receipt FROM publication_attempts WHERE id=?`, a.ID).Scan(&state, &raw); e != nil {
		return "", e
	}
	if state != "committed" || !bytes.Equal(raw, a.Receipt) {
		return "", ErrPaidAdmissionConflict
	}
	if w.Served == nil {
		w.Served = &paidServedEnvelope{Version: 1, Receipts: []PaidServedReceipt{}}
	}
	for _, old := range w.Served.Receipts {
		if old.AttemptID == r.AttemptID {
			if old != r {
				return "", ErrPaidAdmissionConflict
			}
			return current, nil
		}
	}
	w.Served.Receipts = append(w.Served.Receipts, r)
	token, e := writeServedWire(tx, w)
	if e != nil {
		return "", e
	}
	if e = tx.Commit(); e != nil {
		return "", e
	}
	return token, nil
}

// ClearPaidServedAdmissionIfDrained consumes only the exact marker whose fresh
// public-serving proof the publisher checked. There is no durable ack shortcut.
func (d *DB) ClearPaidServedAdmissionIfDrained(expectedToken, incident string) (bool, error) {
	if expectedToken == "" || incident == "" {
		return false, ErrPaidAdmissionConflict
	}
	tx, e := d.db.Begin()
	if e != nil {
		return false, e
	}
	defer func() { _ = tx.Rollback() }()
	w, current, e := loadPaidAdmission(tx)
	if e != nil {
		return false, e
	}
	if w == nil || current != expectedToken || w.Nonce != incident || w.Served == nil || len(w.Served.Receipts) == 0 {
		return false, nil
	}
	var pending bool
	e = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM publish_outbox WHERE brief_id<>? AND kind<>?) OR EXISTS(SELECT 1 FROM publication_intents) OR EXISTS(SELECT 1 FROM publication_attempts WHERE state NOT IN ('complete','aborted'))`, paidAdmissionID, paidAdmissionKind).Scan(&pending)
	if e != nil || pending {
		return false, e
	}
	for _, r := range w.Served.Receipts {
		if e = checkServedAttempt(tx, r, true); e != nil {
			return false, e
		}
	}
	if _, e = tx.Exec(`DELETE FROM publish_outbox WHERE brief_id=? AND kind=?`, paidAdmissionID, paidAdmissionKind); e != nil {
		return false, e
	}
	if e = tx.Commit(); e != nil {
		return false, e
	}
	return true, nil
}

// RequirePaidServedAdmission is persisted before entering a remote commit or
// recovering an unresolved outcome. The empty envelope fences old binaries in
// the remote-commit-to-receipt-persistence crash window as well.
func (d *DB) RequirePaidServedAdmission(expectedToken string) (string, error) {
	if expectedToken == "" {
		return "", ErrPaidAdmissionConflict
	}
	tx, e := d.db.Begin()
	if e != nil {
		return "", e
	}
	defer func() { _ = tx.Rollback() }()
	w, current, e := loadPaidAdmission(tx)
	if e != nil {
		return "", e
	}
	if w == nil || current != expectedToken {
		return "", ErrPaidAdmissionConflict
	}
	if w.Served != nil {
		return current, nil
	}
	w.Served = &paidServedEnvelope{Version: 1, Receipts: []PaidServedReceipt{}}
	token, e := writeServedWire(tx, w)
	if e != nil {
		return "", e
	}
	if e = tx.Commit(); e != nil {
		return "", e
	}
	return token, nil
}

// CreatePaidServedAdmission atomically introduces the marker, downgrade fence
// and its journal ownership. A crash cannot leave an unclassified quota hold.
// This is insert-only and cannot reclassify a pre-existing incident.
func (d *DB) CreatePaidServedAdmission(hold paidadmission.Hold, attemptID string) (string, error) {
	if attemptID == "" || len(attemptID) > 256 {
		return "", ErrPaidAdmissionConflict
	}
	return d.savePaidAdmission(hold, "", attemptID)
}

// ClearProvisionalPaidServedAdmissionIfDrained restores only an admission that
// was open before this fence and whose owned attempt positively did not commit.
// UNKNOWN, complete-without-obligation, owed, or pre-existing incidents stay held.
func (d *DB) ClearProvisionalPaidServedAdmissionIfDrained(expectedToken, incident string) (bool, error) {
	if expectedToken == "" || incident == "" {
		return false, ErrPaidAdmissionConflict
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	w, current, err := loadPaidAdmission(tx)
	if err != nil {
		return false, err
	}
	if w == nil || current != expectedToken || w.Nonce != incident || w.Served == nil || w.Served.ProvisionalAttempt == "" || len(w.Served.Receipts) != 0 {
		return false, nil
	}
	var fingerprint, state string
	if err = tx.QueryRow(`SELECT fingerprint,state FROM publication_attempts WHERE id=? AND namespace='feed'`, w.Served.ProvisionalAttempt).Scan(&fingerprint, &state); err != nil {
		return false, err
	}
	if state != "aborted" || fingerprint != w.Hold.Sink {
		return false, nil
	}
	var pending bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM publish_outbox WHERE brief_id<>? AND kind<>?) OR EXISTS(SELECT 1 FROM publication_intents) OR EXISTS(SELECT 1 FROM publication_attempts WHERE state NOT IN ('complete','aborted'))`, paidAdmissionID, paidAdmissionKind).Scan(&pending)
	if err != nil || pending {
		return false, err
	}
	if _, err = tx.Exec(`DELETE FROM publish_outbox WHERE brief_id=? AND kind=?`, paidAdmissionID, paidAdmissionKind); err != nil {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

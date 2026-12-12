package storage

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
)

const paidAdmissionID = paidadmission.ControlID
const paidAdmissionKind = paidadmission.ControlKind
const maxPaidAdmissionPayload = 64 << 10

var ErrPaidAdmissionConflict = errors.New("paid admission changed")
var errInvalidPaidAdmission = errors.New("invalid paid admission control record")
var errReservedAdmissionControl = errors.New("reserved paid admission control identity")

// Nonce binds even byte-identical holds after deletion/reinsertion and SQLite
// sequence reuse. CAS updates retain it; a new incident always gets a new one.
type paidAdmissionWire struct {
	Nonce  string              `json:"nonce"`
	Hold   paidadmission.Hold  `json:"hold"`
	Served *paidServedEnvelope `json:"served,omitempty"`
}
type admissionQuerier interface {
	Query(string, ...any) (*sql.Rows, error)
}

func isAdmissionControl(id, kind string) bool {
	return id == paidAdmissionID || kind == paidAdmissionKind
}

func loadPaidAdmission(q admissionQuerier) (*paidAdmissionWire, string, error) {
	rows, err := q.Query(`SELECT brief_id,kind,seq,substr(brief_yaml,1,?) FROM publish_outbox WHERE brief_id=? OR kind=? LIMIT 2`, maxPaidAdmissionPayload+1, paidAdmissionID, paidAdmissionKind)
	if err != nil {
		return nil, "", err
	}
	defer discardClose(rows)
	var wire *paidAdmissionWire
	token := ""
	for rows.Next() {
		var r OutboxRow
		if err = rows.Scan(&r.ID, &r.Kind, &r.Seq, &r.Payload); err != nil {
			return nil, "", err
		}
		if wire != nil || r.ID != paidAdmissionID || r.Kind != paidAdmissionKind || r.Seq <= 0 || len(r.Payload) > maxPaidAdmissionPayload {
			return nil, "", errInvalidPaidAdmission
		}
		var decoded paidAdmissionWire
		dec := json.NewDecoder(bytes.NewBufferString(r.Payload))
		dec.DisallowUnknownFields()
		if err = dec.Decode(&decoded); err != nil {
			return nil, "", errInvalidPaidAdmission
		}
		if err = dec.Decode(new(any)); err != io.EOF {
			return nil, "", errInvalidPaidAdmission
		}
		nonce, err := hex.DecodeString(decoded.Nonce)
		if err != nil || len(nonce) != 32 || hex.EncodeToString(nonce) != decoded.Nonce || decoded.Hold.Validate() != nil {
			return nil, "", errInvalidPaidAdmission
		}
		if err := validateServedEnvelope(&decoded); err != nil {
			return nil, "", err
		}
		// Only this adapter writes the format. Canonical encoding also rejects
		// duplicate fields, alternate aliases and ambiguous control records.
		canonical, err := json.Marshal(decoded)
		if err != nil || string(canonical) != r.Payload {
			return nil, "", errInvalidPaidAdmission
		}
		wire = &decoded
		token = paidAdmissionToken(r)
	}
	return wire, token, rows.Err()
}
func paidAdmissionToken(r OutboxRow) string {
	raw, _ := json.Marshal(struct {
		Domain, ID, Kind string
		Seq              int64
		Payload          string
	}{"paid-admission-v1", r.ID, r.Kind, r.Seq, r.Payload})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// LoadPaidAdmission reads recognized control state without exposing it as feed data.
func (d *DB) LoadPaidAdmission() (*paidadmission.Hold, string, error) {
	wire, token, err := loadPaidAdmission(d.db)
	if err != nil || wire == nil {
		return nil, token, err
	}
	return &wire.Hold, token, nil
}

// SavePaidAdmission atomically inserts a new incident or updates the exact
// current token. Empty expectedToken is insert-only, never an overwrite.
func (d *DB) SavePaidAdmission(hold paidadmission.Hold, expectedToken string) (string, error) {
	return d.savePaidAdmission(hold, expectedToken, "")
}

func (d *DB) savePaidAdmission(hold paidadmission.Hold, expectedToken, provisionalAttempt string) (string, error) {
	if err := hold.Validate(); err != nil {
		return "", err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	wire, current, err := loadPaidAdmission(tx)
	if err != nil {
		return "", err
	}
	if current != expectedToken || (wire != nil && expectedToken == "") {
		return "", ErrPaidAdmissionConflict
	}
	if wire == nil {
		nonce := make([]byte, 32)
		if _, err = rand.Read(nonce); err != nil {
			return "", err
		}
		wire = &paidAdmissionWire{Nonce: hex.EncodeToString(nonce)}
		if provisionalAttempt != "" {
			var fingerprint, state string
			if err = tx.QueryRow(`SELECT fingerprint,state FROM publication_attempts WHERE id=? AND namespace='feed'`, provisionalAttempt).Scan(&fingerprint, &state); err != nil {
				return "", err
			}
			if fingerprint != hold.Sink || (state != "sealed" && state != "unknown" && state != "committed") {
				return "", ErrPaidAdmissionConflict
			}
			wire.Served = &paidServedEnvelope{Version: 1, Receipts: []PaidServedReceipt{}, ProvisionalAttempt: provisionalAttempt}
		}
	}
	wire.Hold = hold
	payload, err := json.Marshal(wire)
	if err != nil {
		return "", err
	}
	if len(payload) > maxPaidAdmissionPayload {
		return "", errInvalidPaidAdmission
	}
	var seq int64
	err = tx.QueryRow(`INSERT INTO publish_outbox(brief_id,kind,brief_yaml,seq,enqueued_at)
 VALUES(?,?,?,(SELECT COALESCE(MAX(seq),0)+1 FROM publish_outbox),?)
 ON CONFLICT(brief_id) DO UPDATE SET brief_yaml=excluded.brief_yaml,seq=excluded.seq,enqueued_at=excluded.enqueued_at RETURNING seq`, paidAdmissionID, paidAdmissionKind, string(payload), time.Now().UTC().Format(time.RFC3339Nano)).Scan(&seq)
	if err != nil {
		return "", err
	}
	token := paidAdmissionToken(OutboxRow{ID: paidAdmissionID, Kind: paidAdmissionKind, Seq: seq, Payload: string(payload)})
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

// ClearPaidAdmissionIfDrained performs the exact-token check and all durable
// drain checks in one immediate transaction. It is not publication proof;
// only the publisher's verified-current-commit owner may invoke it.
func (d *DB) ClearPaidAdmissionIfDrained(expectedToken string) (bool, error) {
	if expectedToken == "" {
		return false, ErrPaidAdmissionConflict
	}
	tx, err := d.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	wire, current, err := loadPaidAdmission(tx)
	if err != nil {
		return false, err
	}
	if wire == nil || current != expectedToken || wire.Served != nil {
		return false, nil
	}
	var pending bool
	err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM publish_outbox WHERE brief_id<>? AND kind<>?)
 OR EXISTS(SELECT 1 FROM publication_intents)
 OR EXISTS(SELECT 1 FROM publication_attempts WHERE state NOT IN ('complete','aborted'))`, paidAdmissionID, paidAdmissionKind).Scan(&pending)
	if err != nil {
		return false, err
	}
	if pending {
		return false, nil
	}
	if _, err = tx.Exec(`DELETE FROM publish_outbox WHERE brief_id=? AND kind=?`, paidAdmissionID, paidAdmissionKind); err != nil {
		return false, err
	}
	if err = tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

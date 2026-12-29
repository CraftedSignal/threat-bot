package storage

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// ManualPublicationObligation is metadata only. Malformed descriptors and
// orphan typed rows are unresolved errors, never generic completion authority.
type ManualPublicationObligation struct {
	DraftID         string `json:"draft_id,omitempty"`
	BriefID         string `json:"brief_id,omitempty"`
	AcceptanceID    string `json:"acceptance_id,omitempty"`
	IntentSHA256    string `json:"intent_sha256,omitempty"`
	Phase           string `json:"phase,omitempty"`
	CandidateSHA256 string `json:"candidate_sha256,omitempty"`
	SourceSHA256    string `json:"source_sha256,omitempty"`
	TargetCommit    string `json:"target_commit,omitempty"`
	PhysicalSends   int    `json:"physical_sends"`
	GitRefAccepted  bool   `json:"git_ref_accepted"`
	Error           string `json:"error,omitempty"`
	OutboxOnly      bool   `json:"outbox_only,omitempty"`
}
type ManualPublicationFacts struct {
	Contract                   string                        `json:"contract"`
	ReaderCapability           string                        `json:"reader_capability"`
	ObservedAt                 time.Time                     `json:"observed_at"`
	ManualIntents              int                           `json:"manual_intents"`
	OtherIntentModes           int                           `json:"unsupported_intent_modes"`
	TypedObjectRows            int                           `json:"typed_object_rows"`
	MalformedIntents           int                           `json:"malformed_manual_intents"`
	OrphanTypedRows            int                           `json:"orphan_typed_rows"`
	ZeroManualState            bool                          `json:"zero_manual_state"`
	UnsupportedWritableAllowed bool                          `json:"unsupported_writable_allowed"`
	RequiresInstanceBinding    bool                          `json:"requires_authoritative_drained_instance_binding"`
	StateSHA256                string                        `json:"manual_state_sha256"`
	SchemaSHA256               string                        `json:"schema_sha256"`
	UserVersion                int                           `json:"user_version"`
	JournalMode                string                        `json:"journal_mode"`
	Obligations                []ManualPublicationObligation `json:"obligations"`
}

func (d *DB) InspectManualPublications() (*ManualPublicationFacts, error) {
	tx, e := d.db.Begin()
	if e != nil {
		return nil, e
	}
	defer func() { _ = tx.Rollback() }()
	f := &ManualPublicationFacts{Contract: ManualPublicationContract, ReaderCapability: ManualPublicationContract, ObservedAt: time.Now().UTC(), RequiresInstanceBinding: true, Obligations: []ManualPublicationObligation{}}
	if e = tx.QueryRow(`SELECT count(*) FROM publication_intents WHERE complete_draft=?`, ManualPublicationMode).Scan(&f.ManualIntents); e != nil {
		return nil, e
	}
	if e = tx.QueryRow(`SELECT count(*) FROM publication_intents WHERE typeof(complete_draft)<>'integer' OR complete_draft NOT IN (0,1,3)`).Scan(&f.OtherIntentModes); e != nil {
		return nil, e
	}
	if f.ManualIntents > ManualActiveLimit {
		return nil, manualError("inspection_manual_limit")
	}
	var schema string
	if e = tx.QueryRow(`SELECT json_group_array(json_array(type,name,tbl_name,rootpage,sql)) FROM (SELECT type,name,tbl_name,rootpage,sql FROM sqlite_schema ORDER BY type,name,tbl_name)`).Scan(&schema); e != nil {
		return nil, e
	}
	f.SchemaSHA256 = ManualHash([]byte(schema))
	if e = tx.QueryRow(`PRAGMA user_version`).Scan(&f.UserVersion); e != nil {
		return nil, e
	}
	if e = tx.QueryRow(`PRAGMA journal_mode`).Scan(&f.JournalMode); e != nil {
		return nil, e
	}
	h := sha256.New()
	frame := func(v string) { _, _ = fmt.Fprintf(h, "%d:", len(v)); _, _ = io.WriteString(h, v) }
	owners := map[string]ManualPublicationIntent{}
	rows, e := tx.Query(`SELECT draft_id,claim_key,created_at,typeof(complete_draft),typeof(draft_id),typeof(claim_key),typeof(created_at),typeof(brief_yaml),length(CAST(brief_yaml AS BLOB)),substr(CAST(brief_yaml AS BLOB),1,2097153) FROM publication_intents WHERE complete_draft=? ORDER BY draft_id`, ManualPublicationMode)
	if e != nil {
		return nil, e
	}
	for rows.Next() {
		var id, claim, created, modeType, idType, claimType, createdType, rawType, raw string
		var size int
		if e = rows.Scan(&id, &claim, &created, &modeType, &idType, &claimType, &createdType, &rawType, &size, &raw); e != nil {
			_ = rows.Close()
			return nil, e
		}
		o := ManualPublicationObligation{DraftID: id, IntentSHA256: ManualHash([]byte(raw))}
		frame("intent")
		frame(id)
		frame(claim)
		frame(created)
		frame(modeType)
		frame(idType)
		frame(claimType)
		frame(createdType)
		frame(rawType)
		frame(fmt.Sprint(size))
		frame(o.IntentSHA256)
		var m ManualPublicationIntent
		if size > ManualIntentBytes {
			e = manualError("intent_size")
		} else {
			m, e = DecodeManualPublication(raw)
		}
		if e != nil || modeType != "integer" || idType != "text" || claimType != "text" || createdType != "text" || rawType != "text" || claim != "" || m.Core.DraftID != id || m.Core.AdmittedAt.Format(time.RFC3339Nano) != created {
			o.Error = "invalid_manual_descriptor"
			f.MalformedIntents++
		} else {
			o.BriefID = m.Core.Identity.ID
			o.AcceptanceID = m.Core.AcceptanceID
			o.Phase = m.Phase
			o.CandidateSHA256 = m.Core.CandidateSHA256
			o.SourceSHA256 = m.Core.SourceSHA256
			o.PhysicalSends = len(m.Sends)
			o.GitRefAccepted = m.Commit != nil
			if len(m.Epochs) > 0 {
				o.TargetCommit = m.Epochs[len(m.Epochs)-1].TargetCommit
			}
			if _, exists := owners[o.BriefID]; exists {
				o.Error = "duplicate_manual_brief"
				f.MalformedIntents++
			} else {
				owners[o.BriefID] = m
			}
		}
		f.Obligations = append(f.Obligations, o)
	}
	e = rows.Err()
	_ = rows.Close()
	if e != nil {
		return nil, e
	}
	// SQLite columns are dynamically typed. Compare prefix bytes, not TEXT
	// affinity, so a BLOB cannot hide a typed obligation from shared inspection.
	rows, e = tx.Query(`SELECT brief_id,kind,seq,typeof(brief_id),typeof(kind),typeof(seq),typeof(brief_yaml),length(CAST(brief_yaml AS BLOB)),substr(CAST(brief_yaml AS BLOB),1,524289) FROM publish_outbox WHERE substr(CAST(brief_yaml AS BLOB),1,?)=CAST(? AS BLOB) ORDER BY brief_id`, len(DraftPublicationOutboxPrefix), DraftPublicationOutboxPrefix)
	if e != nil {
		return nil, e
	}
	for rows.Next() {
		var id, kind, raw, idType, kindType, seqType, rawType string
		var seq int64
		var size int
		if e = rows.Scan(&id, &kind, &seq, &idType, &kindType, &seqType, &rawType, &size, &raw); e != nil {
			_ = rows.Close()
			return nil, e
		}
		if !ManualPublicationWire(raw) {
			continue
		}
		f.TypedObjectRows++
		frame("typed_row")
		frame(id)
		frame(kind)
		frame(idType)
		frame(kindType)
		frame(seqType)
		frame(rawType)
		frame(fmt.Sprint(seq))
		frame(fmt.Sprint(size))
		frame(ManualHash([]byte(raw)))
		m, owned := owners[id]
		if !owned {
			f.OrphanTypedRows++
			if len(f.Obligations) >= 2*ManualActiveLimit {
				_ = rows.Close()
				return nil, manualError("inspection_orphan_limit")
			}
			f.Obligations = append(f.Obligations, ManualPublicationObligation{BriefID: id, OutboxOnly: true, IntentSHA256: ManualHash([]byte(raw)), Error: "orphan_or_foreign_typed_row"})
			continue
		}
		if idType != "text" || kindType != "text" || seqType != "integer" || rawType != "text" || kind != OutboxKindBrief || size > ManualOutboxBytes || manualOutboxMatches(raw, m) != nil {
			for i := range f.Obligations {
				if f.Obligations[i].DraftID == m.Core.DraftID {
					f.Obligations[i].Error = "manual_outbox_binding"
				}
			}
		}
	}
	e = rows.Err()
	_ = rows.Close()
	if e != nil {
		return nil, e
	}
	// Snapshot mismatches explain retained obligations without parsing source
	// payloads, assigning paid authority or changing a single row.
	for i := range f.Obligations {
		o := &f.Obligations[i]
		m, ok := owners[o.BriefID]
		if ok && o.Error == "" {
			if e = manualCurrent(tx, m); e != nil {
				if errors.Is(e, ErrManualSnapshotChanged) {
					o.Error = "selected_snapshot_changed"
				} else {
					o.Error = "selected_snapshot_unreadable"
				}
			}
		}
	}
	f.ZeroManualState = f.ManualIntents == 0 && f.OtherIntentModes == 0 && f.TypedObjectRows == 0 && f.MalformedIntents == 0
	frame(fmt.Sprint(f.OtherIntentModes))
	f.StateSHA256 = fmt.Sprintf("%x", h.Sum(nil))
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	return f, nil
}
func (d *DB) ManualPublicationReaderFloor() (string, error) {
	f, e := d.InspectManualPublications()
	if e != nil {
		return "", e
	}
	raw, e := json.Marshal(f)
	return string(raw), e
}
func (d *DB) ManualPublicationStatus(id string) (string, error) {
	f, e := d.InspectManualPublications()
	if e != nil {
		return "", e
	}
	status := map[string]any{"draft_id": id, "delivery": "unknown", "outstanding": false}
	for _, o := range f.Obligations {
		if o.DraftID == id {
			status["outstanding"] = true
			status["obligation"] = o
			if o.GitRefAccepted {
				status["delivery"] = "git_ref_accepted_site_unknown"
			}
			break
		}
	}
	raw, e := json.Marshal(status)
	return string(raw), e
}

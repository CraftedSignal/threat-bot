package storage

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"sort"
	"time"
)

// NoticeAdoption retains original evidence, not a reconstruction from a pruned
// update log. An operator reviews these bytes as part of the complete manifest.
type NoticeAdoption struct {
	DraftID, Kind, SourceYAML, Revision, OriginalHandoff string
	FirstPublication                                     bool
	L3                                                   *NoticeL3Qualification
}
type NoticeL3Qualification struct {
	Source, Summary, Route, BeforeYAML string
	QualifiedAt                        time.Time
	LastAcceptedAt                     *time.Time
	Cooldown, NotifyWithin             time.Duration
	PublicationValidated               bool
	KEVListings                        map[string]string
}

// NoticePublicRevision is the publisher-verified projection of the retained
// source. It is not accepted from the operator manifest.
type NoticePublicRevision struct {
	BriefID, PublicPath string
	Ref                 feedstore.Ref
	EquivalentSource    func(string) (bool, error)
}

// NoticeManifestDigest excludes the derived authority fingerprint to avoid a
// digest/fingerprint cycle. The persisted bootstrap binds both values together.
func NoticeManifestDigest(b NoticeBootstrap, history []NoticeHistory) string {
	b.Authority = ""
	b.ManifestDigest = ""
	b.History = append([]NoticeHistory{}, history...)
	b.Backlog = append([]NoticeBacklogRow{}, b.Backlog...)
	sort.Slice(b.History, func(i, j int) bool {
		if b.History[i].BriefID != b.History[j].BriefID {
			return b.History[i].BriefID < b.History[j].BriefID
		}
		return b.History[i].PublicPath < b.History[j].PublicPath
	})
	sort.Slice(b.Backlog, func(i, j int) bool { return b.Backlog[i].ID < b.Backlog[j].ID })
	raw, _ := json.Marshal(struct {
		Domain    string
		Bootstrap NoticeBootstrap
	}{"durable-notice-bootstrap-v1", b})
	return NoticeHash(string(raw))
}
func validNoticeHash(v string) bool {
	raw, err := hex.DecodeString(v)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == v
}
func migrateNoticeAdoption(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS notice_backlog_adoptions(authority TEXT NOT NULL,row_id TEXT NOT NULL,row_kind TEXT NOT NULL,row_seq INTEGER NOT NULL,payload_hash TEXT NOT NULL,manifest_digest TEXT NOT NULL,reviewed_row BLOB NOT NULL,event_id TEXT NOT NULL REFERENCES notice_intents(event_id),PRIMARY KEY(authority,row_id));`)
	return err
}
func validateNoticeAdoptionRow(row NoticeBacklogRow) error {
	if row.Kind != OutboxKindBrief || row.Adoption == nil || row.Provenance == "" || !validNoticeHash(row.EvidenceSHA256) || row.BriefID == "" || row.PublicPath == "" {
		return errors.New("owed notice lacks original reviewed provenance")
	}
	a := row.Adoption
	if a.DraftID == "" || a.SourceYAML == "" || a.Revision != NoticeHash(a.SourceYAML) {
		return errors.New("owed notice source identity/revision mismatch")
	}
	switch row.Classification {
	case "owed-first-publication":
		if a.Kind != "new" || !a.FirstPublication || a.OriginalHandoff == "" || a.L3 != nil {
			return errors.New("NEW adoption requires original first-publication handoff evidence")
		}
	case "owed-l3":
		if a.Kind != "l3" || a.FirstPublication || a.L3 == nil || a.L3.Source == "" || a.L3.Summary == "" || a.L3.BeforeYAML == "" || a.L3.QualifiedAt.IsZero() || !a.L3.PublicationValidated {
			return errors.New("L3 adoption requires original qualification evidence")
		}
	default:
		return errors.New("only reviewed owed briefs can be adopted")
	}
	return nil
}
func compareNoticeBacklog(tx *sql.Tx, b NoticeBootstrap, expected []OutboxRow) error {
	rows, err := tx.Query(`SELECT brief_id,kind,seq,brief_yaml FROM publish_outbox WHERE brief_id<>? AND kind<>? ORDER BY brief_id`, paidAdmissionID, paidAdmissionKind)
	if err != nil {
		return err
	}
	var actual []OutboxRow
	for rows.Next() {
		var r OutboxRow
		if err := rows.Scan(&r.ID, &r.Kind, &r.Seq, &r.Payload); err != nil {
			_ = rows.Close()
			return err
		}
		actual = append(actual, r)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return err
	}
	if len(actual) != len(b.Backlog) || len(actual) != len(expected) {
		return errors.New("adoption requires complete exact current outbox coverage")
	}
	byID := map[string]OutboxRow{}
	for _, r := range actual {
		byID[r.ID] = r
	}
	for _, r := range expected {
		a, ok := byID[r.ID]
		if !ok || a.ID != r.ID || a.Kind != r.Kind || a.Seq != r.Seq || a.Payload != r.Payload {
			return errors.New("outbox changed during baseline proof")
		}
		delete(byID, r.ID)
	}
	byID = map[string]OutboxRow{}
	for _, r := range actual {
		byID[r.ID] = r
	}
	for _, r := range b.Backlog {
		a, ok := byID[r.ID]
		if !ok || r.Kind != a.Kind || r.Seq != a.Seq || r.PayloadSHA256 != NoticeHash(a.Payload) {
			return errors.New("reviewed manifest differs from current frozen outbox")
		}
		delete(byID, r.ID)
	}
	return nil
}

// AdoptNoticeBacklogLocked is the storage half of Publisher.AdoptNoticeBacklog.
// The publisher holds LockPublication and verifies immutable Feed baseline and
// original qualification before entering this transaction. No provider/HTTP call
// occurs here. All current row bytes and owned source snapshots are checked again.
func (d *DB) AdoptNoticeBacklogLocked(authority, digest string, expected []OutboxRow, projections map[string]NoticePublicRevision) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := d.adoptNoticeBacklogTx(tx, authority, digest, expected, projections); err != nil {
		return err
	}
	return tx.Commit()
}
func (d *DB) InstallNoticeBootstrapAndAdoptLocked(b NoticeBootstrap, expected []OutboxRow, projections map[string]NoticePublicRevision) error {
	if NoticeManifestDigest(b, b.History) != b.ManifestDigest {
		return errors.New("canonical reviewed manifest digest mismatch")
	}
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := d.seedNoticeHistoryTx(tx, b, b.History); err != nil {
		return err
	}
	if err := d.adoptNoticeBacklogTx(tx, b.Authority, b.ManifestDigest, expected, projections); err != nil {
		return err
	}
	return tx.Commit()
}
func (d *DB) adoptNoticeBacklogTx(tx *sql.Tx, authority, digest string, expected []OutboxRow, projections map[string]NoticePublicRevision) error {
	if authority == "" || authority != d.NoticeCaptureAuthority() {
		return errors.New("adoption authority mismatch")
	}
	var raw []byte
	if err := tx.QueryRow(`SELECT bootstrap FROM notice_bootstrap WHERE authority=? AND manifest_digest=?`, authority, digest).Scan(&raw); err != nil {
		return err
	}
	var b NoticeBootstrap
	if err := json.Unmarshal(raw, &b); err != nil {
		return err
	}
	if !b.Complete || b.Authority != authority || b.ManifestDigest != digest || NoticeManifestDigest(b, b.History) != digest {
		return errors.New("adoption requires exact complete canonical manifest")
	}
	if err := compareNoticeBacklog(tx, b, expected); err != nil {
		return err
	}
	for _, row := range b.Backlog {
		if row.Classification == "unresolved" {
			return errors.New("unresolved backlog classification blocks adoption")
		}
		if row.Classification == "digest" || row.Classification == "already-public" {
			continue
		}
		if err := validateNoticeAdoptionRow(row); err != nil {
			return err
		}
		a := row.Adoption
		reviewed, _ := json.Marshal(row)
		var prior []byte
		var event string
		err := tx.QueryRow(`SELECT reviewed_row,event_id FROM notice_backlog_adoptions WHERE authority=? AND row_id=?`, authority, row.ID).Scan(&prior, &event)
		if err == nil {
			if !bytes.Equal(reviewed, prior) {
				return errors.New("immutable backlog adoption mismatch")
			}
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var source, status string
		var last sql.NullTime
		if err := tx.QueryRow(`SELECT brief_yaml,status,last_l3_dispatch FROM drafts WHERE id=?`, a.DraftID).Scan(&source, &status, &last); err != nil {
			return err
		}
		if source != a.SourceYAML || (status != StatusApproved && status != StatusPending) {
			return errors.New("adopted source changed or lost editorial ownership")
		}
		if last.Valid {
			if a.Kind == "new" {
				return errors.New("previously dispatched source cannot be reclassified NEW")
			}
			if a.L3 == nil || !last.Time.Before(a.L3.QualifiedAt) || a.L3.LastAcceptedAt == nil || !last.Time.Equal(*a.L3.LastAcceptedAt) {
				return errors.New("original L3 cooldown provenance differs from saved acceptance")
			}
		}
		projection, ok := projections[row.ID]
		if !ok || projection.BriefID != row.BriefID || projection.PublicPath != row.PublicPath || !validNoticeHash(projection.Ref.SHA256) || projection.Ref.Size <= 0 || projection.EquivalentSource == nil {
			return errors.New("verified adoption public revision missing")
		}
		var attempts int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM notice_intents i JOIN notice_delivery d USING(event_id) LEFT JOIN notice_bindings b USING(event_id) WHERE (d.attempts>0 OR d.state='accepted') AND (i.revision=? OR (json_extract(b.binding,'$.BriefID')=? AND json_extract(b.binding,'$.PublicPath')=? AND (?='new' OR (json_extract(b.binding,'$.Ref.sha256')=? AND json_extract(b.binding,'$.Ref.size')=?))))`, a.Revision, projection.BriefID, projection.PublicPath, a.Kind, projection.Ref.SHA256, projection.Ref.Size).Scan(&attempts); err != nil {
			return err
		}
		if attempts != 0 {
			return errors.New("HTTP-attempted source revision cannot acquire replacement event ID")
		}
		// Owners/epochs and YAML formatting cannot erase an attempted public event.
		// The callback is a pure publisher projection; no I/O occurs in this transaction.
		priorRows, err := tx.Query(`SELECT i.source_yaml FROM notice_intents i JOIN notice_delivery d USING(event_id) JOIN notice_bindings b USING(event_id) WHERE (d.attempts>0 OR d.state='accepted') AND json_extract(b.binding,'$.BriefID')=? AND json_extract(b.binding,'$.PublicPath')=?`, projection.BriefID, projection.PublicPath)
		if err != nil {
			return err
		}
		for priorRows.Next() {
			var priorSource string
			if err := priorRows.Scan(&priorSource); err != nil {
				_ = priorRows.Close()
				return err
			}
			same, err := projection.EquivalentSource(priorSource)
			if err != nil {
				_ = priorRows.Close()
				return err
			}
			if same {
				_ = priorRows.Close()
				return errors.New("HTTP-attempted equivalent public source cannot acquire replacement event ID")
			}
		}
		err = priorRows.Err()
		_ = priorRows.Close()
		if err != nil {
			return err
		}

		summary, sourceName := "", ""
		if a.L3 != nil {
			summary, sourceName = a.L3.Summary, a.L3.Source
		}
		origin := NoticeHash(string(reviewed))
		event, err = d.insertNoticeIntentOrigin(tx, a.DraftID, a.SourceYAML, a.Kind, summary, sourceName, origin)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE notice_delivery SET state='skipped',reason='covered by reviewed backlog adoption' WHERE state='awaiting-publication' AND event_id<>? AND event_id IN(SELECT event_id FROM notice_intents WHERE authority=? AND draft_id=? AND revision=?)`, event, authority, a.DraftID, a.Revision); err != nil {
			return err
		}
		if err := insertPublicationIntent(tx, a.DraftID, a.SourceYAML, "", status == StatusPending); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO notice_backlog_adoptions(authority,row_id,row_kind,row_seq,payload_hash,manifest_digest,reviewed_row,event_id) VALUES(?,?,?,?,?,?,?,?)`, authority, row.ID, row.Kind, row.Seq, row.PayloadSHA256, digest, reviewed, event); err != nil {
			return err
		}
	}
	return nil
}
func (d *DB) NoticeAdoptionForEvent(event string) (*NoticeBacklogRow, error) {
	var raw []byte
	err := d.db.QueryRow(`SELECT reviewed_row FROM notice_backlog_adoptions WHERE authority=? AND event_id=?`, d.NoticeCaptureAuthority(), event).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var row NoticeBacklogRow
	if err := json.Unmarshal(raw, &row); err != nil {
		return nil, err
	}
	return &row, nil
}
func (d *DB) AdoptedNoticeIntentsForOutbox(row OutboxRow) ([]NoticeIntent, error) {
	rows, err := d.db.Query(`SELECT i.draft_id,i.source_yaml FROM notice_backlog_adoptions a JOIN notice_intents i USING(event_id) WHERE a.authority=? AND a.row_id=? AND a.row_kind=? AND a.row_seq=? AND a.payload_hash=?`, d.NoticeCaptureAuthority(), row.ID, row.Kind, row.Seq, NoticeHash(row.Payload))
	if err != nil {
		return nil, err
	}
	type source struct{ id, yaml string }
	var sources []source
	for rows.Next() {
		var s source
		if err := rows.Scan(&s.id, &s.yaml); err != nil {
			_ = rows.Close()
			return nil, err
		}
		sources = append(sources, s)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return nil, err
	}
	var out []NoticeIntent
	for _, s := range sources {
		ns, err := d.NoticeIntentsForRevision(s.id, s.yaml)
		if err != nil {
			return nil, err
		}
		for _, n := range ns {
			adopted, err := d.NoticeAdoptionForEvent(n.EventID)
			if err != nil {
				return nil, err
			}
			if adopted != nil {
				out = append(out, n)
			}
		}
	}
	return out, nil
}
func (d *DB) noticeAdoptionReady(authority, digest string, row NoticeBacklogRow) error {
	expected, _ := json.Marshal(row)
	var raw []byte
	if err := d.db.QueryRow(`SELECT reviewed_row FROM notice_backlog_adoptions WHERE authority=? AND row_id=? AND manifest_digest=?`, authority, row.ID, digest).Scan(&raw); err != nil {
		return fmt.Errorf("backlog %s requires reviewed adoption: %w", row.ID, err)
	}
	if !bytes.Equal(raw, expected) {
		return errors.New("adoption differs from activation manifest")
	}
	return nil
}

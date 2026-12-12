package storage

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

func servedAttempt(t *testing.T, d *DB, id string) *PublicationAttempt {
	t.Helper()
	a, e := d.BeginPublicationAttempt("feed", id, strings.Repeat("b", 64), nil)
	if e != nil {
		t.Fatal(e)
	}
	a.Digest = strings.Repeat("c", 64)
	if e = d.SealPublicationAttempt(a.ID, []byte(`{}`), a.Digest); e != nil {
		t.Fatal(e)
	}
	if e = d.MarkPublicationUnknown(a.ID); e != nil {
		t.Fatal(e)
	}
	a.Receipt, _ = json.Marshal(feedstore.CommitOutcome{Status: "committed", Root: feedstore.Ref{SHA256: strings.Repeat("d", 64), Size: 100}, Sequence: 1})
	if e = d.ConfirmPublicationAttempt(a.ID, a.Receipt); e != nil {
		t.Fatal(e)
	}
	a.State = "committed"
	return a
}
func TestServedAdmissionPersistsBeforeCompleteAndSurvivesTokenRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "served.db")
	d, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	hold := admissionHold()
	token, e := d.SavePaidAdmission(hold, "")
	if e != nil {
		t.Fatal(e)
	}
	a := servedAttempt(t, d, "served")
	token, e = d.SavePaidServedReceipt(token, a)
	if e != nil {
		t.Fatal(e)
	}
	incident, receipts, e := d.LoadPaidServedReceipts()
	if e != nil || incident == "" || len(receipts) != 1 {
		t.Fatalf("receipt absent %s %+v %v", incident, receipts, e)
	}
	hold.Failures++
	rotated, e := d.SavePaidAdmission(hold, token)
	if e != nil || rotated == token {
		t.Fatalf("rotate %v", e)
	}
	if ok, e := d.ClearPaidAdmissionIfDrained(rotated); e != nil || ok {
		t.Fatalf("legacy clear accepted owed: %v %v", ok, e)
	}
	if e = d.CompletePublicationAttempt(a.ID); e != nil {
		t.Fatal(e)
	}
	if e = d.Close(); e != nil {
		t.Fatal(e)
	}
	d, e = Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	got, rs, e := d.LoadPaidServedReceipts()
	if e != nil || got != incident || len(rs) != 1 || rs[0] != receipts[0] {
		t.Fatalf("lost served receipt %q %+v %v", got, rs, e)
	}
	if ok, e := d.ClearPaidServedAdmissionIfDrained(token, incident); e != nil || ok {
		t.Fatalf("stale token cleared: %v %v", ok, e)
	}
	if ok, e := d.ClearPaidServedAdmissionIfDrained(rotated, incident); e != nil || !ok {
		t.Fatalf("exact served clear: %v %v", ok, e)
	}
	next, e := d.SavePaidAdmission(hold, "")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = d.SavePaidServedReceipt(next, a); e == nil {
		t.Fatal("historical complete receipt accepted into new incident")
	}
	if ok, e := d.ClearPaidServedAdmissionIfDrained(next, incident); e != nil || ok {
		t.Fatalf("old incident cleared new: %v %v", ok, e)
	}
}
func TestServedAdmissionRequiresCurrentExactAttemptAndDrain(t *testing.T) {
	for _, kind := range []string{"fingerprint", "digest", "receipt", "pending", "intent", "incomplete"} {
		t.Run(kind, func(t *testing.T) {
			d := admissionDB(t)
			token, e := d.SavePaidAdmission(admissionHold(), "")
			if e != nil {
				t.Fatal(e)
			}
			a := servedAttempt(t, d, "current")
			copy := *a
			switch kind {
			case "fingerprint":
				copy.Fingerprint = strings.Repeat("e", 64)
			case "digest":
				copy.Digest = strings.Repeat("e", 64)
			case "receipt":
				copy.Receipt = []byte(`{}`)
			}
			token, e = d.SavePaidServedReceipt(token, &copy)
			if kind == "fingerprint" || kind == "digest" || kind == "receipt" {
				if e == nil {
					t.Fatal("mismatched attempt persisted")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			incident, _, e := d.LoadPaidServedReceipts()
			if e != nil {
				t.Fatal(e)
			}
			if kind != "incomplete" {
				if e = d.CompletePublicationAttempt(a.ID); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "pending" {
				_, e = d.UpsertPublishOutbox("unrelated", OutboxKindBrief, "body")
			}
			if kind == "intent" {
				_, e = d.db.Exec(`INSERT INTO drafts(id,source,brief_yaml,created_at) VALUES('draft','source','body','now'); INSERT INTO publication_intents(draft_id,brief_yaml,created_at) VALUES('draft','body','now')`)
			}
			if e != nil {
				t.Fatal(e)
			}
			if ok, e := d.ClearPaidServedAdmissionIfDrained(token, incident); e != nil || ok {
				t.Fatalf("unsafe clear %v %v", ok, e)
			}
		})
	}
}

func TestServedAdmissionFencePrecedesRemoteCommit(t *testing.T) {
	d := admissionDB(t)
	token, e := d.SavePaidAdmission(admissionHold(), "")
	if e != nil {
		t.Fatal(e)
	}
	fenced, e := d.RequirePaidServedAdmission(token)
	if e != nil || fenced == token {
		t.Fatalf("fence missing %v", e)
	}
	incident, receipts, e := d.LoadPaidServedReceipts()
	if e != nil || incident == "" || len(receipts) != 0 {
		t.Fatalf("invalid precommit fence %s %+v %v", incident, receipts, e)
	}
	if ok, e := d.ClearPaidAdmissionIfDrained(fenced); e != nil || ok {
		t.Fatalf("legacy release bypassed precommit fence %v %v", ok, e)
	}
	var payload string
	if e = d.db.QueryRow(`SELECT brief_yaml FROM publish_outbox WHERE brief_id=?`, paidAdmissionID).Scan(&payload); e != nil {
		t.Fatal(e)
	}
	var old struct {
		Nonce string             `json:"nonce"`
		Hold  paidadmission.Hold `json:"hold"`
	}
	decoder := json.NewDecoder(strings.NewReader(payload))
	decoder.DisallowUnknownFields()
	if e = decoder.Decode(&old); e == nil {
		t.Fatal("v0.5.0 strict marker reader accepted served fence")
	}
}

func TestServedAdmissionProvisionalCleanupRequiresExactAbortedAttempt(t *testing.T) {
	for _, kind := range []string{"aborted", "sealed", "unknown", "committed", "complete", "pending", "intent", "wrong-token", "wrong-incident", "rotation", "preexisting", "owed"} {
		t.Run(kind, func(t *testing.T) {
			d := admissionDB(t)
			hold := admissionHold()
			a, err := d.BeginPublicationAttempt("feed", "provisional", hold.Sink, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err = d.SealPublicationAttempt(a.ID, []byte(`{}`), strings.Repeat("a", 64)); err != nil {
				t.Fatal(err)
			}
			var token string
			if kind == "preexisting" {
				token, err = d.SavePaidAdmission(hold, "")
				if err == nil {
					token, err = d.RequirePaidServedAdmission(token)
				}
			} else {
				token, err = d.CreatePaidServedAdmission(hold, a.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			incident, _, err := d.LoadPaidServedReceipts()
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "sealed":
			case "unknown":
				err = d.MarkPublicationUnknown(a.ID)
			case "committed", "complete", "owed":
				err = d.MarkPublicationUnknown(a.ID)
				outcome, _ := json.Marshal(feedstore.CommitOutcome{Status: "committed", Root: feedstore.Ref{SHA256: strings.Repeat("d", 64), Size: 100}, Sequence: 1})
				if err == nil {
					err = d.ConfirmPublicationAttempt(a.ID, outcome)
				}
				a.State = "committed"
				a.Digest = strings.Repeat("a", 64)
				a.Receipt = outcome
				if kind == "owed" && err == nil {
					token, err = d.SavePaidServedReceipt(token, a)
				}
				if kind != "committed" && err == nil {
					err = d.CompletePublicationAttempt(a.ID)
				}
			default:
				err = d.AbortPublicationAttempt(a.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "pending":
				_, err = d.UpsertPublishOutbox("pending", OutboxKindBrief, "body")
			case "intent":
				_, err = d.db.Exec(`INSERT INTO drafts(id,source,brief_yaml,created_at) VALUES('draft','source','body','now'); INSERT INTO publication_intents(draft_id,brief_yaml,created_at) VALUES('draft','body','now')`)
			case "wrong-token":
				token = strings.Repeat("f", 64)
			case "wrong-incident":
				incident = strings.Repeat("f", 64)
			case "rotation":
				hold.Failures++
				token, err = d.SavePaidAdmission(hold, token)
			}
			if err != nil {
				t.Fatal(err)
			}
			cleared, err := d.ClearProvisionalPaidServedAdmissionIfDrained(token, incident)
			want := kind == "aborted" || kind == "rotation"
			if err != nil || cleared != want {
				t.Fatalf("unsafe or stranded cleanup: cleared=%v want=%v err=%v", cleared, want, err)
			}
		})
	}
}

func TestServedAdmissionProvisionalCreationIsAtomicAndBoundToAttempt(t *testing.T) {
	d := admissionDB(t)
	hold := admissionHold()
	if _, err := d.CreatePaidServedAdmission(hold, "missing"); err == nil {
		t.Fatal("created fence without journal attempt")
	}
	if h, _, err := d.LoadPaidAdmission(); err != nil || h != nil {
		t.Fatalf("failed creation left partial marker: %+v %v", h, err)
	}
	a, err := d.BeginPublicationAttempt("feed", "preparing", hold.Sink, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.CreatePaidServedAdmission(hold, a.ID); err == nil {
		t.Fatal("created fence for unsealed preparation")
	}
	if err = d.SealPublicationAttempt(a.ID, []byte(`{}`), strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	token, err := d.CreatePaidServedAdmission(hold, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	w, current, err := loadPaidAdmission(d.db)
	if err != nil || w == nil || w.Served == nil || w.Served.ProvisionalAttempt != a.ID || current != token {
		t.Fatalf("initial marker/envelope ownership not atomic: %+v %v", w, err)
	}
	if _, err = d.CreatePaidServedAdmission(hold, a.ID); err == nil {
		t.Fatal("insert-only creation overwrote existing marker")
	}
	if ok, err := d.ClearPaidAdmissionIfDrained(token); err != nil || ok {
		t.Fatalf("legacy release accepted provisional fence: %v %v", ok, err)
	}
}

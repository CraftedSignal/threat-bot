package storage

import (
	"errors"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func admissionDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(filepath.Join(t.TempDir(), "admission.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// Normal data APIs must never consume the reserved control identity, including
// malformed rows: initialization diagnoses them without ordinary cleanup loss.
func TestAdmissionControlIsNotPublicationData(t *testing.T) {
	const id = "control:paid-admission:v1"
	const kind = "paid_admission"
	for _, r := range []OutboxRow{{ID: id, Kind: kind}, {ID: id, Kind: OutboxKindBrief}, {ID: "wrong-control-id", Kind: kind}} {
		t.Run(r.ID+"/"+r.Kind, func(t *testing.T) {
			d := admissionDB(t)
			if _, err := d.UpsertPublishOutbox(r.ID, r.Kind, "{}"); err == nil {
				t.Error("normal enqueue accepted reserved control identity")
			}
			_, err := d.db.Exec(`INSERT OR REPLACE INTO publish_outbox(brief_id,kind,brief_yaml,seq,enqueued_at) VALUES(?,?,?,1,'')`, r.ID, r.Kind, "{}")
			if err != nil {
				t.Fatal(err)
			}
			rows, err := d.ListPublishOutbox()
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 0 {
				t.Errorf("control leaked as data: %+v", rows)
			}
			if _, err = d.UpsertPublishOutbox(r.ID, OutboxKindBrief, "overwrite"); err == nil {
				t.Error("normal enqueue overwrote existing reserved control")
			}
			r.Seq = 1
			r.Payload = "{}"
			if _, err = d.BeginPublicationAttempt("feed", "attempt", "sink", []OutboxRow{r}); err == nil {
				t.Error("control entered frozen publication rows")
			}
			if err = d.DeletePublishOutboxIfSeq(r.ID, r.Seq); err == nil {
				t.Error("sequence cleanup accepted control")
			}
			if err = d.DeletePublishOutboxExact(r); err == nil {
				t.Error("exact cleanup accepted control")
			}
			if ok, err := d.ReplacePublishOutboxExact(r, "changed"); ok || err == nil {
				t.Error("normal replacement accepted control")
			}
			var n int
			if err = d.db.QueryRow(`SELECT COUNT(*) FROM publish_outbox WHERE brief_id=?`, r.ID).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Error("control lost through normal lifecycle")
			}
		})
	}
}

func admissionHold() paidadmission.Hold {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	return paidadmission.Hold{Version: 1, Sink: strings.Repeat("a", 64), Since: now, RetryAt: now.Add(time.Minute), Failures: 1}
}

func TestPaidAdmissionHoldSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reopen.db")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	want := admissionHold()
	token, err := d.SavePaidAdmission(want, "")
	if err != nil {
		t.Fatal(err)
	}
	if token == "" {
		t.Fatal("missing CAS token")
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	d, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	got, gotToken, err := d.LoadPaidAdmission()
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || *got != want || gotToken != token {
		t.Fatalf("lost durable hold: %+v token=%q", got, gotToken)
	}
	rows, err := d.ListPublishOutbox()
	if err != nil || len(rows) != 0 {
		t.Fatalf("marker entered data: %v %v", rows, err)
	}
}

func TestPaidAdmissionCASDoesNotClearNewerHold(t *testing.T) {
	d := admissionDB(t)
	hold := admissionHold()
	old, err := d.SavePaidAdmission(hold, "")
	if err != nil {
		t.Fatal(err)
	}
	hold.Failures++
	hold.RetryAt = hold.RetryAt.Add(time.Minute)
	newer, err := d.SavePaidAdmission(hold, old)
	if err != nil {
		t.Fatal(err)
	}
	if newer == old {
		t.Fatal("updated payload reused token")
	}
	if _, err = d.SavePaidAdmission(hold, old); err == nil {
		t.Fatal("stale update accepted")
	}
	if _, err = d.SavePaidAdmission(hold, ""); err == nil {
		t.Fatal("insert overwrote hold")
	}
	if ok, err := d.ClearPaidAdmissionIfDrained(old); err != nil || ok {
		t.Fatalf("old token cleared: %v %v", ok, err)
	}
	got, token, err := d.LoadPaidAdmission()
	if err != nil || got == nil || token != newer {
		t.Fatalf("newer hold lost: %v %s %v", got, token, err)
	}
	if ok, err := d.ClearPaidAdmissionIfDrained(newer); err != nil || !ok {
		t.Fatalf("exact clear: %v %v", ok, err)
	}
	// Identical payload and reused seq must still represent a NEW incident.
	next, err := d.SavePaidAdmission(hold, "")
	if err != nil {
		t.Fatal(err)
	}
	if next == newer {
		t.Fatal("new incident reused old exact token")
	}
	if ok, err := d.ClearPaidAdmissionIfDrained(newer); err != nil || ok {
		t.Fatalf("old incident cleared new: %v %v", ok, err)
	}
}

func TestPaidAdmissionPendingWorkPreventsClear(t *testing.T) {
	for _, kind := range []string{"data", "intent", "preparing", "sealed", "unknown", "committed", "complete", "aborted"} {
		t.Run(kind, func(t *testing.T) {
			d := admissionDB(t)
			token, err := d.SavePaidAdmission(admissionHold(), "")
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "data":
				_, err = d.UpsertPublishOutbox("brief", OutboxKindBrief, "body")
			case "intent":
				_, err = d.db.Exec(`INSERT INTO drafts(id,source,brief_yaml,created_at) VALUES('draft','source','body','now')`)
				if err == nil {
					_, err = d.db.Exec(`INSERT INTO publication_intents(draft_id,brief_yaml,created_at) VALUES('draft','body','now')`)
				}
			default:
				_, err = d.db.Exec(`INSERT INTO publication_attempts(id,namespace,fingerprint,render_time,state,frozen_rows) VALUES('attempt','feed','sink','now',?,'[]')`, kind)
			}
			if err != nil {
				t.Fatal(err)
			}
			ok, err := d.ClearPaidAdmissionIfDrained(token)
			if err != nil {
				t.Fatal(err)
			}
			terminal := kind == "complete" || kind == "aborted"
			if ok != terminal {
				t.Fatalf("clear with %s: %v", kind, ok)
			}
			got, _, err := d.LoadPaidAdmission()
			if err != nil {
				t.Fatal(err)
			}
			if (got == nil) != terminal {
				t.Fatalf("hold lost with %s", kind)
			}
		})
	}
}

func TestPaidAdmissionUnknownOrMalformedRecordFailsClosed(t *testing.T) {
	for _, tc := range []struct{ id, kind, payload string }{
		{"control:paid-admission:v1", "paid_admission", "{"},
		{"control:paid-admission:v1", "brief", "{}"},
		{"other", "paid_admission", "{}"},
		{"control:paid-admission:v1", "paid_admission", strings.Repeat("x", 2049)},
		{"control:paid-admission:v1", "paid_admission", `{"nonce":"` + strings.Repeat("a", 64) + `","hold":{"Version":2}}`},
	} {
		t.Run(tc.id+"/"+tc.payload[:1], func(t *testing.T) {
			d := admissionDB(t)
			_, err := d.db.Exec(`INSERT INTO publish_outbox(brief_id,kind,brief_yaml,seq,enqueued_at) VALUES(?,?,?,1,'')`, tc.id, tc.kind, tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = d.LoadPaidAdmission(); err == nil {
				t.Fatal("malformed hold treated as open")
			}
			if ok, err := d.ClearPaidAdmissionIfDrained("stale"); err == nil || ok {
				t.Fatal("malformed hold cleared/ignored")
			}
			if _, err = d.SavePaidAdmission(admissionHold(), ""); err == nil {
				t.Fatal("malformed hold overwritten")
			}
			rows, err := d.ListPublishOutbox()
			if err != nil || len(rows) != 0 {
				t.Fatalf("malformed control leaked: %v %v", rows, err)
			}
			var n int
			if err = d.db.QueryRow(`SELECT COUNT(*) FROM publish_outbox`).Scan(&n); err != nil || n != 1 {
				t.Fatalf("malformed marker deleted: %d %v", n, err)
			}
		})
	}
	d := admissionDB(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.LoadPaidAdmission(); err == nil {
		t.Fatal("closed DB treated as open")
	}
	if ok, err := d.ClearPaidAdmissionIfDrained("stale"); ok || err == nil {
		t.Fatal("closed DB clear succeeded")
	}
}

func TestPaidAdmissionConcurrentFirstInsert(t *testing.T) {
	d := admissionDB(t)
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := d.SavePaidAdmission(admissionHold(), ""); results <- err }()
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		} else if !errors.Is(err, ErrPaidAdmissionConflict) {
			t.Fatalf("unexpected conflict: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d first inserts won", wins)
	}
}

func TestPaidAdmissionNewIncidentCannotReuseClearedToken(t *testing.T) {
	d := admissionDB(t)
	hold := admissionHold()
	old, err := d.SavePaidAdmission(hold, "")
	if err != nil {
		t.Fatal(err)
	}
	var oldSeq int64
	if err = d.db.QueryRow(`SELECT seq FROM publish_outbox`).Scan(&oldSeq); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.ClearPaidAdmissionIfDrained(old); err != nil || !ok {
		t.Fatalf("clear: %v %v", ok, err)
	}
	newer, err := d.SavePaidAdmission(hold, "")
	if err != nil {
		t.Fatal(err)
	}
	var newSeq int64
	if err = d.db.QueryRow(`SELECT seq FROM publish_outbox`).Scan(&newSeq); err != nil {
		t.Fatal(err)
	}
	if newSeq != oldSeq {
		t.Fatalf("fixture did not reuse sequence: %d != %d", newSeq, oldSeq)
	}
	if newer == old {
		t.Fatal("same-payload incident with reused sequence reused cleared token")
	}
	if ok, err := d.ClearPaidAdmissionIfDrained(old); err != nil || ok {
		t.Fatalf("stale incident cleared: %v %v", ok, err)
	}
}

func TestPaidAdmissionStrictWireAndInvalidHolds(t *testing.T) {
	d := admissionDB(t)
	hold := admissionHold()
	token, err := d.SavePaidAdmission(hold, "")
	if err != nil {
		t.Fatal(err)
	}
	var raw string
	if err = d.db.QueryRow(`SELECT brief_yaml FROM publish_outbox`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{
		strings.Replace(raw, `"version":1`, `"version":2`, 1),
		strings.Replace(raw, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(raw, `"failures":1`, `"failures":0`, 1),
		strings.TrimSuffix(raw, "}") + `,"unknown":true}`,
	} {
		if _, err = d.db.Exec(`UPDATE publish_outbox SET brief_yaml=?`, payload); err != nil {
			t.Fatal(err)
		}
		if _, _, err = d.LoadPaidAdmission(); err == nil {
			t.Fatal("unsupported/ambiguous record accepted")
		}
		if ok, err := d.ClearPaidAdmissionIfDrained(token); err == nil || ok {
			t.Fatal("unsupported record cleared")
		}
	}
	if _, err = d.db.Exec(`UPDATE publish_outbox SET brief_yaml=?`, raw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []paidadmission.Hold{
		{Version: 2, Sink: hold.Sink, Since: hold.Since, RetryAt: hold.RetryAt, Failures: 1},
		{Version: 1, Sink: "credential", Since: hold.Since, RetryAt: hold.RetryAt, Failures: 1},
		{Version: 1, Sink: hold.Sink, Since: hold.Since, RetryAt: hold.Since.Add(-time.Minute), Failures: 1},
	} {
		if _, err = d.SavePaidAdmission(bad, token); err == nil {
			t.Fatal("invalid hold persisted")
		}
	}
	if _, err = d.db.Exec(`INSERT INTO publish_outbox(brief_id,kind,brief_yaml,seq,enqueued_at) VALUES('other','paid_admission',?,2,'')`, raw); err != nil {
		t.Fatal(err)
	}
	if _, _, err = d.LoadPaidAdmission(); err == nil {
		t.Fatal("multiple control records accepted")
	}
}

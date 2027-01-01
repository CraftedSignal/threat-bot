package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/failures"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
)

type classedTestErr struct{ class string }

func (e *classedTestErr) Error() string                   { return "hidden " + e.class }
func (e *classedTestErr) PublicationFailureClass() string { return e.class }
func (e *classedTestErr) Unwrap() error                   { return errors.New("github 403 detail") }

type logLine map[string]any

func heldLogFixture(t *testing.T, held bool) (*Pipeline, *paidadmission.Gate, *time.Time, func() []logLine) {
	t.Helper()
	var buf bytes.Buffer
	gate := paidadmission.New()
	if !held {
		gate.Release()
	}
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	logger, clock := slog.New(slog.NewJSONHandler(&buf, nil)), func() time.Time { return now }
	p := &Pipeline{admission: gate, logger: logger, now: clock, failures: failures.New(failures.Config{Logger: logger, Now: clock})}
	return p, gate, &now, func() []logLine {
		var out []logLine
		for _, raw := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
			if len(raw) == 0 {
				continue
			}
			var l logLine
			if err := json.Unmarshal(raw, &l); err != nil {
				t.Fatal(err)
			}
			out = append(out, l)
		}
		buf.Reset()
		return out
	}
}

func expectOne(t *testing.T, lines []logLine, level, msg string) logLine {
	t.Helper()
	if len(lines) != 1 || lines[0]["level"] != level || lines[0]["msg"] != msg {
		t.Fatalf("want one %s %q, got %v", level, msg, lines)
	}
	return lines[0]
}

const deferredMsg = "publication backpressure; paid work deferred"

func TestHeldFailureLogging(t *testing.T) {
	quota := &classedTestErr{"repository_size_quota"}
	p, gate, now, read := heldLogFixture(t, true)

	l := expectOne(t, func() []logLine {
		p.logPublicationFailure(PublicationFlush, "held bundle flush failed", quota)
		return read()
	}(), "ERROR", "held bundle flush failed")
	if l["error_class"] != "repository_size_quota" || l["publication_held"] != true || l["cause"] != "github 403 detail" || l["error"] != quota.Error() {
		t.Fatalf("fields: %v", l)
	}

	*now = now.Add(time.Hour)
	p.logPublicationFailure(PublicationFlush, "held bundle flush failed", quota)
	l = expectOne(t, read(), "INFO", deferredMsg)
	if l["error_class"] != "repository_size_quota" || l["error"] == nil {
		t.Fatalf("fields: %v", l)
	}

	p.logPublicationFailure(PublicationFlush, "held bundle flush failed", &classedTestErr{"github_http_401"})
	expectOne(t, read(), "ERROR", "held bundle flush failed")

	*now = now.Add(heldFailureReminder)
	p.logPublicationFailure(PublicationFlush, "held bundle flush failed", &classedTestErr{"github_http_401"})
	expectOne(t, read(), "ERROR", "held bundle flush failed")

	p.logPublicationFailure(PublicationFlush, "x", paidadmission.ErrDeferred)
	l = expectOne(t, read(), "INFO", deferredMsg)
	if _, ok := l["error"]; ok {
		t.Fatalf("pure deferral logged an error: %v", l)
	}

	// A joined real failure is not a pure deferral (same class, still within interval -> INFO with error).
	p.logPublicationFailure(PublicationFlush, "x", errors.Join(paidadmission.ErrDeferred, &classedTestErr{"github_http_401"}))
	l = expectOne(t, read(), "INFO", deferredMsg)
	if l["error"] == nil {
		t.Fatalf("joined failure lost its error: %v", l)
	}
	*now = now.Add(heldFailureReminder)
	p.logPublicationFailure(PublicationFlush, "x", errors.Join(paidadmission.ErrDeferred, errors.New("boom")))
	expectOne(t, read(), "ERROR", "x")

	// A new hold reports immediately, even when nothing was logged while the
	// gate was open (a retry succeeds and the next flush in the same cycle fails).
	gate.Release()
	gate.Hold()
	p.logPublicationFailure(PublicationFlush, "held bundle flush failed", &classedTestErr{"github_http_401"})
	expectOne(t, read(), "ERROR", "held bundle flush failed")
}

// A new hold reports its first failure without waiting for the reminder, but a
// hold that reopens right after an ERROR for the same class does not raise one
// per reopening.
func TestHeldFailureNewHoldReportsOncePerHour(t *testing.T) {
	p, gate, now, read := heldLogFixture(t, true)
	e := &classedTestErr{"a"}
	p.logPublicationFailure(PublicationFlush, "m", e)
	expectOne(t, read(), "ERROR", "m")

	gate.Release()
	p.logPublicationFailure(PublicationFlush, "m", fmt.Errorf("open: %w", e))
	expectOne(t, read(), "WARN", "m") // not held: the failure record decides

	for range 3 {
		*now = now.Add(10 * time.Minute)
		gate.Release()
		gate.Hold()
		p.logPublicationFailure(PublicationFlush, "m", e)
		if l := expectOne(t, read(), "INFO", deferredMsg); l["error"] == nil {
			t.Fatalf("quiet line lost its cause: %v", l)
		}
	}
	// Still the same reopened hold; an hour after the last ERROR it reports.
	*now = now.Add(heldFailureNewHold - 30*time.Minute)
	p.logPublicationFailure(PublicationFlush, "m", e)
	expectOne(t, read(), "ERROR", "m")
	// Within one hold only the reminder repeats it.
	*now = now.Add(heldFailureNewHold)
	p.logPublicationFailure(PublicationFlush, "m", e)
	expectOne(t, read(), "INFO", deferredMsg)
}

// Shutdown cancels an attempt; that is not a publication failure.
func TestHeldFailureIgnoresShutdownCancellation(t *testing.T) {
	p, _, _, read := heldLogFixture(t, true)
	p.logPublicationFailure(PublicationFlush, "held bundle flush failed", fmt.Errorf("flush: %w", context.Canceled))
	if l := expectOne(t, read(), "INFO", deferredMsg); l["error"] == nil {
		t.Fatalf("cancellation lost its cause: %v", l)
	}
	p.logPublicationFailure(PublicationFlush, "held bundle flush failed", &classedTestErr{"unclassified"})
	expectOne(t, read(), "ERROR", "held bundle flush failed")
}

// heldPublisher scripts what the hold's retry returns to the pipeline.
type heldPublisher struct{ retry error }

func (*heldPublisher) Publish(string) error                       { return nil }
func (*heldPublisher) Flush() error                               { return paidadmission.ErrDeferred }
func (h *heldPublisher) RetryPaidAdmission(context.Context) error { return h.retry }

// The real caller: Process retries the held publication and must report what
// that retry returned.
func TestProcessReportsHeldRetryFailure(t *testing.T) {
	base, client, _ := newReadinessPipeline(t)
	var buf bytes.Buffer
	publisher := &heldPublisher{retry: &classedTestErr{"repository_size_quota"}}
	p := New(Config{DB: base.db, LLMClient: client, QualityThreshold: 1, Logger: slog.New(slog.NewJSONHandler(&buf, nil)),
		PaidAdmission: paidadmission.New(), Publisher: publisher, AutoPublish: true, RetryBackoff: -1})
	levels := func() (out []string) {
		for _, raw := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
			var l logLine
			if len(raw) == 0 || json.Unmarshal(raw, &l) != nil {
				continue
			}
			if l["msg"] == "held bundle flush failed" || l["msg"] == deferredMsg {
				out = append(out, fmt.Sprint(l["level"], " ", l["msg"], " class=", l["error_class"]))
			}
		}
		buf.Reset()
		return out
	}
	process := func() {
		t.Helper()
		if err := p.Process(context.Background(), nil); !errors.Is(err, paidadmission.ErrDeferred) {
			t.Fatalf("held cycle: %v", err)
		}
	}

	process()
	if got := levels(); len(got) != 1 || got[0] != "ERROR held bundle flush failed class=repository_size_quota" {
		t.Fatalf("first held failure: %v", got)
	}
	process()
	if got := levels(); len(got) != 1 || got[0] != "INFO "+deferredMsg+" class=repository_size_quota" {
		t.Fatalf("repeated held failure: %v", got)
	}
	publisher.retry = paidadmission.ErrDeferred
	process()
	if got := levels(); len(got) != 1 || got[0] != "INFO "+deferredMsg+" class=<nil>" {
		t.Fatalf("retry that is not due: %v", got)
	}
	publisher.retry = &classedTestErr{"github_http_401"}
	process()
	if got := levels(); len(got) != 1 || got[0] != "ERROR held bundle flush failed class=github_http_401" {
		t.Fatalf("held failure with a new cause: %v", got)
	}
}

func TestUnheldFailureIsAnErrorOnceItPersists(t *testing.T) {
	p, _, now, read := heldLogFixture(t, false)
	for range 2 {
		p.logPublicationFailure(PublicationFlush, "bundle flush failed", errors.New("boom"))
		expectOne(t, read(), "WARN", "bundle flush failed")
		*now = now.Add(time.Hour)
	}
	p.logPublicationFailure(PublicationFlush, "bundle flush failed", errors.New("boom"))
	l := expectOne(t, read(), "ERROR", "bundle flush failed")
	if l["error"] != "boom" || l["error_class"] != "unclassified" {
		t.Fatalf("fields: %v", l)
	}
	if _, ok := l["publication_held"]; ok {
		t.Fatal("unheld failure marked held")
	}
}

// Alternating causes must not raise an ERROR on every retry: each class is
// reported once per reminder interval.
func TestHeldFailureAlternatingClassesStayQuietBetweenReminders(t *testing.T) {
	p, _, now, read := heldLogFixture(t, true)
	quota, auth := &classedTestErr{"repository_size_quota"}, &classedTestErr{"github_http_401"}
	for _, e := range []error{quota, auth} {
		p.logPublicationFailure(PublicationFlush, "held bundle flush failed", e)
		expectOne(t, read(), "ERROR", "held bundle flush failed")
	}
	for range 3 {
		*now = now.Add(15 * time.Minute)
		for _, e := range []error{quota, auth} {
			p.logPublicationFailure(PublicationFlush, "held bundle flush failed", e)
			if l := expectOne(t, read(), "INFO", deferredMsg); l["error"] == nil || l["error_class"] == nil {
				t.Fatalf("quiet line lost its cause: %v", l)
			}
		}
	}
	*now = now.Add(heldFailureReminder)
	for _, e := range []error{quota, auth} {
		p.logPublicationFailure(PublicationFlush, "held bundle flush failed", e)
		expectOne(t, read(), "ERROR", "held bundle flush failed")
	}
}

package pipeline

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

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
	p := &Pipeline{admission: gate, logger: slog.New(slog.NewJSONHandler(&buf, nil)), now: func() time.Time { return now }}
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

	l := expectOne(t, func() []logLine { p.logPublicationFailure("held bundle flush failed", quota); return read() }(), "ERROR", "held bundle flush failed")
	if l["error_class"] != "repository_size_quota" || l["publication_held"] != true || l["cause"] != "github 403 detail" || l["error"] != quota.Error() {
		t.Fatalf("fields: %v", l)
	}

	*now = now.Add(time.Hour)
	p.logPublicationFailure("held bundle flush failed", quota)
	l = expectOne(t, read(), "INFO", deferredMsg)
	if l["error_class"] != "repository_size_quota" || l["error"] == nil {
		t.Fatalf("fields: %v", l)
	}

	p.logPublicationFailure("held bundle flush failed", &classedTestErr{"github_http_401"})
	expectOne(t, read(), "ERROR", "held bundle flush failed")

	*now = now.Add(heldFailureReminder)
	p.logPublicationFailure("held bundle flush failed", &classedTestErr{"github_http_401"})
	expectOne(t, read(), "ERROR", "held bundle flush failed")

	p.logPublicationFailure("x", paidadmission.ErrDeferred)
	l = expectOne(t, read(), "INFO", deferredMsg)
	if _, ok := l["error"]; ok {
		t.Fatalf("pure deferral logged an error: %v", l)
	}

	// A joined real failure is not a pure deferral (same class, still within interval -> INFO with error).
	p.logPublicationFailure("x", errors.Join(paidadmission.ErrDeferred, &classedTestErr{"github_http_401"}))
	l = expectOne(t, read(), "INFO", deferredMsg)
	if l["error"] == nil {
		t.Fatalf("joined failure lost its error: %v", l)
	}
	*now = now.Add(heldFailureReminder)
	p.logPublicationFailure("x", errors.Join(paidadmission.ErrDeferred, errors.New("boom")))
	expectOne(t, read(), "ERROR", "x")

	// A new hold reports immediately, even when nothing was logged while the
	// gate was open (a retry succeeds and the next flush in the same cycle fails).
	gate.Release()
	gate.Hold()
	p.logPublicationFailure("held bundle flush failed", &classedTestErr{"github_http_401"})
	expectOne(t, read(), "ERROR", "held bundle flush failed")
}

func TestHeldFailureResetOnReleaseViaLog(t *testing.T) {
	p, gate, _, read := heldLogFixture(t, true)
	e := &classedTestErr{"a"}
	p.logPublicationFailure("m", e)
	expectOne(t, read(), "ERROR", "m")
	gate.Release()
	p.logPublicationFailure("m", fmt.Errorf("open: %w", e))
	expectOne(t, read(), "ERROR", "m")
	gate.Hold()
	p.logPublicationFailure("m", e)
	expectOne(t, read(), "ERROR", "m")
}

func TestUnheldFailureStaysError(t *testing.T) {
	p, _, _, read := heldLogFixture(t, false)
	p.logPublicationFailure("bundle flush failed", errors.New("boom"))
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
		p.logPublicationFailure("held bundle flush failed", e)
		expectOne(t, read(), "ERROR", "held bundle flush failed")
	}
	for range 3 {
		*now = now.Add(15 * time.Minute)
		for _, e := range []error{quota, auth} {
			p.logPublicationFailure("held bundle flush failed", e)
			if l := expectOne(t, read(), "INFO", deferredMsg); l["error"] == nil || l["error_class"] == nil {
				t.Fatalf("quiet line lost its cause: %v", l)
			}
		}
	}
	*now = now.Add(heldFailureReminder)
	for _, e := range []error{quota, auth} {
		p.logPublicationFailure("held bundle flush failed", e)
		expectOne(t, read(), "ERROR", "held bundle flush failed")
	}
}

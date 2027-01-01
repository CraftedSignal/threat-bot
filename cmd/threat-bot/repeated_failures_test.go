package main

import (
	"bytes"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/failures"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/publisher"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// Failure cases: one failed call at the end of a cycle, or a model that nothing
// has needed yet, sends a message; a model that fails every call sends none.
func TestCheckLLMReportsOnlyAModelThatKeepsFailing(t *testing.T) {
	var logs bytes.Buffer
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	repeated := failures.New(failures.Config{Logger: slog.New(slog.NewTextHandler(&logs, nil)), Now: func() time.Time { return now }})
	monitor := llm.NewHealthMonitor()
	monitor.Register("repair", "unused")
	hours := func(n int) {
		for range n {
			checkLLM(repeated, monitor.Status())
			now = now.Add(time.Hour)
		}
	}
	monitor.RecordOK("primary", "model")
	monitor.RecordError("primary", "model", errors.New("timeout"))
	hours(5)
	if logs.Len() != 0 {
		t.Fatalf("one failed call was logged: %s", logs.String())
	}
	monitor.RecordError("primary", "model", errors.New("timeout"))
	monitor.RecordError("primary", "model", errors.New("timeout"))
	hours(5)
	if out := logs.String(); strings.Count(out, "level=ERROR") != 1 || !strings.Contains(out, `msg="llm dependency unhealthy"`) || !strings.Contains(out, "role=primary") {
		t.Fatalf("a model that fails for hours was not reported once: %s", out)
	}
}

// Failure case: a loop that fails now and then, and works in between, adds up
// to a failure that seems to persist.
func TestLoopSuccessEndsItsFailures(t *testing.T) {
	var logs bytes.Buffer
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	repeated := failures.New(failures.Config{Logger: logger, Now: func() time.Time { return now }})
	for range 5 {
		for _, err := range []error{errors.New("database is locked"), nil} {
			if handleLoopError(t.Context(), logger, repeated, "poll error", err) {
				t.Fatal("stopped the service")
			}
			now = now.Add(time.Hour)
		}
	}
	if out := logs.String(); strings.Contains(out, "level=ERROR") || strings.Count(out, "level=WARN") != 5 {
		t.Fatalf("separate failures were added up: %s", out)
	}
}

// Failure case: the digest of a missed day is lost, because nothing tries it
// again, and only a warning says so. The missed week is different: the loop
// publishes it next.
func TestFailedCatchUpOfAMissedDayIsAnError(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	db, err := storage.Open(filepath.Join(t.TempDir(), "bot.db"))
	if err != nil {
		t.Fatal(err)
	}
	pub := publisher.New("owner/feed", strings.Repeat("a", 64), func() string { return "" }, logger, publisher.WithOutbox(db))
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	daily, weekly := time.Now().Add(-3*24*time.Hour-time.Hour), time.Now().Add(-9*24*time.Hour)
	catchUpDigests(t.Context(), db, pub, &daily, &weekly, logger, failures.New(failures.Config{Logger: logger}), nil)
	out := logs.String()
	if strings.Count(out, `level=ERROR msg="catch-up daily digest failed"`) != 2 || !strings.Contains(out, `level=WARN msg="catch-up weekly digest failed"`) {
		t.Fatalf("want an error for each of two missed days and a warning for the week:\n%s", out)
	}
}

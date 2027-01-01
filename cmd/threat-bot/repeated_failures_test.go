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

type loopFixture struct {
	logs     bytes.Buffer
	logger   *slog.Logger
	now      time.Time
	repeated *failures.Ledger
}

func newLoopFixture() *loopFixture {
	f := &loopFixture{now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	f.logger = slog.New(slog.NewTextHandler(&f.logs, nil))
	f.repeated = failures.New(failures.Config{Logger: f.logger, Now: func() time.Time { return f.now }})
	return f
}

func (f *loopFixture) errorLines() int { return strings.Count(f.logs.String(), "level=ERROR") }

// Failure cases: one failed call at the end of a cycle sends a message, or
// every cycle does for a model that failed once and that nothing has called
// since; a model that fails every call sends none; a restart forgets it.
func TestCheckLLMReportsOnlyAModelThatKeepsFailing(t *testing.T) {
	f := newLoopFixture()
	failed := func(calls int) llm.HealthStatus {
		return llm.HealthStatus{Models: []llm.ModelStatus{{Role: "primary", Model: "model", LastError: f.now, LastErrorMessage: "timeout", ConsecutiveErrors: calls}}}
	}
	recorded := modelFailures{}
	idle := failed(3)
	for range 48 {
		recorded.check(f.repeated, idle)
		f.now = f.now.Add(time.Hour)
	}
	for range 5 {
		recorded.check(f.repeated, failed(1))
		f.now = f.now.Add(time.Hour)
	}
	if f.errorLines() != 0 {
		t.Fatalf("reported a model that does not keep failing:\n%s", f.logs.String())
	}
	f = newLoopFixture()
	recorded = modelFailures{}
	for round := range 4 {
		if round == 2 { // a restart: nothing is known yet
			recorded = modelFailures{}
			recorded.check(f.repeated, llm.HealthStatus{Models: []llm.ModelStatus{{Role: "primary", Model: "model"}}})
		}
		recorded.check(f.repeated, failed(3))
		f.now = f.now.Add(40 * time.Minute)
	}
	if out := f.logs.String(); f.errorLines() != 1 || !strings.Contains(out, `msg="llm dependency unhealthy"`) || !strings.Contains(out, "role=primary") {
		t.Fatalf("a model that fails for hours was not reported once:\n%s", out)
	}
	recorded.check(f.repeated, llm.HealthStatus{Models: []llm.ModelStatus{{Role: "primary", Model: "model", LastOK: f.now, OK: true}}})
	f.logs.Reset()
	f.now = f.now.Add(25 * time.Hour)
	recorded.check(f.repeated, failed(3))
	if f.errorLines() != 0 {
		t.Fatalf("a model that worked again keeps its old failures:\n%s", f.logs.String())
	}
}

// The loop runs every minute, but the queue offers failed work again after
// about 50. Failure cases: the idle passes in between hide that it fails every
// time; separate failures, hours apart, are added up.
func TestLoopReportsWorkThatFailsWheneverItReturns(t *testing.T) {
	for name, tc := range map[string]struct {
		every time.Duration
		want  int
	}{
		"same work, every delivery": {50 * time.Minute, 1},
		"separate failures":         {3 * time.Hour, 0},
	} {
		f := newLoopFixture()
		for passed := time.Duration(0); passed < 20*time.Hour; passed += time.Minute {
			var err error
			if passed%tc.every == 0 {
				err = errors.New("decoding queued candidate")
			}
			if handleLoopError(t.Context(), f.logger, f.repeated, "poll error", err) {
				t.Fatal("stopped the service")
			}
			f.now = f.now.Add(time.Minute)
		}
		if f.errorLines() != tc.want {
			t.Errorf("%s: %d errors in 20 hours, want %d", name, f.errorLines(), tc.want)
		}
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

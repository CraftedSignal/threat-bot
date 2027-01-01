package failures

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

type fixture struct {
	t    *testing.T
	db   *storage.DB
	now  time.Time
	logs bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	db, err := storage.Open(filepath.Join(t.TempDir(), "bot.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &fixture{t: t, db: db, now: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
}

func (f *fixture) ledger(build string) *Ledger {
	return New(Config{Store: f.db, Build: build, Logger: slog.New(slog.NewJSONHandler(&f.logs, nil)), Now: func() time.Time { return f.now }})
}

// lines returns what was logged since the last call.
func (f *fixture) lines() []map[string]any {
	f.t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(f.logs.String()), "\n") {
		if line == "" {
			continue
		}
		entry := map[string]any{}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, entry)
	}
	f.logs.Reset()
	return out
}

func (f *fixture) levels() string {
	f.t.Helper()
	var levels []string
	for _, line := range f.lines() {
		levels = append(levels, line["level"].(string))
	}
	return strings.Join(levels, " ")
}

// An error line sends somebody a message. Failure cases: every attempt sends
// one; a short outage sends one; a lasting one sends none, or none again while
// it goes on for days; the next outage after a recovery stays silent.
func TestLogReportsAPersistentFailureOnceADay(t *testing.T) {
	f := newFixture(t)
	l := f.ledger("v1")
	fail := func(after time.Duration) {
		f.now = f.now.Add(after)
		l.Log("poll", "poll error", errors.New("database is locked"))
	}
	fail(0)
	fail(time.Minute)
	fail(time.Minute)
	fail(time.Minute)
	if got := f.levels(); got != "WARN WARN WARN WARN" {
		t.Fatalf("four failures in three minutes logged %s", got)
	}
	fail(time.Hour)
	fail(time.Minute)
	fail(23 * time.Hour)
	fail(time.Hour)
	if got := f.levels(); got != "ERROR WARN WARN ERROR" {
		t.Fatalf("a failure that persists logged %s", got)
	}
	l.Succeeded("poll")
	fail(time.Minute)
	fail(time.Minute)
	fail(time.Hour)
	if got := f.levels(); got != "WARN WARN ERROR" {
		t.Fatalf("the next outage logged %s", got)
	}
}

// Releases restart the service several times a day. Failure case: each start
// tells the person again about a failure they already know.
func TestReportSurvivesRestart(t *testing.T) {
	f := newFixture(t)
	for range 3 {
		f.ledger("v1").Log("epss refresh", "EPSS refresh failed", errors.New("boom"))
		f.now = f.now.Add(time.Hour)
	}
	if got := f.levels(); got != "WARN WARN ERROR" {
		t.Fatalf("a failure across restarts logged %s", got)
	}
	f.ledger("v2").Log("epss refresh", "EPSS refresh failed", errors.New("boom"))
	if got := f.levels(); got != "WARN" {
		t.Fatalf("a new build reported a known failure again: %s", got)
	}
}

// Failure cases: work that cannot succeed is repeated at full pace; a fix has
// to wait out the rest of the build it replaces; new input is held back by the
// failures of the old one.
func TestRestsGrowAndEndWithNewInputOrBuild(t *testing.T) {
	f := newFixture(t)
	l := f.ledger("v1")
	attempt := Attempt{Input: "rev1", Rests: []time.Duration{15 * time.Minute, time.Hour, 4 * time.Hour}}
	for _, want := range []time.Duration{15 * time.Minute, time.Hour, 4 * time.Hour, 4 * time.Hour} {
		if got := l.Failed("item:a", attempt).RetryAt.Sub(f.now); got != want {
			t.Fatalf("rest = %s, want %s", got, want)
		}
		f.now = f.now.Add(want - time.Second)
		if !l.Resting("item:a", "rev1", day) {
			t.Fatalf("tried again before its rest of %s ended", want)
		}
		f.now = f.now.Add(time.Second)
		if l.Resting("item:a", "rev1", day) {
			t.Fatalf("still resting after %s", want)
		}
	}
	l.Failed("item:a", attempt)
	if l.Resting("item:a", "rev2", day) || l.Resting("item:b", "rev1", day) {
		t.Fatal("one failure holds back other input")
	}
	if f.ledger("v2").Resting("item:a", "rev1", day) {
		t.Fatal("a new build waits for the failures of the old one")
	}
	if got := l.Failed("item:a", Attempt{Input: "rev2"}).Failures; got != 1 {
		t.Fatalf("new input starts with %d failures", got)
	}
}

// A provider outage fails every item. Failure cases: it uses up their
// attempts, so they all rest for hours after the provider is back; or work that
// only looks like an outage is repeated at full pace for good and never
// reported.
func TestSharedFailuresCountOnlyAfterADay(t *testing.T) {
	f := newFixture(t)
	l := f.ledger("v1")
	shared := Attempt{Shared: true, Rests: []time.Duration{time.Hour}}
	for range 24 {
		got := l.Failed("item:a", shared)
		if got.Failures != 0 || l.Resting("item:a", "", day) || persistent(got) {
			t.Fatalf("outage counted against the item: %+v", got)
		}
		f.now = f.now.Add(time.Hour)
	}
	if got := l.Failed("item:a", shared); !persistent(got) || !l.Resting("item:a", "", day) {
		t.Fatalf("a failure of a full day is neither reported nor slowed down: %+v", got)
	}
}

// Failure cases: twenty broken items send twenty messages; the same items are
// reported every day; an item that breaks later is never reported; the message
// does not say which items, or copies a whole page into the alert.
func TestLogPersistentReportsItemsTogetherOnceADay(t *testing.T) {
	f := newFixture(t)
	l := f.ledger("v1")
	keepFailing := func(names ...string) {
		for range 3 {
			for _, name := range names {
				l.Failed("item:"+name, Attempt{Source: "feed-" + name, Class: "request_failed", Detail: name + strings.Repeat("x", 5000)})
			}
			f.now = f.now.Add(40 * time.Minute)
		}
	}
	for range 3 {
		l.Failed("poll", Attempt{})
		f.now = f.now.Add(40 * time.Minute)
	}
	keepFailing("b", "a")
	l.Failed("item:new", Attempt{Source: "feed-new"})
	l.LogPersistent("items keep failing", "item:")
	lines := f.lines()
	if len(lines) != 1 || lines[0]["level"] != "ERROR" || lines[0]["msg"] != "items keep failing" || lines[0]["count"] != 2.0 ||
		lines[0]["items"] != "a, b" || lines[0]["source"] != "feed-a, feed-b" || lines[0]["error_class"] != "request_failed" {
		t.Fatalf("summary = %v", lines)
	}
	if size := len(lines[0]["error"].(string)); size == 0 || size > 1000 {
		t.Fatalf("error text has %d characters", size)
	}
	keepFailing("a", "b", "c")
	l.LogPersistent("items keep failing", "item:")
	if got := f.lines(); len(got) != 0 {
		t.Fatalf("second summary within a day: %v", got)
	}
	f.now = f.now.Add(24 * time.Hour)
	l = f.ledger("v2")
	l.LogPersistent("items keep failing", "item:")
	if lines = f.lines(); len(lines) != 1 || lines[0]["items"] != "c" {
		t.Fatalf("next day's summary = %v", lines)
	}
}

type brokenStore struct{}

var errStore = errors.New("disk full")

func (brokenStore) RepeatedFailures() ([]storage.RepeatedFailure, error) { return nil, errStore }
func (brokenStore) PruneRepeatedFailures(time.Time) error                { return errStore }
func (brokenStore) SaveRepeatedFailure(storage.RepeatedFailure) error    { return errStore }
func (brokenStore) DeleteRepeatedFailure(string) error                   { return errStore }

// The database is one of the things that can fail. Failure case: its own
// outage is then either reported on every attempt or not at all.
func TestBrokenStoreStillReportsOnce(t *testing.T) {
	f := newFixture(t)
	l := New(Config{Store: brokenStore{}, Logger: slog.New(slog.NewJSONHandler(&f.logs, nil)), Now: func() time.Time { return f.now }})
	for range 5 {
		l.Log("poll", "poll error", errStore)
		f.now = f.now.Add(time.Hour)
	}
	l.Succeeded("poll")
	if got := strings.Count(f.levels(), "ERROR"); got != 1 {
		t.Fatalf("%d errors from a broken store, want 1", got)
	}
}

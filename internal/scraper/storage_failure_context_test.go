package scraper

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

type unrelatedCodeError struct{}

func (unrelatedCodeError) Error() string { return "unrelated driver error" }
func (unrelatedCodeError) Code() int     { return 5 }

func nativeSQLiteContentionErrors(t *testing.T) (error, error, error) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "native.db")+"?_pragma=busy_timeout(1)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(2)
	if _, err := db.Exec("CREATE TABLE controlled_lock(id INTEGER PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("INSERT INTO controlled_lock VALUES(1)"); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	_, busy := db.Exec("INSERT INTO controlled_lock VALUES(2)")
	_ = tx.Rollback()
	tx, err = db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := tx.QueryRow("SELECT COUNT(*) FROM controlled_lock").Scan(&count); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO controlled_lock VALUES(2)"); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	_, snapshot := tx.Exec("INSERT INTO controlled_lock VALUES(3)")
	_ = tx.Rollback()
	_, constraint := db.Exec("INSERT INTO controlled_lock VALUES(2)")
	for _, p := range []struct {
		err  error
		code int
	}{{busy, 5}, {snapshot, 517}, {constraint, 1555}} {
		var coded interface{ Code() int }
		if !errors.As(p.err, &coded) || coded.Code() != p.code {
			t.Fatalf("native fixture code want=%d got=%v", p.code, p.err)
		}
	}
	return busy, snapshot, constraint
}

func TestSQLiteBusySourceClassification(t *testing.T) {
	busy, snapshot, constraint := nativeSQLiteContentionErrors(t)
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"native busy", busy, "storage_busy"}, {"extended busy snapshot", snapshot, "storage_busy"},
		{"wrapped busy", fmt.Errorf("wrapped: %w", busy), "storage_busy"},
		{"typed source error", scraperPollError{source: "source", err: snapshot}, "storage_busy"},
		{"native constraint", constraint, "unexpected"}, {"unrelated coded error", unrelatedCodeError{}, "unexpected"},
		{"misleading text", errors.New("database is locked (5) (SQLITE_BUSY)"), "unexpected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := scraperErrorClass(tc.err); got != tc.want {
				t.Errorf("class=%q want=%q", got, tc.want)
			}
		})
	}
	wrapped := fmt.Errorf("https://user:credential@source.invalid/path?token=credential: %w", busy)
	safe := boundedScraperError(wrapped)
	if strings.Contains(safe, "credential") || strings.Contains(safe, "source.invalid") || strings.Contains(safe, "https:") {
		t.Errorf("unsafe storage display: %q", safe)
	}
}

func TestDurableCheckpointFailureKeepsContextAndRetries(t *testing.T) {
	busy, _, _ := nativeSQLiteContentionErrors(t)
	db, err := storage.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	prior := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	if err := db.SaveScraperState("anchor-source", prior, "old"); err != nil {
		t.Fatal(err)
	}
	item := RawItem{SourceID: "incident-seen-item", Source: "anchor-source", Title: "Controlled source item", PublishedAt: prior.Add(time.Hour)}
	if err := db.MarkSeen(item.SourceID, item.Source, item.Title); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	runner := NewRunner(db, slog.New(slog.NewJSONHandler(&logs, nil)), 24*time.Hour)
	store := &failingRunnerStore{DB: db, saveErr: busy}
	runner.db = store
	runner.RegisterWithInterval(anchorSourceScraper{item: item}, time.Hour)
	for attempt := 0; attempt < 2; attempt++ {
		items, pollErr := runner.PollAll(context.Background())
		if !errors.Is(pollErr, busy) {
			t.Fatalf("durable failure hidden on attempt%d: %v", attempt, pollErr)
		}
		if len(items) != 0 {
			t.Errorf("failed source acknowledged %d items", len(items))
		}
		state, err := db.GetScraperState("anchor-source")
		if err != nil || state == nil || state.Cursor != "old" || !state.LastPoll.Equal(prior) {
			t.Fatalf("failed checkpoint advanced: state=%+v err=%v", state, err)
		}
	}
	failures := sourceFailureLogs(t, &logs)
	if len(failures) != 2 {
		t.Fatalf("durable diagnostic throttling changed: got%d want2", len(failures))
	}
	for _, entry := range failures {
		if entry["level"] != "ERROR" || entry["msg"] != "scraper error" {
			t.Errorf("durable failure severity changed: %v", entry)
		}
		if entry["source"] != "anchor-source" {
			t.Errorf("safe source=%v want anchor-source", entry["source"])
		}
		if entry["error_class"] != "storage_busy" {
			t.Errorf("class=%v want storage_busy", entry["error_class"])
		}
		if entry["operation"] != "saving checkpoint" {
			t.Errorf("operation=%v want saving checkpoint", entry["operation"])
		}
	}
	health := runner.HealthSummary()
	if len(health) != 1 || health[0].ConsecutiveErrors != 2 || health[0].LastErrorExpectedUpstream {
		t.Errorf("durable failure health changed: %+v", health)
	}
	store.saveErr = nil
	if _, err := runner.PollAll(context.Background()); err != nil {
		t.Errorf("failure delayed retry: %v", err)
	}
}

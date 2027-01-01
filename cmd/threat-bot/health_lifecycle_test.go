package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/failures"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// Reproduce the incident at the actual poll/storage, processing and HTTP
// boundaries. A trigger makes the scratch checkpoint fail deterministically;
// no timing-dependent SQLite contention or external source/model is required.
func TestHealthHTTPKeepsActiveProcessingLiveAfterDurablePollFailure(t *testing.T) {
	const itemCount = 974
	const privateError = "PRIVATE_DURABLE_FAILURE_SENTINEL"
	const failingSource = "incident-checkpoint"
	path := filepath.Join(t.TempDir(), "health.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	checkpoint := time.Now().UTC().Add(-time.Hour)
	if err := db.SaveScraperState(failingSource, checkpoint, "retained-cursor"); err != nil {
		t.Fatal(err)
	}
	faultDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer faultDB.Close()
	if _, err := faultDB.Exec(`CREATE TRIGGER incident_checkpoint_failure BEFORE INSERT ON scraper_state
WHEN NEW.source = 'incident-checkpoint' BEGIN SELECT RAISE(FAIL, 'PRIVATE_DURABLE_FAILURE_SENTINEL'); END`); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	runner := scraper.NewRunner(db, logger, 24*time.Hour)
	items := make([]scraper.RawItem, itemCount)
	for i := range items {
		items[i] = scraper.RawItem{SourceID: fmt.Sprintf("incident:%d", i), Source: "incident-items", Title: "Benign incident fixture", PublishedAt: time.Now().UTC()}
	}
	runner.RegisterWithInterval(&polledSource{name: "incident-items", items: items}, time.Nanosecond)
	runner.RegisterWithInterval(&polledSource{name: failingSource, items: []scraper.RawItem{{
		SourceID: "incident-checkpoint:1", Source: failingSource, Title: "Benign failed handoff fixture", PublishedAt: time.Now().UTC(),
	}}}, time.Nanosecond)
	items, err = runner.PollAll(context.Background())
	if err == nil || !strings.Contains(err.Error(), privateError) || len(items) != itemCount {
		t.Fatalf("incident poll: count=%d, error=%v", len(items), err)
	}
	if handleLoopError(context.Background(), logger, failures.New(failures.Config{Logger: logger}), "poll error", err) {
		t.Fatal("durable failure incorrectly stopped the service")
	}
	state, err := db.GetScraperState(failingSource)
	if err != nil || state == nil || !state.LastPoll.Equal(checkpoint) || state.Cursor != "retained-cursor" {
		t.Fatalf("failed checkpoint advanced: state=%+v error=%v", state, err)
	}
	if !strings.Contains(logs.String(), privateError) || !strings.Contains(logs.String(), `"msg":"poll error"`) {
		t.Fatal("durable error reporting was lost")
	}
	var poll atomic.Bool // The service records the failed PollAll before processing.
	monitor := llm.NewHealthMonitor()
	monitor.Register("primary", "fixture")
	monitor.RecordOK("primary", "fixture")
	gate := paidadmission.New()
	gate.Release()
	health := newHealthServer(&poll, monitor, gate)
	server := httptest.NewServer(health.Handler)
	defer server.Close()
	client := server.Client()
	client.Timeout = time.Second
	probe := func(phase, path string, want int) {
		t.Helper()
		response, err := client.Get(server.URL + path)
		if err != nil {
			t.Fatalf("%s %s: %v", phase, path, err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != want || len(body) > 80 || strings.Contains(string(body), privateError) {
			t.Errorf("%s %s status=%d body=%q; want=%d and bounded redaction", phase, path, response.StatusCode, body, want)
		}
		t.Logf("%s %s status=%d", phase, path, response.StatusCode)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	processing, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- processPolledItems(ctx, items, func(ctx context.Context, batch []scraper.RawItem) error {
			if len(batch) != itemCount {
				return fmt.Errorf("processing count %d", len(batch))
			}
			close(processing)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}, nil)
	}()
	select {
	case <-processing:
	case <-time.After(time.Second):
		t.Fatal("processing did not start")
	}
	probe("failed-poll active974", "/livez", http.StatusOK)
	probe("failed-poll active974", "/healthz", http.StatusServiceUnavailable)
	probe("failed-poll active974", "/readyz", http.StatusServiceUnavailable)
	gate.Hold()
	probe("failed-poll admission-closed", "/livez", http.StatusOK)
	probe("failed-poll admission-closed", "/readyz", http.StatusServiceUnavailable)
	gate.Release()
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("processing: %v", err)
	}
	if _, err := faultDB.Exec("DROP TRIGGER incident_checkpoint_failure"); err != nil {
		t.Fatal(err)
	}
	_, err = runner.PollAll(context.Background())
	poll.Store(err == nil)
	if err != nil {
		t.Fatalf("recovery poll: %v", err)
	}
	probe("recovered", "/livez", http.StatusOK)
	probe("recovered", "/healthz", http.StatusOK)
	probe("recovered", "/readyz", http.StatusOK)
	monitor.RecordError("primary", "fixture", errors.New(privateError))
	probe("llm-degraded", "/livez", http.StatusOK)
	probe("llm-degraded", "/readyz", http.StatusServiceUnavailable)
	gate.Hold()
	probe("healthy-poll collect-only", "/readyz", http.StatusOK)

	// The unchanged processing caller still stops on service cancellation.
	cancelling := make(chan struct{})
	go func() {
		done <- processPolledItems(ctx, items, func(ctx context.Context, _ []scraper.RawItem) error {
			close(cancelling)
			<-ctx.Done()
			return ctx.Err()
		}, nil)
	}()
	select {
	case <-cancelling:
	case <-time.After(time.Second):
		t.Fatal("cancellable processing did not start")
	}
	cancel()
	err = <-done
	before := logs.Len()
	if !errors.Is(err, context.Canceled) || !handleLoopError(ctx, logger, failures.New(failures.Config{Logger: logger}), "pipeline error", err) || logs.Len() != before {
		t.Fatalf("service cancellation lost graceful semantics: %v", err)
	}
	if err := shutdownHealthServer(server.Config); err != nil {
		t.Fatal(err)
	}
	if response, err := client.Get(server.URL + "/livez"); err == nil {
		response.Body.Close()
		t.Fatal("terminated health server still reported live")
	}
	t.Log("cancelled processing retained graceful shutdown; stopped server unreachable")
}

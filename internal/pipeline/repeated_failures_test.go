package pipeline

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/failures"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// deliveries drives one item through the queue, which offers an unfinished
// item again every 50 minutes.
type deliveries struct {
	t      *testing.T
	p      *Pipeline
	db     *storage.DB
	now    time.Time
	logs   bytes.Buffer
	calls  int
	answer func(out any) error
}

func newDeliveries(t *testing.T) *deliveries {
	d := &deliveries{t: t, db: mustOpenTestDB(t), now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	t.Cleanup(func() { _ = d.db.Close() })
	logger := slog.New(slog.NewJSONHandler(&d.logs, nil))
	d.p = New(Config{
		DB: d.db, QualityThreshold: 1, Logger: logger,
		Failures: failures.New(failures.Config{Store: d.db, Logger: logger, Now: func() time.Time { return d.now }}),
		LLMClient: shutdownStageLLM{generateJSON: func(_ context.Context, _, _ string, out any) error {
			d.calls++
			return d.answer(out)
		}},
	})
	return d
}

func (d *deliveries) run(item scraper.RawItem, times int) {
	d.t.Helper()
	for range times {
		if err := d.p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
			d.t.Fatal(err)
		}
		d.now = d.now.Add(50 * time.Minute)
	}
}

func (d *deliveries) errorLines() int { return strings.Count(d.logs.String(), `"level":"ERROR"`) }

func failingItem() scraper.RawItem {
	return scraper.RawItem{SourceID: "cisa:1", Source: "cisa", Title: "Vendor notice", Content: strings.Repeat("Concrete process telemetry evidence. ", 20), Enriched: true}
}

// Failure cases: an item that cannot succeed is paid for and reported at every
// delivery, for good; it is never reported; a corrected source has to wait for
// the failures of the old text.
func TestItemThatKeepsFailingRestsAndIsReportedOnce(t *testing.T) {
	d := newDeliveries(t)
	d.answer = func(any) error { return errors.New("no extraction") }
	item := failingItem()
	d.run(item, 2)
	if d.calls != 2 || d.errorLines() != 0 {
		t.Fatalf("after two deliveries: %d attempts, %d errors; want 2 and 0", d.calls, d.errorLines())
	}
	d.run(item, 4*29)
	if d.calls < 5 || d.calls > 9 {
		t.Fatalf("%d attempts in four days", d.calls)
	}
	if out := d.logs.String(); d.errorLines() != 1 || !strings.Contains(out, `"level":"ERROR","msg":"items keep failing"`) || !strings.Contains(out, `"items":"cisa:1","source":"cisa","error_class":"request_failed"`) {
		t.Fatalf("%d errors in four days, want one that names the item:\n%s", d.errorLines(), out)
	}
	attempts := d.calls
	item.Content += "The vendor corrected the notice."
	d.run(item, 1)
	if d.calls != attempts+1 {
		t.Fatal("new text waits for the failures of the old one")
	}
}

// Failure cases: an outage of the provider uses up every item's attempts, so
// they all wait for hours after it ends; or it is reported per item, next to
// the provider's own alert.
func TestProviderOutageIsNotHeldAgainstItems(t *testing.T) {
	for name, outage := range map[string]error{
		"overloaded": &llm.HTTPError{StatusCode: 503},
		"no network": &llm.RequestError{Err: errors.New("connection refused")},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDeliveries(t)
			down := true
			d.answer = func(out any) error {
				if down {
					return outage
				}
				*out.(*QualityScore) = QualityScore{Credibility: 1, Actionability: 1, Novelty: 1}
				return nil
			}
			d.run(failingItem(), 20)
			if d.calls != 20 || d.errorLines() != 0 {
				t.Fatalf("during the outage: %d attempts in 20 deliveries, %d errors", d.calls, d.errorLines())
			}
			down = false
			d.run(failingItem(), 1)
			if seen, err := d.db.HasSeen("cisa:1"); err != nil || !seen {
				t.Fatalf("item not processed after the outage: %v", err)
			}
			if left, err := d.db.RepeatedFailures(); err != nil || len(left) != 0 {
				t.Fatalf("a finished item keeps its failures: %+v %v", left, err)
			}
		})
	}
}

// Waiting is not failing. Failure case: an item that waits for its next merge
// assessment is counted as failed at each delivery, rests and is reported.
func TestWaitingForAMergeAssessmentIsNotAFailure(t *testing.T) {
	d := newDeliveries(t)
	for range 5 {
		d.p.recordItemProcessingError(failingItem(), fmt.Errorf("retaining source: %w: %w", errMergeRelevanceUnavailable, errMergeRetryDeferred))
		d.now = d.now.Add(time.Hour)
	}
	if left, err := d.db.RepeatedFailures(); err != nil || len(left) != 0 || d.p.Decisions(time.Hour).Failed != 0 {
		t.Fatalf("waiting was recorded as a failure: %+v %v", left, err)
	}
}

// Failure cases: one failed upload sends a message although the next one
// works; uploads that fail for hours send none; each place that uploads sends
// its own.
func TestFlushFailureIsReportedOnceItPersists(t *testing.T) {
	d := newDeliveries(t)
	failing := errors.New("bucket unavailable")
	d.p.autoPublish, d.p.publisher = true, publicationFlushError{failing}
	flush := func(messages ...string) {
		for _, message := range messages {
			d.p.flush(message)
			d.now = d.now.Add(25 * time.Minute)
		}
	}
	flush("bundle flush failed", "ready bundle flush failed", "recovered bundle flush failed")
	if d.errorLines() != 0 {
		t.Fatalf("reported within an hour:\n%s", d.logs.String())
	}
	flush("bundle flush failed", "ready bundle flush failed", "bundle flush failed")
	if d.errorLines() != 1 || !strings.Contains(d.logs.String(), `"level":"ERROR","msg":"bundle flush failed"`) {
		t.Fatalf("%d errors for one outage:\n%s", d.errorLines(), d.logs.String())
	}
	d.p.publisher = publicationFlushError{}
	flush("ready bundle flush failed")
	if left, err := d.db.RepeatedFailures(); err != nil || len(left) != 0 {
		t.Fatalf("a successful upload keeps the failures: %+v %v", left, err)
	}
}

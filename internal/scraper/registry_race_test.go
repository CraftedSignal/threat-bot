package scraper

import (
	"context"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
)

type idleScraper struct{}

func (idleScraper) Name() string                                       { return "idle" }
func (idleScraper) Poll(context.Context, time.Time) ([]RawItem, error) { return nil, nil }

// The unbriefed-CVE check looks sources up from its own goroutine while the
// pipeline loop polls. Only `go test -race` can fail this.
func TestRunnerScraperWhilePolling(t *testing.T) {
	db, err := storage.Open(t.TempDir() + "/bot.db")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	r := NewRunner(db, testLogger(), time.Hour)
	r.RegisterWithInterval(idleScraper{}, time.Nanosecond)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20 {
			if _, err := r.PollAll(context.Background()); err != nil {
				t.Error(err)
			}
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
			if _, ok := r.Scraper("idle"); !ok {
				t.Fatal("registered source not found")
			}
		}
	}
}

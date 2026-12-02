package scraper_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/pipeline"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

type kevRoundTripper struct{ body string }

func (r kevRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != "www.cisa.gov" {
		return nil, fmt.Errorf("unexpected host %s", req.URL.Host)
	}
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(r.body)), Request: req}, nil
}

type kevModelSpy struct{ calls atomic.Int64 }

func (s *kevModelSpy) Generate(context.Context, string, string) (string, error) {
	s.calls.Add(1)
	return "", fmt.Errorf("unexpected model call")
}
func (s *kevModelSpy) GenerateJSON(context.Context, string, string, any) error {
	s.calls.Add(1)
	return fmt.Errorf("unexpected model call")
}
func (s *kevModelSpy) GenerateStructured(context.Context, string, string, *llm.Schema, any) error {
	s.calls.Add(1)
	return fmt.Errorf("unexpected model call")
}
func (s *kevModelSpy) Prefetch(_ context.Context, reqs []llm.Request) { s.calls.Add(int64(len(reqs))) }
func (s *kevModelSpy) Cached(llm.Request, any) bool                   { return false }

func TestCISAKEVSeenReplayDoesNotSubmitModelWork(t *testing.T) {
	now := time.Now().UTC()
	if now.Hour() == 23 && now.Minute() == 59 && now.Second() >= 55 {
		t.Skip("test crosses UTC calendar boundary")
	}
	previous := http.DefaultTransport
	http.DefaultTransport = kevRoundTripper{body: fmt.Sprintf(`{"vulnerabilities":[{"cveID":"CVE-2026-1001","dateAdded":%q,"vendorProject":"Acme","product":"Widget"}]}`, now.Format("2006-01-02"))}
	t.Cleanup(func() { http.DefaultTransport = previous })
	db, err := storage.Open(t.TempDir() + "/db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.SaveScraperState("cisa-kev", now.Add(-time.Millisecond), ""); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	source := scraper.NewCISAKEV(nil)
	r := scraper.NewRunner(db, logger, time.Nanosecond)
	r.RegisterWithInterval(source, time.Hour)
	first, err := r.PollAll(context.Background())
	if err != nil || len(first) != 1 {
		t.Fatalf("initial: %+v %v", first, err)
	}
	if err = db.MarkSeenRevision(first[0].SourceID, first[0].Source, first[0].Title, first[0].ContentRevision()); err != nil {
		t.Fatal(err)
	}
	r = scraper.NewRunner(db, logger, time.Nanosecond)
	r.RegisterWithInterval(source, time.Hour)
	repeat, err := r.PollAll(context.Background())
	if err != nil || len(repeat) != 0 {
		t.Fatalf("replay: %+v %v", repeat, err)
	}
	model := &kevModelSpy{}
	p := pipeline.New(pipeline.Config{DB: db, LLMClient: model, Logger: logger})
	if err := p.Process(context.Background(), repeat); err != nil {
		t.Fatal(err)
	}
	if n := model.calls.Load(); n != 0 {
		t.Fatalf("replay submitted %d model requests", n)
	}
}

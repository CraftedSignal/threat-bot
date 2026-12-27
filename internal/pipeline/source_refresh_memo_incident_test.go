package pipeline

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"gopkg.in/yaml.v3"
)

// Exercise readiness and consumption with a real HTTP outage and scratch DB.
// A due checkpoint must reuse the failed refresh within this chunk, persist
// its normal delay, and try HTTP again only in a later due chunk.
func TestCheckpointEvidenceOutageReusesReadinessHTTP(t *testing.T) {
	p, _, _ := newReadinessPipeline(t)
	p.retryBackoff = time.Minute
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "advisory temporarily unavailable", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	transport := srv.Client().Transport.(*http.Transport).Clone()
	// Keep the real request and response path local while satisfying the
	// public-URL preflight; this override belongs only to the fixture.
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	defer transport.CloseIdleConnections()
	p.enricher.client = &http.Client{Transport: transport}
	item := scraper.RawItem{SourceID: "research:checkpoint-outage", Source: "research", Title: "Retained advisory", URL: "http://93.184.216.34/advisory", Content: "Original advisory summary.", NeedsFullArticle: true}
	saved := item
	saved.Revision = saved.ContentRevision()
	saved.Content += "\n\n---\n\n" + refreshRetryArticle
	saved.Enriched, saved.NeedsFullArticle = true, false
	state := processingCandidate{Item: saved, BriefYAML: validWindowsPathBriefYAML, ReviewHold: true, Issues: []string{"saved editorial review"}}
	key, groundingRetry := p.processingInputKey(item), time.Now().Add(-time.Minute)
	if err := p.saveCandidate(key, state, groundingRetry); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := p.db.RecordGroundingAttempt(item.SourceID); err != nil {
			t.Fatal(err)
		}
	}
	process := func() {
		t.Helper()
		if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
			t.Fatal(err)
		}
	}
	process()
	if got := requests.Load(); got != 1 {
		t.Fatalf("one due checkpoint attempt made %d advisory HTTP requests, want 1", got)
	}
	cp, err := p.db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("checkpoint lost: %v %v", cp, err)
	}
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	if !state.ReviewHold || state.BriefYAML != validWindowsPathBriefYAML || state.Item.Content != saved.Content || !cp.RetryAt.Equal(groundingRetry) {
		t.Fatal("outage changed saved evidence, editorial hold, or grounding deadline")
	}
	if state.RefreshRetryAttempts[key] != 1 || time.Until(state.RefreshRetries[key]) < 59*time.Second || time.Until(state.RefreshRetries[key]) > 61*time.Second {
		t.Fatalf("durable source outage delay changed: count=%d deadline=%v", state.RefreshRetryAttempts[key], state.RefreshRetries[key])
	}
	process()
	if got := requests.Load(); got != 1 {
		t.Fatalf("checkpoint fetched before its durable outage deadline: %d", got)
	}
	state.RefreshRetries[key] = time.Now().Add(-time.Second)
	if err := p.saveCandidate(key, state, cp.RetryAt); err != nil {
		t.Fatal(err)
	}
	process()
	if got := requests.Load(); got != 2 {
		t.Fatalf("later due chunk made %d total advisory requests, want 2", got)
	}
	if attempts, err := p.db.RecordGroundingAttempt(item.SourceID); err != nil || attempts != 3 {
		t.Fatalf("source outage changed grounding budget: attempts=%d err=%v", attempts, err)
	}
	if seen, err := p.db.HasSeen(item.SourceID); err != nil || seen {
		t.Fatalf("unavailable evidence consumed the source: seen=%v err=%v", seen, err)
	}
}

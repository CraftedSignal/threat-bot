package pipeline

import (
	"context"
	"io"
	"net/http"
	"net/url"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"strings"
	"testing"
)

func TestStripSocialViewCounter(t *testing.T) {
	page := `<p>A report describes 4,190 views.</p><a href="/research/status/1" data-status="active" aria-current="page"><div>4,190</div><div>Views</div></a>`
	got := string(stripSocialViewCounter([]byte(page), "1"))
	if !strings.Contains(got, "A report describes 4,190 views.") || strings.Contains(got, "<div>4,190</div>") {
		t.Fatalf("unexpected normalization: %s", got)
	}
}

func TestStripSocialViewCounterPreservesUnverifiedMarkup(t *testing.T) {
	for _, page := range []string{
		`<p>context\n\n---\n\n1:42 PM · Nov 25, 2026·4,190<br>Views</p>`,
		`<a href="/research/status/2" data-status="active" aria-current="page"><div>4,190</div><div>Views</div></a>`,
		`<a href="/research/status/1" data-status="active"><div>4,190</div><div>Views</div></a>`,
		`<a href="/research/status/1" data-status="active" aria-current="page"><div>4,190</div><div>Views</div><p>actual correction</p></a>`,
		`<a href="/research/status/1" data-status="active" aria-current="page"><div>4,190 CVEs</div><div>Views</div></a>`,
		`<a href="/research/status/1" data-status="active" aria-current="page"><div>4,190</div><div>Views</div>`,
	} {
		if got := string(stripSocialViewCounter([]byte(page), "1")); got != page {
			t.Fatalf("unverified markup changed: %s", got)
		}
	}
}

func TestSocialCounterRemovalDoesNotDiscardEvidenceAtLengthBoundary(t *testing.T) {
	original := strings.Repeat("Original snippet ", 8)
	page := `<p>` + strings.Repeat("A", len(original)-7) + `</p><a href="/research/status/1" data-status="active" aria-current="page"><div>4,190</div><div>Views</div></a>`
	rawText := htmlToText(page)
	sanitized := htmlToText(string(stripSocialViewCounter([]byte(page), "1")))
	if len(rawText) < len(original) || len(sanitized) >= len(original) {
		t.Fatalf("bad fixture raw=%d sanitized=%d original=%d", len(rawText), len(sanitized), len(original))
	}
	enricher := NewContentEnricher()
	enricher.client.Transport = enrichRoundTrip(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader(page)), Request: req}, nil
	})
	item := scraper.RawItem{Source: "public-web-social-search", URL: "https://x.com/research/status/1", Content: original, Discovery: &scraper.DiscoveryContext{Platform: "x"}}
	if errs := enricher.Enrich(context.Background(), &item); len(errs) > 0 {
		t.Fatal(errs)
	}
	if !strings.Contains(item.Content, strings.Repeat("A", len(original)-7)) {
		t.Fatal("sanitizing the counter discarded the fetched source evidence")
	}
}

func TestSocialCounterFilteringRequiresTargetSourceAndFinalStatus(t *testing.T) {
	for _, tc := range []struct {
		name, source, finalURL string
		filtered               bool
	}{
		{"target", "public-web-social-search", "https://x.com/research/status/1", true},
		{"other source", "rss", "https://x.com/research/status/1", false},
		{"other status", "public-web-social-search", "https://x.com/research/status/2", false},
		{"other host", "public-web-social-search", "https://example.com/status/1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := `<p>` + strings.Repeat("Reported evidence. ", 20) + `</p><a href="/research/status/1" data-status="active" aria-current="page"><div>4,190</div><div>Views</div></a>`
			final, err := url.Parse(tc.finalURL)
			if err != nil {
				t.Fatal(err)
			}
			e := NewContentEnricher()
			e.client.Transport = enrichRoundTrip(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader(page)), Request: &http.Request{URL: final}}, nil
			})
			item := scraper.RawItem{Source: tc.source, URL: "https://x.com/research/status/1", Content: "short", Discovery: &scraper.DiscoveryContext{Platform: "x"}}
			if errs := e.Enrich(context.Background(), &item); len(errs) > 0 {
				t.Fatal(errs)
			}
			if got := !strings.Contains(item.Content, "4,190"); got != tc.filtered {
				t.Fatalf("filter=%v want %v", got, tc.filtered)
			}
		})
	}
}

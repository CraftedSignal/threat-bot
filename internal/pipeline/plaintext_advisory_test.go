package pipeline

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

func TestNVDVendorPlainTextIsPreservedAsSourceEvidence(t *testing.T) {
	const url = "https://example.com/security/CVE-2026-119069.txt"
	const body = "CVE-2026-119069\nAffected releases: >= 1.0 and < 2.0.\nFixed in 2.0 & later.\nContact <security@example.com>."
	e := NewContentEnricher()
	e.client.Transport = enrichRoundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	item := scraper.RawItem{Source: "nvd", SourceID: "nvd:CVE-2026-119069", Content: "An advisory.", Metadata: map[string]string{"cve": "CVE-2026-119069", "affected_ranges": "Product A: < 2.0", "vendor_advisory_urls": `["` + url + `"]`}}
	if errs := e.Enrich(context.Background(), &item); len(errs) != 0 {
		t.Fatalf("valid text advisory rejected: %v", errs)
	}
	if !strings.Contains(item.Content, "Vendor advisory ("+url+"):\n"+body) {
		t.Fatalf("source evidence corrupted or missing: %q", item.Content)
	}
	// The entire advisory and the structured affected range remain visible
	// even when the primary CVE supplement takes its maximum reserved space.
	worstCase := item.Title + "\n\n" + strings.Repeat("x", maxCNAEvidenceBytes+1024) + "\nOriginal source:\n" + groundingSource(item)
	visible := truncateUTF8(worstCase, maxSourceLen)
	if !strings.Contains(visible, body) || !strings.Contains(visible, "Product A: < 2.0") {
		t.Fatal("accepted advisory or structured affected range fell outside the grounding window")
	}
}

func TestPlainTextVendorAdvisoryRejectsForeignCVEInURL(t *testing.T) {
	e := NewContentEnricher()
	e.client.Transport = enrichRoundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("CVE-2026-119069 affects Product A."))}, nil
	})
	item := scraper.RawItem{Source: "nvd", SourceID: "nvd:CVE-2026-119069", Content: "original", Metadata: map[string]string{"cve": "CVE-2026-119069", "vendor_advisory_urls": `["https://example.com/CVE-2026-99999"]`}}
	errs := e.Enrich(context.Background(), &item)
	if len(errs) == 0 || !strings.Contains(errs[0].Error(), "does not unambiguously match NVD source CVE") || item.Content != "original" {
		t.Fatalf("foreign URL CVE not rejected: errors=%v content=%q", errs, item.Content)
	}
}

func TestPlainTextVendorAdvisoryRejectsAmbiguousCVEIdentity(t *testing.T) {
	for name, tc := range map[string]struct{ sourceID, cve, body string }{
		"multiple CVEs":        {"nvd:CVE-2026-119069", "CVE-2026-119069", "CVE-2026-119069 and CVE-2026-99999 affect different products."},
		"wrong CVE":            {"nvd:CVE-2026-119069", "CVE-2026-119069", "CVE-2026-99999 affects a different product."},
		"no CVE":               {"nvd:CVE-2026-119069", "CVE-2026-119069", "Affected product versions: < 2.0."},
		"conflicting identity": {"nvd:CVE-2026-99999", "CVE-2026-119069", "CVE-2026-119069 affects Product A."},
		"missing identity":     {"", "", "CVE-2026-119069 affects Product A."},
	} {
		t.Run(name, func(t *testing.T) {
			e := NewContentEnricher()
			e.client.Transport = enrichRoundTrip(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			item := scraper.RawItem{Source: "nvd", SourceID: tc.sourceID, Content: "original", Metadata: map[string]string{"cve": tc.cve, "vendor_advisory_urls": `["https://example.com/advisory"]`}}
			errs := e.Enrich(context.Background(), &item)
			if len(errs) == 0 || !strings.Contains(errs[0].Error(), "does not unambiguously match NVD source CVE") || item.Content != "original" {
				t.Fatalf("expected source CVE mismatch rejection, errors=%v content=%q", errs, item.Content)
			}
		})
	}
}

func TestPlainTextVendorAdvisoryMustFitGroundingWindow(t *testing.T) {
	const target = "CVE-2026-119069"
	body := target + "\n" + strings.Repeat("Vendor evidence. ", maxArticleLen/16)
	e := NewContentEnricher()
	e.client.Transport = enrichRoundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	item := scraper.RawItem{Source: "nvd", SourceID: "nvd:" + target, Title: target, Content: "original", Metadata: map[string]string{"cve": target, "affected_ranges": "Product A: < 2.0", "vendor_advisory_urls": `["https://example.com/advisory"]`}}
	errs := e.Enrich(context.Background(), &item)
	if len(errs) == 0 || !strings.Contains(errs[0].Error(), "does not fit") || item.Content != "original" {
		t.Fatalf("oversized advisory was not deferred: errors=%v", errs)
	}
}

func TestPlainTextBudgetIncludesOtherAdvisoryContent(t *testing.T) {
	const target = "CVE-2026-119069"
	// Both advisories fit the article window; the record data that the fact
	// check receives with them does not fit beside them.
	html := strings.Repeat("b", maxArticleLen-5000)
	e := NewContentEnricher()
	e.client.Transport = enrichRoundTrip(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/plain") {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader(target + "\n" + strings.Repeat("a", 4000)))}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader("<p>" + html + "</p>"))}, nil
	})
	item := scraper.RawItem{Source: "nvd", SourceID: "nvd:" + target, Title: target, Content: "original", Metadata: map[string]string{"cve": target, "affected_ranges": strings.Repeat("range ", 1000), "vendor_advisory_urls": `["https://example.com/plain","https://example.com/html"]`}}
	errs := e.Enrich(context.Background(), &item)
	if len(errs) == 0 || !strings.Contains(errs[0].Error(), "does not fit") || strings.Contains(item.Content, strings.Repeat("a", 4000)) || !strings.Contains(item.Content, html) {
		t.Fatalf("expected plaintext deferred and prior HTML retained: errors=%v", errs)
	}
}

func TestVendorPlainTextRejectsBinaryAndOversizedContent(t *testing.T) {
	for name, tc := range map[string]struct{ contentType, body string }{
		"binary NUL":          {"text/plain", "advisory\x00binary"},
		"invalid UTF-8":       {"text/plain", string([]byte{0xff})},
		"empty":               {"text/plain", " \n\t"},
		"unsupported charset": {"text/plain; charset=iso-8859-1", "anything"},
		"false ASCII":         {"text/plain; charset=us-ascii", "Café"},
		"oversized":           {"text/plain", strings.Repeat("a", maxFetchBytes+1)},
		"nontext":             {"application/octet-stream", "advisory"},
	} {
		t.Run(name, func(t *testing.T) {
			e := NewContentEnricher()
			e.client.Transport = enrichRoundTrip(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {tc.contentType}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			item := scraper.RawItem{Source: "nvd", Content: "original", Metadata: map[string]string{"vendor_advisory_urls": `["https://example.com/advisory"]`}}
			if errs := e.Enrich(context.Background(), &item); len(errs) == 0 {
				t.Fatal("unsafe or incomplete advisory accepted")
			}
			if item.Content != "original" {
				t.Fatal("unsafe or incomplete content appended")
			}
		})
	}
}

func TestPlainTextVendorAdvisoryRejectsPrivateRedirect(t *testing.T) {
	requests := 0
	e := NewContentEnricher()
	e.client.Transport = enrichRoundTrip(func(r *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"http://127.0.0.1/private"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})
	item := scraper.RawItem{Source: "nvd", Content: "original", Metadata: map[string]string{"vendor_advisory_urls": `["https://example.com/advisory"]`}}
	if errs := e.Enrich(context.Background(), &item); len(errs) == 0 || requests != 1 || item.Content != "original" {
		t.Fatalf("unsafe redirect: errors=%v requests=%d", errs, requests)
	}
}

func TestNonVendorPlainTextRemainsUnsupported(t *testing.T) {
	e := NewContentEnricher()
	e.client.Transport = enrichRoundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("text"))}, nil
	})
	item := scraper.RawItem{Source: "rss", URL: "https://example.com/article", Content: "original", NeedsFullArticle: true}
	if errs := e.Enrich(context.Background(), &item); len(errs) == 0 {
		t.Fatal("generic article unexpectedly treated as a vendor advisory")
	}
}

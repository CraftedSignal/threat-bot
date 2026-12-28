package pipeline

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// Incident: the retained oss-security input was a unique 670-byte excerpt
// ending in ...<br>, above the optional enrichment threshold. Exercise native
// RSS acquisition and real HTTP enrichment, including an old pinned candidate.
func TestOSSSecurityRSSFetchesCompleteAdvisoryBeyondThinThreshold(t *testing.T) {
	for _, available := range []bool{true, false} {
		t.Run(fmt.Sprintf("available=%v", available), func(t *testing.T) {
			const advisoryURL = "http://93.184.216.34/advisory"
			const fullFinding = "The affected operation starts at version 1.90; the separate update operation starts at 1.69."
			summary := strings.Repeat("x", 661) + "...<br>"
			var articleRequests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/feed":
					w.Header().Set("Content-Type", "application/rss+xml")
					fmt.Fprintf(w, `<rss version="2.0"><channel><title>Security notices</title><link>https://example.com</link><description>Notices</description><item><title>CVE-2099-9003 advisory</title><guid>%s</guid><link>%s</link><description><![CDATA[%s]]></description><pubDate>%s</pubDate></item></channel></rss>`, advisoryURL, advisoryURL, summary, time.Now().UTC().Format(time.RFC1123Z))
				case "/advisory":
					articleRequests.Add(1)
					if !available {
						http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
						return
					}
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprintf(w, `<html><body><main><h1>CVE-2099-9003 advisory</h1><p>%s</p><p>Upgrade to the corrected release. CVE-2099-9998 is an unrelated comparison.</p></main></body></html>`, fullFinding)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			ctx := context.Background()
			items, err := scraper.NewRSS("oss-security", srv.URL+"/feed").Poll(ctx, time.Now().Add(-time.Hour))
			if err != nil || len(items) != 1 {
				t.Fatalf("native RSS acquisition: count=%d error=%v", len(items), err)
			}
			item := items[0]
			if len(item.Content) != 670 || item.RSSDuplicateBytes != 0 || !strings.HasSuffix(strings.TrimSpace(item.Content), "...<br>") {
				t.Fatal("fixture must retain the actual unique excerpt shape")
			}
			if !item.NeedsFullArticle || item.BodyCVEsAreSubjects {
				t.Fatal("oss-security excerpts require acquisition without declaring every quoted body CVE a subject")
			}
			other, err := scraper.NewRSS("ordinary-news", srv.URL+"/feed").Poll(ctx, time.Now().Add(-time.Hour))
			if err != nil || len(other) != 1 || other[0].NeedsFullArticle || shouldEnrich(other[0]) {
				t.Fatal("ordinary RSS policy or the existing optional threshold changed", err)
			}
			d, err := storage.Open(filepath.Join(t.TempDir(), "acquisition.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			p := New(Config{DB: d, Logger: quietLogger()})
			p.cveVerifier = nil
			// The production safety preflight still sees a public numeric URL;
			// this fixture alone routes its HTTP transport to the local server.
			local, _ := url.Parse(srv.URL)
			p.enricher.client = &http.Client{Transport: enrichRoundTrip(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() != advisoryURL {
					return nil, fmt.Errorf("unexpected fixture URL")
				}
				cloned := req.Clone(req.Context())
				target := *req.URL
				target.Host, target.Scheme = local.Host, local.Scheme
				cloned.URL = &target
				return srv.Client().Do(cloned)
			})}
			legacy := item
			legacy.NeedsFullArticle = false
			legacy.Revision = legacy.ContentRevision()
			item.Revision = item.ContentRevision()
			if legacy.Revision == item.Revision {
				t.Fatal("required acquisition must be a genuine changed input, not reuse the pinned excerpt")
			}
			state := processingCandidate{Item: legacy, PinnedInput: legacy.EvidenceRevision(), BriefYAML: "retained paid candidate", GroundingAttemptCount: 1}
			if err := p.saveCandidate(p.processingInputKey(legacy), state, time.Time{}); err != nil {
				t.Fatal(err)
			}
			before, err := d.GetProcessingCheckpoint(item.SourceID)
			if err != nil || before == nil {
				t.Fatal("retained candidate missing", err)
			}
			refreshed, refreshErr := p.refreshSourceEvidence(ctx, item)
			if articleRequests.Load() != 1 || !refreshed.Enriched || refreshed.BodyCVEsAreSubjects {
				t.Fatal("native source refresh did not attempt the complete advisory exactly once")
			}
			if available {
				if refreshErr != nil || refreshed.NeedsFullArticle || !strings.Contains(p.groundingEvidence(refreshed, nil, ""), fullFinding) {
					t.Fatal("complete advisory finding missing from native grounding input", refreshErr)
				}
				if strings.Join(subjectCVEs(refreshed), ",") != "CVE-2099-9003" {
					t.Fatal("quoted body CVE became a declared subject")
				}
			} else if refreshErr == nil || !refreshed.NeedsFullArticle || refreshed.Content != item.Content {
				t.Fatal("failed acquisition claimed complete evidence")
			}
			after, err := d.GetProcessingCheckpoint(item.SourceID)
			if err != nil || after == nil || *after != *before {
				t.Fatal("acquisition mutated the retained paid checkpoint", err)
			}
			t.Logf("available=%v rss_bytes=%d article_requests=%d complete=%v evidence_sha256=%x paid_checkpoint_preserved=true", available, len(item.Content), articleRequests.Load(), !refreshed.NeedsFullArticle, sha256.Sum256([]byte(refreshed.Content)))
		})
	}
}

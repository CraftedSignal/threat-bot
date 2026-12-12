package publisher

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

// Fail at actual object-upload boundaries, including an alias upload after the
// nested STIX callback has already staged its immutable artifacts and index.
type enrichProjectionFailure struct {
	phase       string
	failed      bool
	stixUploads int
	indexStaged bool
}

func (f *enrichProjectionFailure) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		_ = r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(raw))
		var marker struct {
			Type    string          `json:"type"`
			Version string          `json:"version"`
			Rolling json.RawMessage `json:"rolling"`
		}
		_ = json.Unmarshal(raw, &marker)
		if marker.Version == "2.0" && len(marker.Rolling) > 0 {
			f.indexStaged = true
		}
		fail := f.phase == "markdown" && bytes.HasPrefix(raw, []byte("---\n"))
		if marker.Type == "bundle" {
			f.stixUploads++
			fail = fail || f.phase == "late-stix" && f.indexStaged
		}
		if fail {
			f.failed = true
			return &http.Response{StatusCode: 503, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("fixture projection unavailable")), Request: r}, nil
		}
	}
	return http.DefaultTransport.RoundTrip(r)
}

func TestGCSVendorsEnrichmentAbortsRequiredProjectionFailure(t *testing.T) {
	for _, phase := range []string{"markdown", "late-stix"} {
		t.Run(phase, func(t *testing.T) {
			p, store, db, endpoint := storagePublisherFixture(t)
			p.UseSegmented = true
			recent := strings.Replace(outboxBriefYAML("vendor-fixture", "Foxit PDF Reader issue"), "2026-02-20T10:00:00Z", time.Now().UTC().Format(time.RFC3339), 1)
			if err := p.Publish(recent); err != nil {
				t.Fatal(err)
			}
			if err := p.Flush(); err != nil {
				t.Fatal(err)
			}
			brief, err := p.prepareBrief(recent)
			if err != nil {
				t.Fatal(err)
			}
			// Model maintenance repairing a missing public projection; this reaches the
			// upload boundary without an unrelated append-only activity validation error.
			if err = p.withAtomicPublication("seed missing Markdown", func() error { return p.stageGitDelete(publicMarkdownPath(*brief)) }); err != nil {
				t.Fatal(err)
			}
			before, generation, err := store.ReadHead(context.Background(), feedstore.Feed)
			if err != nil {
				t.Fatal(err)
			}
			fail := &enrichProjectionFailure{phase: phase}
			p.feedStore, err = feedstore.NewTestStore("test", endpoint, func(context.Context) (string, error) { return "fixture", nil }, &http.Client{Transport: fail})
			if err != nil {
				t.Fatal(err)
			}
			p.llmClient = &enrichMockLLM{resp: `{"affected_vendors":["Foxit"],"affected_products":["Foxit PDF Reader"]}`}
			var logs bytes.Buffer
			p.logger = slog.New(slog.NewTextHandler(&logs, nil))
			err = p.EnrichVendorProduct(context.Background(), nil, false)
			if !fail.failed {
				t.Fatalf("did not reach %s upload boundary: %+v; err=%v", phase, fail, fmt.Errorf("%v logs: %s", err, logs.String()))
			}
			if phase == "late-stix" && (!fail.indexStaged || fail.stixUploads < 2) {
				t.Fatalf("failure was not after immutable STIX and index staging: %+v", fail)
			}
			if err == nil {
				t.Errorf("%s projection failure reported successful enrichment", phase)
			}
			after, afterGeneration, readErr := store.ReadHead(context.Background(), feedstore.Feed)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if after != before || afterGeneration != generation {
				t.Errorf("%s failure exposed a partial release: before=%+v after=%+v", phase, before, after)
			}
			if strings.Contains(logs.String(), "enrich complete") {
				t.Error("failed maintenance logged successful completion")
			}
			attempt, err := db.UnresolvedPublicationAttempt("feed")
			if err != nil || attempt != nil {
				t.Fatalf("definite preparation failure not cleanly aborted: %+v %v", attempt, err)
			}
			// No work was acknowledged. The same explicit maintenance can retry from the
			// unchanged source and publish all projections through one later commit.
			p.feedStore = store
			if err = p.EnrichVendorProduct(context.Background(), nil, false); err != nil {
				t.Fatal(err)
			}
			final, _, err := store.ReadHead(context.Background(), feedstore.Feed)
			if err != nil {
				t.Fatal(err)
			}
			if final.Sequence != before.Sequence+1 {
				t.Errorf("retry produced extra commits: %d -> %d", before.Sequence, final.Sequence)
			}
			manifest, _, err := p.fetchManifest()
			if err != nil || len(manifest.Segments) != 1 {
				t.Fatalf("manifest %+v %v", manifest, err)
			}
			segment, _, err := p.fetchManifestSegment(manifest.Segments[0])
			if err != nil {
				t.Fatal(err)
			}
			if len(segment.Briefs) != 1 || fmt.Sprint(segment.Briefs[0].AffectedProducts) != "[Foxit PDF Reader]" {
				t.Fatalf("maintenance work was lost: %+v", segment)
			}
		})
	}
}

func TestGitVendorEnrichmentKeepsLegacyProjectionFailurePolicy(t *testing.T) {
	for _, phase := range []string{"markdown", "late-stix"} {
		t.Run(phase, func(t *testing.T) {
			repo, p := newFakeFeedRepo(t)
			p.UseSegmented = true
			recent := strings.Replace(outboxBriefYAML("vendor-git", "Foxit PDF Reader issue"), "2026-02-20T10:00:00Z", time.Now().UTC().Format(time.RFC3339), 1)
			if err := p.Publish(recent); err != nil {
				t.Fatal(err)
			}
			if err := p.Flush(); err != nil {
				t.Fatal(err)
			}
			brief, err := p.prepareBrief(recent)
			if err != nil {
				t.Fatal(err)
			}
			if err = p.withAtomicPublication("seed missing Markdown", func() error { return p.stageGitDelete(publicMarkdownPath(*brief)) }); err != nil {
				t.Fatal(err)
			}
			p.llmClient = &enrichMockLLM{resp: `{"affected_vendors":["Foxit"],"affected_products":["Foxit PDF Reader"]}`}
			indexStaged, failed := false, false
			interceptPublicationAPI(t, repo, p, func(w http.ResponseWriter, r *http.Request) bool {
				staged := r.Header.Get("X-Threat-Bot-Path")
				if staged == "site/static/stix/index.json" {
					indexStaged = true
				}
				fail := phase == "markdown" && strings.HasPrefix(staged, publicMarkdownDir)
				fail = fail || phase == "late-stix" && indexStaged && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/site/static/stix/") && !strings.Contains(r.URL.Path, "/releases/")
				if fail {
					failed = true
					w.WriteHeader(http.StatusForbidden)
					_, _ = io.WriteString(w, `{"message":"fixture projection denied"}`)
					return true
				}
				return false
			})
			repo.mu.Lock()
			before := repo.refUpdates
			repo.mu.Unlock()
			if err = p.EnrichVendorProduct(context.Background(), nil, false); err != nil {
				t.Fatalf("legacy Git failure policy changed: %v", err)
			}
			if !failed {
				t.Fatal("legacy fixture did not exercise projection failure")
			}
			repo.mu.Lock()
			after := repo.refUpdates
			repo.mu.Unlock()
			if after != before+1 {
				t.Fatalf("legacy transaction behavior changed: %d -> %d", before, after)
			}
		})
	}
}

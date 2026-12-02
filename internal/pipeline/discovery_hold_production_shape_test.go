package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

type discoveryHoldProbeClient struct {
	claimRetryLLM
	prefetched int
}

func (c *discoveryHoldProbeClient) Prefetch(_ context.Context, reqs []llm.Request) {
	c.prefetched += len(reqs)
}
func (c *discoveryHoldProbeClient) Cached(llm.Request, any) bool { return false }
func (c *discoveryHoldProbeClient) Release()                     {}

func TestDiscoveryHoldSearchRotationAndRestartWithPrefetch(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "db")
	item := claimRetryItem()
	item.SourceID = "public-web-social-search:2127856152754987291"
	item.URL = "https://x.com/research/status/2127856152754987291"
	item.Discovery.OriginalURL = item.URL
	item.Discovery.ContextComplete = false
	item.Enriched = false
	item.Content = strings.Repeat("A stable search result with uncertain observations. ", 20)
	c := &discoveryHoldProbeClient{}
	firstPrefetched := -1
	for i := 0; i < 3; i++ {
		db, err := storage.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		item.Discovery.DiscoveryURL = []string{"https://search.example/?q=a", "https://search.example/?q=b", "https://search.example/?q=c"}[i]
		p := New(Config{DB: db, LLMClient: c, QualityThreshold: 1, ProcessingPolicy: "provider/model", Logger: quietLogger()})
		if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			firstPrefetched = c.prefetched
		} else if c.prefetched != firstPrefetched {
			t.Fatalf("prefetch repeated paid work: first=%d now=%d", firstPrefetched, c.prefetched)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if c.checks != 1 || c.extractions != 1 || c.qualities != 1 {
		t.Fatalf("repeated calls: quality=%d extraction=%d claim=%d prefetch=%d", c.qualities, c.extractions, c.checks, c.prefetched)
	}
}

func TestDiscoveryHoldDiagnosisContainsOnlyChangeCategories(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := claimRetryItem()
	item.Source = "public-web-social-search"
	item.Discovery.DiscoveryURL = "https://example.test/first-secret"
	item.Content = strings.Repeat("first-sensitive-source-content ", 20)
	var logs bytes.Buffer
	c := &claimRetryLLM{}
	cfg := Config{DB: db, LLMClient: c, QualityThreshold: 1, Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
	if err := New(cfg).Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	logs.Reset()
	item.Content = strings.Repeat("second-sensitive-source-content ", 20)
	item.Discovery.DiscoveryURL = "https://example.test/second-secret"
	if err := New(cfg).Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	var diagnostic map[string]any
	for _, line := range strings.Split(logs.String(), "\n") {
		var record map[string]any
		if json.Unmarshal([]byte(line), &record) == nil && record["msg"] == "reassessing held discovery claim" {
			diagnostic = record
			break
		}
	}
	if diagnostic == nil {
		t.Fatalf("missing diagnostic log")
	}
	if diagnostic["content_changed"] != true || diagnostic["search_provenance_changed"] != true || diagnostic["policy_changed"] != false || diagnostic["title_changed"] != false || diagnostic["other_evidence_possible"] != false {
		t.Fatalf("incorrect diagnostic categories: %v", diagnostic)
	}
	raw, err := json.Marshal(diagnostic)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"first-sensitive", "second-sensitive", "first-secret", "second-secret"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("diagnostic exposed source content")
		}
	}
	if c.checks != 2 || c.extractions != 2 || c.qualities != 2 {
		t.Fatalf("changed source did not receive normal checks: %+v", c)
	}
}

func TestDiscoveryHoldDiagnosisPolicyAndCheckpointMismatch(t *testing.T) {
	for _, mode := range []string{"policy", "saved_evidence"} {
		t.Run(mode, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			item := claimRetryItem()
			item.Discovery.DiscoveryURL = "https://example.test/first"
			var logs bytes.Buffer
			c := &claimRetryLLM{}
			cfg := Config{DB: db, LLMClient: c, QualityThreshold: 1, ProcessingPolicy: "original", Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
			if err := New(cfg).Process(context.Background(), []scraper.RawItem{item}); err != nil {
				t.Fatal(err)
			}
			logs.Reset()
			item.Discovery.DiscoveryURL = "https://example.test/second"
			if mode == "policy" {
				cfg.ProcessingPolicy = "changed"
			} else {
				cp, err := db.GetProcessingCheckpoint(item.SourceID)
				if err != nil || cp == nil {
					t.Fatal("missing checkpoint")
				}
				var state processingCandidate
				if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
					t.Fatal(err)
				}
				state.EvidenceKey = "stale"
				payload, err := yaml.Marshal(state)
				if err != nil {
					t.Fatal(err)
				}
				cp.Payload = string(payload)
				if err := db.PutProcessingCheckpoint(*cp); err != nil {
					t.Fatal(err)
				}
			}
			if err := New(cfg).Process(context.Background(), []scraper.RawItem{item}); err != nil {
				t.Fatal(err)
			}
			var diagnostic map[string]any
			for _, line := range strings.Split(logs.String(), "\n") {
				var r map[string]any
				if json.Unmarshal([]byte(line), &r) == nil && r["msg"] == "reassessing held discovery claim" {
					diagnostic = r
					break
				}
			}
			if diagnostic == nil || diagnostic["search_provenance_changed"] != true || diagnostic["policy_changed"] != (mode == "policy") || diagnostic["saved_evidence_mismatch"] != (mode == "saved_evidence") {
				t.Fatalf("unexpected diagnostic %v", diagnostic)
			}
		})
	}
}

func TestDiscoveryHoldDiagnosisRequestIdentityMismatch(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := claimRetryItem()
	item.SourceID = "other:https://example.test/?token=PRIVATE_ID_SENTINEL"
	var logs bytes.Buffer
	c := &claimRetryLLM{}
	cfg := Config{DB: db, LLMClient: c, QualityThreshold: 1, Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
	if err := New(cfg).Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatal("missing checkpoint")
	}
	var state processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	state.ClaimAssessment.RequestDigest = "private-digest-marker"
	payload, err := yaml.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	cp.Payload = string(payload)
	if err := db.PutProcessingCheckpoint(*cp); err != nil {
		t.Fatal(err)
	}
	logs.Reset()
	if err := New(cfg).Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "held discovery claim request identity changed") || strings.Contains(logs.String(), "private-digest-marker") {
		t.Fatal("missing or unsafe request identity diagnostic")
	}
	for _, line := range strings.Split(logs.String(), "\n") {
		var r map[string]any
		if json.Unmarshal([]byte(line), &r) == nil && r["msg"] == "held discovery claim request identity changed" && (r["source_id"] != "other" || strings.Contains(line, "PRIVATE_ID_SENTINEL")) {
			t.Fatal("request identity diagnostic exposed source ID")
		}
	}
	if c.checks != 2 || c.extractions != 1 || c.qualities != 1 {
		t.Fatalf("request mismatch changed work unexpectedly: checks=%d extractions=%d qualities=%d", c.checks, c.extractions, c.qualities)
	}
}

func TestDiscoveryHoldDiagnosisSourceIDCannotLeak(t *testing.T) {
	for i, tc := range []struct{ input, want string }{
		{"public-web-social-search:2127856152754987291", "public-web-social-search:2127856152754987291"},
		{"public-web-social-search:https://example.test/?token=PRIVATE_ID_SENTINEL", "other"},
		{"another:https://example.test/?token=PRIVATE_ID_SENTINEL", "other"},
		{"public-web-social-search:" + strings.Repeat("1", 33), "other"},
		{"public-web-social-search:", "other"},
	} {
		t.Run(fmt.Sprintf("case_%d", i), func(t *testing.T) {
			if got := safeDiscoveryDiagnosticSourceID(tc.input); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
	db := mustOpenTestDB(t)
	defer db.Close()
	item := claimRetryItem()
	item.SourceID = "other:https://example.test/?token=PRIVATE_ID_SENTINEL"
	var logs bytes.Buffer
	c := &claimRetryLLM{}
	cfg := Config{DB: db, LLMClient: c, QualityThreshold: 1, Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
	if err := New(cfg).Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	logs.Reset()
	item.Content += " Changed source evidence."
	if err := New(cfg).Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, line := range strings.Split(logs.String(), "\n") {
		var r map[string]any
		if json.Unmarshal([]byte(line), &r) == nil && r["msg"] == "reassessing held discovery claim" {
			found = true
			if r["source_id"] != "other" || strings.Contains(line, "PRIVATE_ID_SENTINEL") {
				t.Fatal("diagnostic exposed source ID")
			}
		}
	}
	if !found {
		t.Fatal("missing diagnostic")
	}
}

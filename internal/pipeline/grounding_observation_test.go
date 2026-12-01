package pipeline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

func TestInitialGroundingObservationDoesNotLogSourceOrModelText(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	item := scraper.RawItem{SourceID: "private source id", Revision: "private source revision text"}
	result := &GroundingResult{Issues: []string{"private issue 1", "private issue 2", "private issue 3"}, Findings: []GroundingFinding{
		{Kind: groundingKindMaterialOmission, Field: "affected_products", Subject: "private subject", SourceQuote: "private source quote", Reason: "private reason", Issue: "private issue 1"},
		{Kind: "private unknown kind", Field: "private field", BriefQuote: "private generated text", Issue: "private issue 2"},
	}}
	logInitialGroundingAssessment(logger, item, "private attempt", result)
	var event map[string]any
	if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "private") {
		t.Fatalf("untrusted text leaked: %s", logs.String())
	}
	digest := sha256.Sum256([]byte(item.ContentRevision()))
	sourceDigest := sha256.Sum256([]byte(item.SourceID))
	if event["source_revision_sha256"] != hex.EncodeToString(digest[:]) || event["source_id_sha256"] != hex.EncodeToString(sourceDigest[:]) || event["attempt_id"] != "unknown" {
		t.Fatalf("incorrect attribution: %#v", event)
	}
	if event["finding_count"] != float64(3) || event["unstructured_count"] != float64(1) {
		t.Fatalf("incorrect counts: %#v", event)
	}
	findings := event["finding_categories"].([]any)
	first := findings[0].(map[string]any)
	second := findings[1].(map[string]any)
	if first["kind"] != "material_omission" || first["field"] != "affected_products" || second["kind"] != "other" || second["field"] != "other" {
		t.Fatalf("bad categories: %#v", findings)
	}
}

func TestInitialGroundingObservationBoundsCategories(t *testing.T) {
	var logs bytes.Buffer
	result := &GroundingResult{Issues: make([]string, 100), Findings: make([]GroundingFinding, 100)}
	logInitialGroundingAssessment(slog.New(slog.NewJSONHandler(&logs, nil)), scraper.RawItem{Revision: "revision"}, "attempt", result)
	var event map[string]any
	if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if len(event["finding_categories"].([]any)) != 32 || event["categories_truncated"] != true || event["finding_count"] != float64(100) {
		t.Fatalf("categories were not bounded: %#v", event)
	}
}

func TestInitialGroundingObservationDoesNotAddCallsOrLogRecheck(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	checks, repairs := 0, 0
	client := shutdownStageLLM{
		generate: func(_ context.Context, _, system string) (string, error) {
			if strings.HasPrefix(system, groundingRepairSystemPrompt) {
				repairs++
			}
			return validWindowsPathBriefYAML, nil
		},
		generateJSON: func(_ context.Context, _, _ string, out any) error {
			checks++
			r := out.(*GroundingResult)
			r.Grounded = false
			r.Issues = []string{"unsupported claim"}
			return nil
		},
	}
	var logs bytes.Buffer
	item := scraper.RawItem{SourceID: "nvd:CVE-2099-1234", Source: "cisa-kev", Revision: "revision-one", Title: "Vendor security advisory", Content: strings.Repeat("Confirmed vendor notice. ", 30), SigmaRule: &scraper.SigmaRule{Title: "Rule"}}
	cfg := Config{DB: db, LLMClient: client, QualityThreshold: 3, MaxGroundingAttempts: 3, Logger: slog.New(slog.NewJSONHandler(&logs, nil)), RetryBackoff: -time.Second}
	if err := New(cfg).processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if checks != 2 || repairs != 1 {
		t.Fatalf("unexpected calls: checks=%d repairs=%d", checks, repairs)
	}
	var observations []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var event map[string]any
		if json.Unmarshal([]byte(line), &event) == nil && event["msg"] == "grounding initial assessment" {
			observations = append(observations, event)
		}
	}
	if len(observations) != 1 {
		t.Fatalf("expected first check only, got %d: %s", len(observations), logs.String())
	}
	digest := sha256.Sum256([]byte(item.ContentRevision()))
	if observations[0]["source_revision_sha256"] != hex.EncodeToString(digest[:]) || observations[0]["attempt_id"] == "" {
		t.Fatalf("bad observation attribution: %#v", observations[0])
	}
}

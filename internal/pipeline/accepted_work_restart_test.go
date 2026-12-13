package pipeline

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

type acceptedClaimLLM struct{ claimRetryLLM }

func (c *acceptedClaimLLM) GenerateStructured(ctx context.Context, prompt, system string, schema *llm.Schema, out any) error {
	if system == groundingClaimsSystem {
		return c.claimRetryLLM.GenerateStructured(ctx, prompt, system, schema, out)
	}
	c.assemblies++
	return errors.New("assembly unavailable")
}

func (c *acceptedClaimLLM) GenerateJSON(ctx context.Context, prompt, system string, out any) error {
	if err := c.claimRetryLLM.GenerateJSON(ctx, prompt, system, out); err != nil {
		return err
	}
	if e, ok := out.(*ExtractionResult); ok {
		e.ClaimAssessment.Likelihood = "likely"
		e.ClaimAssessment.EstablishedFacts = []string{"A researcher reported memory observations."}
		e.ClaimAssessment.Evidence = []ClaimEvidence{
			{Type: "first_party_observation", Detail: "A researcher discusses uncertain memory observations in Example Harbor.", SourceURL: claimRetryItem().URL},
			{Type: "mechanism", Detail: "A researcher discusses uncertain memory observations in Example Harbor.", SourceURL: claimRetryItem().URL},
		}
	}
	return nil
}

// Losing the accepted result at assembly failure must not buy another claim check.
func TestAcceptedDiscoveryClaimSurvivesAssemblyFailureAndDatabaseRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accepted.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	client := &acceptedClaimLLM{claimRetryLLM: claimRetryLLM{grounded: true}}
	item := claimRetryItem()
	for delivery := range 3 {
		p := New(Config{DB: db, LLMClient: client, QualityThreshold: 1, Logger: quietLogger(), ProcessingPolicy: "provider/model-v1"})
		if err := p.processItem(context.Background(), item); err == nil || !strings.Contains(err.Error(), "assembly") {
			t.Fatalf("delivery %d did not fail assembly: %v", delivery, err)
		}
		cp, err := db.GetProcessingCheckpoint(item.SourceID)
		if err != nil || cp == nil {
			t.Fatalf("accepted work lost: %v", err)
		}
		var state processingCandidate
		if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
			t.Fatal(err)
		}
		if state.Extraction == nil || state.Extraction.ClaimAssessment.Evidence[0].Provenance == nil {
			t.Fatal("live checker provenance was not persisted with accepted work")
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		db, err = storage.Open(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	defer db.Close()
	if client.checks != 1 || client.qualities != 1 || client.extractions != 1 || client.assemblies != 3 {
		t.Fatalf("accepted work purchased repeatedly: checks=%d quality=%d extraction=%d assembly=%d", client.checks, client.qualities, client.extractions, client.assemblies)
	}
}

type restartFindingLLM struct {
	contractStageLLM
	failRepair bool
}

func (c *restartFindingLLM) GenerateStructured(ctx context.Context, prompt, system string, schema *llm.Schema, out any) error {
	if system == groundingRepairSystemPrompt && c.failRepair {
		c.stages = append(c.stages, llm.CallMetadataFromContext(ctx).Stage)
		return errors.New("repair unavailable")
	}
	return c.contractStageLLM.GenerateStructured(ctx, prompt, system, schema, out)
}

// Restarting between a validated rejection and its repair must retain the quote.
func TestStructuredGroundingFindingSurvivesRepairFailureRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	finding := groundingIssue{Kind: groundingKindUnsupported, Field: "content", BriefQuote: keptClaimSentence, Reason: "The source reports no exploit chain or privilege escalation."}
	brief := keptClaimBrief("Review Windows process creation telemetry. " + keptClaimSentence)
	client := &restartFindingLLM{contractStageLLM: contractStageLLM{t: t, reports: []groundingReport{{Issues: []groundingIssue{finding}}}, repair: brief}, failRepair: true}
	cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 5, RetryBackoff: -time.Second}
	item := scraper.RawItem{SourceID: "retained:structured", Source: "research", URL: "https://vendor.example/windows", Title: "Windows path detection", Content: strings.Repeat("Windows process creation telemetry shows cmd.exe. ", 10), Enriched: true}
	p := New(cfg)
	if err := p.processCandidate(context.Background(), p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1}); err == nil || !strings.Contains(err.Error(), "repair unavailable") {
		t.Fatalf("fixture did not stop at repair: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DB = db
	client.failRepair = false
	if err := New(cfg).processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(client.stages, ","); got != "grounding,grounding_repair,grounding_repair" {
		t.Fatalf("retained flagged claim bought recheck: stages=%s", got)
	}
	if reason, ok, err := db.PipelineQuarantineReason(item.SourceID); err != nil || !ok || !strings.Contains(reason, keptClaimSentence) {
		t.Fatalf("kept claim not safely quarantined: %v %q %v", ok, reason, err)
	}
}

func TestAcceptedDiscoveryClaimInvalidationRequiresFreshChecker(t *testing.T) {
	for _, change := range []string{"source", "extraction", "model", "policy", "missing_proof", "changed_provenance", "missing_extraction", "review_hold"} {
		t.Run(change, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			item := claimRetryItem()
			client := &acceptedClaimLLM{claimRetryLLM: claimRetryLLM{grounded: true}}
			cfg := Config{DB: db, LLMClient: client, QualityThreshold: 1, Logger: quietLogger(), ProcessingPolicy: "provider/model-v1"}
			if err := New(cfg).processItem(context.Background(), item); err == nil {
				t.Fatal("fixture did not fail assembly")
			}
			cp, err := db.GetProcessingCheckpoint(item.SourceID)
			if err != nil || cp == nil {
				t.Fatalf("no accepted work: %v", err)
			}
			var state processingCandidate
			if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "source":
				item.Content += " New evidence changes the disclosed scope."
			case "extraction":
				state.Extraction.ClaimAssessment.Claim = "A different memory claim"
			case "model":
				cfg.ProcessingPolicy = "provider/model-v2"
			case "policy":
				cfg.QualityThreshold = 2
			case "changed_provenance":
				state.Extraction.ClaimAssessment.Evidence[0].Provenance.TrustedPrimary = true
			case "missing_extraction":
				state.Extraction = nil
			case "review_hold":
				state.ReviewHold = true
				state.Extraction.ClaimAssessment.Claim = "A different memory claim"
			}
			raw, err := yaml.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			if change == "missing_proof" {
				var payload map[string]any
				if err := yaml.Unmarshal(raw, &payload); err != nil {
					t.Fatal(err)
				}
				claim := payload["claimassessment"].(map[string]any)
				claim["outcome"] = "accepted"
				delete(claim, "accepteddigest")
				raw, err = yaml.Marshal(payload)
				if err != nil {
					t.Fatal(err)
				}
			}
			cp.Payload = string(raw)
			if err := db.PutProcessingCheckpoint(*cp); err != nil {
				t.Fatal(err)
			}
			_ = New(cfg).processItem(context.Background(), item)
			want := 2
			if change == "missing_extraction" || change == "review_hold" {
				want = 1
			}
			if client.checks != want {
				t.Fatalf("%s reused unvalidated acceptance or escaped hold: checks=%d want=%d", change, client.checks, want)
			}
			if change == "missing_extraction" || change == "review_hold" {
				if client.assemblies != 1 {
					t.Fatal("malformed or held checkpoint resumed assembly")
				}
				after, _ := db.GetProcessingCheckpoint(item.SourceID)
				if after == nil || after.Payload != cp.Payload {
					t.Fatal("malformed or review-held work was discarded")
				}
			}
		})
	}
}

func TestRetainedStructuredFindingChangesKeepOrdinaryRecheck(t *testing.T) {
	for _, change := range []string{"brief", "evidence", "finding_policy", "model", "legacy_issues_only", "finding_corruption"} {
		t.Run(change, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			finding := groundingIssue{Kind: groundingKindUnsupported, Field: "content", BriefQuote: keptClaimSentence, Reason: "The source reports no exploit chain or privilege escalation."}
			brief := keptClaimBrief("Review Windows process creation telemetry. " + keptClaimSentence)
			client := &restartFindingLLM{contractStageLLM: contractStageLLM{t: t, reports: []groundingReport{{Issues: []groundingIssue{finding}}}, repair: brief}, failRepair: true}
			cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 5, RetryBackoff: -time.Second}
			item := scraper.RawItem{SourceID: "retained:" + change, Source: "research", URL: "https://vendor.example/windows", Title: "Windows path detection", Content: strings.Repeat("Windows process creation telemetry shows cmd.exe. ", 10), Enriched: true}
			p := New(cfg)
			key := p.processingInputKey(item)
			if err := p.processCandidate(context.Background(), key, processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1}); err == nil {
				t.Fatal("fixture did not stop at repair")
			}
			cp, _ := db.GetProcessingCheckpoint(item.SourceID)
			var state processingCandidate
			if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "brief":
				state.BriefYAML = strings.Replace(state.BriefYAML, "Review Windows", "Inspect Windows", 1)
			case "evidence":
				state.Item.Content += " New source evidence."
			case "finding_policy":
				state.GroundingFindingPolicy = "older-evidence-contract"
			case "model":
				cfg.ProcessingPolicy = "another-model"
			case "legacy_issues_only":
				state.GroundingFindings = nil
				state.GroundingFindingsDigest = ""
			case "finding_corruption":
				state.GroundingFindings[0].BriefQuote = "Different unsupported claim"
			}
			client.failRepair = false
			// A policy transition discards old findings and runs a fresh ordinary check.
			if change == "finding_policy" {
				client.reports = []groundingReport{{Issues: []groundingIssue{finding}}}
			}
			if err := New(cfg).processCandidate(context.Background(), key, state); err != nil {
				t.Fatal(err)
			}
			stages := strings.Join(client.stages, ",")
			if change == "finding_policy" {
				if strings.Count(stages, "grounding,") != 2 {
					t.Fatalf("changed finding contract skipped fresh check: %s", stages)
				}
			} else if !strings.HasSuffix(stages, "grounding_repair,grounding_recheck") {
				t.Fatalf("%s reused stale structured finding: %s", change, stages)
			}
		})
	}
}

// Acceptance must be durable before its downstream continuation can spend.
func TestAcceptedDiscoveryClaimWriteFailureRetainsReservationBeforeAssembly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accept-write.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	client := &acceptedClaimLLM{claimRetryLLM: claimRetryLLM{grounded: true, beforeCheck: func(context.Context) {
		if _, err := raw.Exec(`CREATE TRIGGER fail_accepted_claim BEFORE INSERT ON processing_checkpoints BEGIN SELECT RAISE(ABORT, 'injected acceptance write failure'); END`); err != nil {
			t.Fatal(err)
		}
	}}}
	item := claimRetryItem()
	cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), QualityThreshold: 1}
	err = New(cfg).processItem(context.Background(), item)
	if err == nil || !strings.Contains(err.Error(), "saving accepted discovery claim") || client.checks != 1 || client.assemblies != 0 {
		t.Fatalf("undurable acceptance reached assembly: err=%v checks=%d assembly=%d", err, client.checks, client.assemblies)
	}
	if _, err := raw.Exec(`DROP TRIGGER fail_accepted_claim`); err != nil {
		t.Fatal(err)
	}
	client.beforeCheck = nil
	_ = New(cfg).processItem(context.Background(), item)
	if client.checks != 1 || client.assemblies != 0 {
		t.Fatal("lost acceptance write repurchased work before reserved deadline")
	}
	expireClaimRetry(t, db, item.SourceID)
	_ = New(cfg).processItem(context.Background(), item)
	if client.checks != 2 || client.assemblies != 1 {
		t.Fatalf("failed acceptance persistence prevented scheduled recovery: checks=%d assembly=%d", client.checks, client.assemblies)
	}
}

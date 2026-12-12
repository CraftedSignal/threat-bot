package pipeline

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// A failed same-incident decision happens after successful factual grounding.
// Retrying that publication step must not buy the same grounding verdict again.
func TestGroundedCandidateRetriesFinalizationAcrossRestartWithoutPaidGrounding(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	base := `id: acme-signing
slug: acme-signing
title: Acme certificate key recovery
summary: Certificate key recovery in the signing service.
severity: medium
published_at: "2026-12-01T00:00:00Z"
content: Signing service event.
affected_vendors: [Acme]
affected_products: [Signing Service]
references: [https://example.test/signing]
`
	if err := db.CreateDraft(&storage.Draft{ID: "acme-signing", Status: storage.StatusApproved, BriefYAML: base, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	incoming := strings.ReplaceAll(strings.ReplaceAll(validWindowsPathBriefYAML, "    detection:", "    logsource: {category: process_creation, product: windows}\n    detection:"), "Windows Path Detection", "Acme certificate key rotation") + "\naffected_vendors: [Acme]\naffected_products: [Trust Service]\n"
	checks, decisions := 0, 0
	client := shutdownStageLLM{
		generate: func(context.Context, string, string) (string, error) {
			return "", errors.New("unexpected assembly or repair")
		},
		generateJSON: func(_ context.Context, _, system string, out any) error {
			if system == groundingSystem {
				checks++
				out.(*GroundingResult).Grounded = true
				return nil
			}
			if system == sameIncidentSystemPrompt {
				decisions++
				return errors.New("decision provider unavailable")
			}
			return errors.New("unexpected model stage")
		},
	}
	var logs bytes.Buffer
	cfg := Config{DB: db, LLMClient: client, Logger: slog.New(slog.NewTextHandler(&logs, nil)), RetryBackoff: -time.Second}
	item := scraper.RawItem{SourceID: "grounded:finalization", Source: "cisa-kev", Title: "Acme certificate key rotation", URL: "https://example.test/trust", Content: "Certificate key rotation in the trust service.", Enriched: true}
	p := New(cfg)
	key := p.processingKey(item)
	state := processingCandidate{Item: item, BriefYAML: incoming, Confidence: .95, Score: 4, Extraction: &ExtractionResult{AffectedVendors: []string{"Acme"}, AffectedProducts: []string{"Trust Service"}}}
	if err := p.processCandidate(context.Background(), key, state); err != nil {
		t.Fatal(err)
	}
	if checks != 1 || decisions != 1 {
		t.Fatalf("fixture did not reach post-grounding deferral: checks=%d decisions=%d logs=%s", checks, decisions, logs.String())
	}
	for i := 0; i < 2; i++ {
		if err := New(cfg).processItem(context.Background(), item); err != nil {
			t.Fatal(err)
		}
	}
	if checks != 1 || decisions != 3 {
		t.Fatalf("finalization retry bought paid grounding: checks=%d decisions=%d", checks, decisions)
	}
	if seen, _ := db.HasSeen(item.SourceID); seen {
		t.Fatal("failed merge decision marked source seen")
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("lost grounded checkpoint: %v", err)
	}
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	// An accepted result is tied to exact source evidence and cannot authorize
	// a candidate whose source changed, even when resumed directly.
	state.Item.Content += " Changed evidence."
	if err := New(cfg).processCandidate(context.Background(), key, state); err != nil {
		t.Fatal(err)
	}
	if checks != 2 {
		t.Fatalf("changed evidence reused old verdict: checks=%d", checks)
	}
	cp, err = db.GetProcessingCheckpoint(item.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	state.BriefYAML = strings.ReplaceAll(state.BriefYAML, "Acme certificate key rotation", "Acme certificate key exposure")
	if err := New(cfg).processCandidate(context.Background(), key, state); err != nil {
		t.Fatal(err)
	}
	if checks != 3 {
		t.Fatalf("changed candidate reused old verdict: checks=%d", checks)
	}
	cp, err = db.GetProcessingCheckpoint(item.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	changedPolicy := cfg
	changedPolicy.ProcessingPolicy = "different-model"
	if err := New(changedPolicy).processCandidate(context.Background(), key, state); err != nil {
		t.Fatal(err)
	}
	if checks != 4 {
		t.Fatalf("changed policy reused old verdict: checks=%d", checks)
	}
}

func TestAcceptedGroundingIsInvalidatedWhenPrimaryRecordChanges(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := New(Config{DB: db, Logger: slog.Default()})
	item := scraper.RawItem{SourceID: "nvd:CVE-2026-1234", Source: "nvd", Title: "CVE-2026-1234 Acme Trust Service", Content: "Acme Trust Service is affected."}
	state := processingCandidate{Item: item, BriefYAML: validWindowsPathBriefYAML + "\ncves: [{id: CVE-2026-1234}]\naffected_products: [Trust Service]\n", GroundingFindingPolicy: groundingFindingPolicyVersion, PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(item)}
	p.cveVerifier.cache["CVE-2026-1234"] = &CVEMeta{Exists: true, CachedAt: time.Now(), CNAChecked: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CNAFacts: []cnaSourceFact{{CVEID: "CVE-2026-1234", Kind: "description", Text: "Acme Trust Service versions before 2.0 are affected."}}}
	state.GroundingAcceptedDigest = p.acceptedGroundingDigest(state)
	if !p.acceptedGroundingCurrent(state) {
		t.Fatal("identical current primary evidence did not match")
	}
	p.cveVerifier.cache["CVE-2026-1234"].CNAFacts[0].Text = "Acme Trust Service versions before 3.0 are affected."
	if p.acceptedGroundingCurrent(state) {
		t.Fatal("accepted verdict survived changed authoritative applicability")
	}
}

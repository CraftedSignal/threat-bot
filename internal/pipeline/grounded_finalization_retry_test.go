package pipeline

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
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
	decisionUnavailable := true
	client := shutdownStageLLM{
		generate: func(context.Context, string, string) (string, error) {
			return "", errors.New("unexpected assembly or repair")
		},
		generateJSON: func(ctx context.Context, _, system string, out any) error {
			if system == groundingSystem {
				checks++
				out.(*GroundingResult).Grounded = true
				return nil
			}
			if system == sameIncidentSystemPrompt {
				decisions++
				cp, err := db.GetProcessingCheckpoint("grounded:finalization")
				if err != nil || cp == nil || !cp.RetryAt.After(time.Now()) {
					t.Fatalf("paid decision lacked durable reservation: cp=%v err=%v", cp, err)
				}
				if stage := llm.CallMetadataFromContext(ctx).Stage; stage != "same_incident_decision" {
					t.Fatalf("decision has wrong call stage: %q", stage)
				}
				if decisionUnavailable {
					return errors.New("decision provider unavailable")
				}
				merge, prefer := false, false
				*out.(*sameIncidentLLMResponse) = sameIncidentLLMResponse{Merge: &merge, PreferIncomingNarrative: &prefer, Reason: "Distinct incident"}
				return nil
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
	if checks != 1 || decisions != 1 {
		t.Fatalf("finalization retried before durable backoff: checks=%d decisions=%d", checks, decisions)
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
	item.Content += " Changed evidence."
	state.Item = item
	state.EvidenceKey = ""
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
	state.Item = item
	state.PolicyKey = ""
	state.EvidenceKey = ""
	if err := New(changedPolicy).processCandidate(context.Background(), key, state); err != nil {
		t.Fatal(err)
	}
	if checks != 4 {
		t.Fatalf("changed policy reused old verdict: checks=%d", checks)
	}
	// Resume exactly one paid continuation per due deadline. Delay growth is
	// persisted before dispatch and caps without exhausting eventual recovery.
	for _, delay := range []time.Duration{2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, 64 * time.Minute, 2 * time.Hour, 2 * time.Hour} {
		expireClaimRetry(t, db, item.SourceID)
		before := decisions
		started := time.Now()
		if err := New(changedPolicy).processItem(context.Background(), item); err != nil {
			t.Fatal(err)
		}
		cp, err := db.GetProcessingCheckpoint(item.SourceID)
		if err != nil || cp == nil || cp.RetryAt.Before(started.Add(delay)) || cp.RetryAt.After(time.Now().Add(delay)) {
			t.Fatalf("due finalization retry did not retain delay %s: cp=%v err=%v checks=%d decisions=%d logs=%s", delay, cp, err, checks, decisions, logs.String())
		}
		if decisions != before+1 || checks != 4 {
			t.Fatalf("due retry repeated accepted work: decisions=%d/%d checks=%d", decisions, before, checks)
		}
		if err := New(changedPolicy).processItem(context.Background(), item); err != nil {
			t.Fatal(err)
		}
		if decisions != before+1 {
			t.Fatal("polling reset the finalization deadline")
		}
	}
	expireClaimRetry(t, db, item.SourceID)
	decisionUnavailable = false
	if err := New(changedPolicy).processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if checks != 4 {
		t.Fatalf("successful recovery bought full grounding: checks=%d", checks)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || !seen {
		t.Fatalf("scheduled recovery never completed: seen=%v err=%v", seen, err)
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

func TestFinalizationReservationFailureCancellationAndClosedAdmissionPreventPaidCall(t *testing.T) {
	for _, boundary := range []string{"storage", "cancelled", "closed_admission", "cancelled_after_reservation", "closed_after_reservation"} {
		t.Run(boundary, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "finalization.db")
			db, err := storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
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
			calls := 0
			gate := paidadmission.New()
			gate.Release()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			client := shutdownStageLLM{generateJSON: func(context.Context, string, string, any) error {
				calls++
				if boundary == "cancelled_after_reservation" {
					cancel()
					return context.Canceled
				}
				if boundary == "closed_after_reservation" {
					gate.Hold()
					return paidadmission.ErrDeferred
				}
				return errors.New("decision unavailable")
			}}
			cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), PaidAdmission: gate}
			item := scraper.RawItem{SourceID: "grounded:reservation", Source: "cisa-kev", Title: "Acme certificate key rotation", URL: "https://example.test/trust", Content: "Certificate key rotation in the trust service.", Enriched: true}
			p := New(cfg)
			key := p.processingInputKey(item)
			state := processingCandidate{Item: item, BriefYAML: incoming, Confidence: .95, Score: 4, Extraction: &ExtractionResult{AffectedVendors: []string{"Acme"}, AffectedProducts: []string{"Trust Service"}}, PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(item), GroundingFindingPolicy: groundingFindingPolicyVersion}
			state.GroundingAcceptedDigest = p.acceptedGroundingDigest(state)
			if err := p.saveCandidate(key, state, time.Time{}); err != nil {
				t.Fatal(err)
			}
			switch boundary {
			case "storage":
				raw, err := sql.Open("sqlite", path)
				if err != nil {
					t.Fatal(err)
				}
				defer raw.Close()
				if _, err := raw.Exec(`CREATE TRIGGER fail_finalization_reservation BEFORE INSERT ON processing_checkpoints BEGIN SELECT RAISE(ABORT, 'injected finalization reservation failure'); END`); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				cancel()
			case "closed_admission":
				gate.Hold()
			}
			err = p.processCandidate(ctx, key, state)
			wantCalls := 0
			if strings.HasSuffix(boundary, "_after_reservation") {
				wantCalls = 1
			}
			if err == nil || calls != wantCalls {
				t.Fatalf("%s allowed unrecorded finalization: calls=%d want=%d err=%v", boundary, calls, wantCalls, err)
			}
			if strings.HasPrefix(boundary, "cancelled") && !errors.Is(err, context.Canceled) {
				t.Fatalf("lost cancellation: %v", err)
			}
			if strings.HasPrefix(boundary, "closed") && !errors.Is(err, paidadmission.ErrDeferred) {
				t.Fatalf("lost admission deferral: %v", err)
			}
			cp, err := db.GetProcessingCheckpoint(item.SourceID)
			if err != nil || cp == nil {
				t.Fatalf("accepted work lost at boundary: %v", err)
			}
			var retained processingCandidate
			if err := yaml.Unmarshal([]byte(cp.Payload), &retained); err != nil {
				t.Fatal(err)
			}
			if retained.GroundingAcceptedDigest != state.GroundingAcceptedDigest {
				t.Fatal("boundary erased accepted grounding")
			}
			if wantCalls == 1 {
				if !cp.RetryAt.After(time.Now()) {
					t.Fatal("interrupted provider call lost its reservation deadline")
				}
				gate.Release()
				if err := New(cfg).processItem(context.Background(), item); err != nil {
					t.Fatal(err)
				}
				if calls != 1 {
					t.Fatal("interrupted paid decision retried before durable deadline")
				}
			}
		})
	}
}

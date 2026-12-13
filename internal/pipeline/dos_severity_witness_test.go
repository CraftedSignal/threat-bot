package pipeline

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"gopkg.in/yaml.v3"
)

const dosWitnessDraft = `id: dos-test
slug: dos-test
title: Example denial of service
summary: Crafted network input causes a denial of service.
severity: high
published_at: "2026-01-01T00:00:00Z"
content: "The source rates CVSS 8.7 High; crafted input causes a denial of service."
tags: []
references: []
`

func TestDoSSeverityWitnessInitialResumeAndGroundingVisibility(t *testing.T) {
	p := &Pipeline{}
	item := scraper.RawItem{SourceID: "test:1", Source: "sploitus", Title: "Example", Content: "CVSS 8.7 High"}
	state := processingCandidate{Item: item, PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(item)}
	validated, _, capped, err := NewBriefValidator().validateWithDoSCap(dosWitnessDraft)
	if err != nil || !capped {
		t.Fatalf("cap=%v err=%v", capped, err)
	}
	normalized := p.normalizeSeverity(validated, item, nil)
	state.BriefYAML = normalized
	p.recordDoSSeverityWitness(&state, capped, nil, false)
	normalized = state.BriefYAML
	if state.DoSSeverityWitness == nil {
		t.Fatal("validated policy decision was not recorded")
	}
	view := p.groundingViewWithDoSSeverity(normalized, state)
	for _, s := range []string{"severity: medium", "The source rates CVSS 8.7 High", "pure-dos-cap/v1", "model_inference"} {
		if !strings.Contains(view, s) {
			t.Errorf("grounding view missing %q:\n%s", s, view)
		}
	}
	encoded, err := yaml.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var restored processingCandidate
	if err := yaml.Unmarshal(encoded, &restored); err != nil {
		t.Fatal(err)
	}
	if !p.validDoSSeverityWitness(restored) {
		t.Fatal("trusted witness lost on restart")
	}
	if view != p.groundingViewWithDoSSeverity(restored.BriefYAML, restored) {
		t.Fatal("restart changed grounding request")
	}
}

func TestDoSSeverityWitnessCandidateGroundingAndCheckpoint(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	checks := 0
	outage := errors.New("test checker unavailable")
	client := referenceTestLLM{respond: func(_ context.Context, prompt, system string, _ *llm.Schema, _ any) error {
		if system != groundingSystem {
			t.Fatalf("unexpected model stage")
		}
		checks++
		for _, want := range []string{"severity: medium", "pure-dos-cap/v1", "model_inference", "CVSS 8.7 High", "Independently check the source CVSS"} {
			if !strings.Contains(prompt, want) {
				t.Errorf("grounding prompt missing %q", want)
			}
		}
		return outage
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	item := scraper.RawItem{SourceID: "test:grounding-dos", Source: "research", URL: "https://example.test/advisory", Title: "Example denial of service", Content: "The source rates CVSS 8.7 High; crafted input causes a denial of service."}
	key := p.processingInputKey(item)
	state := processingCandidate{Item: item, BriefYAML: dosWitnessDraft, Score: 5, Confidence: 1}
	if err := p.processCandidate(context.Background(), key, state); !errors.Is(err, outage) {
		t.Fatalf("want checker outage, got %v", err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("checkpoint missing: %v", err)
	}
	var saved processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
		t.Fatal(err)
	}
	if !p.validDoSSeverityWitness(saved) {
		t.Fatalf("validated decision not preserved: witness=%+v", saved.DoSSeverityWitness)
	}
	if checks != 1 {
		t.Fatalf("unexpected grounding calls: %d", checks)
	}
}

func TestDoSSeverityWitnessRepairAndFalseClaimRemainChecked(t *testing.T) {
	p := &Pipeline{}
	item := scraper.RawItem{SourceID: "test:repair", Source: "research", Content: "CVSS 8.7 High"}
	state := processingCandidate{Item: item, PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(item)}
	raw, _, capped, err := NewBriefValidator().validateWithDoSCap(dosWitnessDraft)
	if err != nil || !capped {
		t.Fatal("initial cap missing")
	}
	state.BriefYAML = p.normalizeSeverity(raw, item, nil)
	p.recordDoSSeverityWitness(&state, capped, nil, false)
	if !p.validDoSSeverityWitness(state) {
		t.Fatal("initial witness invalid")
	}
	prior := state
	// An unchanged saved candidate can keep the decision when revalidated.
	raw, _, capped, err = NewBriefValidator().validateWithDoSCap(state.BriefYAML)
	if err != nil || capped {
		t.Fatal("resumed medium was incorrectly recapped")
	}
	state.BriefYAML = p.normalizeSeverity(raw, item, nil)
	p.recordDoSSeverityWitness(&state, capped, &prior, false)
	if !p.validDoSSeverityWitness(state) {
		t.Fatal("unchanged candidate lost witness")
	}
	// A model-written repair with medium has no trusted cap, even with the same text.
	p.recordDoSSeverityWitness(&state, false, nil, true)
	if state.DoSSeverityWitness != nil {
		t.Fatal("repair inherited old provenance")
	}
	// When the repair is high, a new validation cap can establish a fresh witness.
	raw, _, capped, err = NewBriefValidator().validateWithDoSCap(dosWitnessDraft)
	if err != nil || !capped {
		t.Fatal("repaired high was not capped")
	}
	state.BriefYAML = p.normalizeSeverity(raw, item, nil)
	p.recordDoSSeverityWitness(&state, capped, nil, false)
	view := p.groundingViewWithDoSSeverity(state.BriefYAML, state)
	client := referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, out any) error {
		if !strings.Contains(prompt, "severity: medium") || !strings.Contains(prompt, "pure-dos-cap/v1") {
			t.Fatal("witness did not reach independent checker")
		}
		return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"content","brief_quote":"crafted input causes a denial of service","reason":"The source does not establish this impact."}]}`, out)
	}}
	result, err := NewGroundingChecker(client).Check(context.Background(), "Example", "Only a CVSS score is stated.", view)
	if err != nil || result.Grounded || len(result.Issues) != 1 {
		t.Fatalf("false factual claim bypassed grounding: %+v %v", result, err)
	}
}

func TestDoSSeverityWitnessRepairPipelineDoesNotReusePriorDecision(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	checks, repairs := 0, 0
	outage := errors.New("test recheck unavailable")
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, _ string, _ *llm.Schema, out any) error {
		switch llm.CallMetadataFromContext(ctx).Stage {
		case "grounding":
			checks++
			if !strings.Contains(prompt, "pure-dos-cap/v1") {
				t.Fatal("first check missing validated policy")
			}
			return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"content","brief_quote":"The service runs on Mars.","reason":"The source does not establish this."}]}`, out)
		case "grounding_repair":
			repairs++
			return structuredFromText(strings.Replace(dosWitnessDraft, "severity: high", "severity: medium", 1), out)
		case "grounding_recheck":
			checks++
			if strings.Contains(prompt, "pure-dos-cap/v1") || !strings.Contains(prompt, "severity: medium") {
				t.Fatal("recheck reused an old witness or lost severity")
			}
			return outage
		default:
			t.Fatalf("unexpected stage %q", llm.CallMetadataFromContext(ctx).Stage)
			return nil
		}
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	item := scraper.RawItem{SourceID: "test:repair-grounding", Source: "research", URL: "https://example.test/advisory", Title: "Example denial of service", Content: "The source rates CVSS 8.7 High; crafted input causes a denial of service."}
	bad := strings.Replace(dosWitnessDraft, "crafted input causes a denial of service.\"", "crafted input causes a denial of service. The service runs on Mars.\"", 1)
	state := processingCandidate{Item: item, BriefYAML: bad, Score: 5, Confidence: 1}
	if err := p.processCandidate(context.Background(), p.processingInputKey(item), state); !errors.Is(err, outage) {
		t.Fatalf("want recheck outage, got %v", err)
	}
	if checks != 2 || repairs != 1 {
		t.Fatalf("calls: checks=%d repairs=%d", checks, repairs)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("checkpoint missing: %v", err)
	}
	var saved processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.DoSSeverityWitness != nil {
		t.Fatal("model-authored repair acquired stale policy witness")
	}
}

func TestDoSSeverityWitnessSameInputsRepairRetainsOnlyPriorCap(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	outage := errors.New("test recheck unavailable")
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, _ string, _ *llm.Schema, out any) error {
		switch llm.CallMetadataFromContext(ctx).Stage {
		case "grounding":
			return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"references","brief_quote":"https://false.example/unverified","reason":"This reference is not in the source."}]}`, out)
		case "grounding_repair":
			return structuredFromText(strings.Replace(dosWitnessDraft, "severity: high", "severity: medium", 1), out)
		case "grounding_recheck":
			for _, want := range []string{"severity: medium", "pure-dos-cap/v1", "kind: model_inference", "current severity was written by the repair model"} {
				if !strings.Contains(prompt, want) {
					t.Errorf("recheck missing %q", want)
				}
			}
			return outage
		default:
			t.Fatalf("unexpected stage %q", llm.CallMetadataFromContext(ctx).Stage)
			return nil
		}
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	item := scraper.RawItem{SourceID: "test:repair-same", Source: "research", URL: "https://example.test/advisory", Title: "Example denial of service", Content: "The source rates CVSS 8.7 High; crafted input causes a denial of service."}
	draft := strings.Replace(dosWitnessDraft, "references: []", "references: [https://false.example/unverified]", 1)
	if err := p.processCandidate(context.Background(), p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: draft, Score: 5, Confidence: 1}); !errors.Is(err, outage) {
		t.Fatalf("want recheck outage, got %v", err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("checkpoint missing: %v", err)
	}
	var saved processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &saved); err != nil {
		t.Fatal(err)
	}
	if !p.validDoSSeverityWitness(saved) || saved.DoSSeverityWitness.Origin != "prior_cap" || !strings.Contains(saved.BriefYAML, "kind: model_inference") {
		t.Fatal("repair did not preserve truthful earlier-cap context")
	}
}

func TestDoSSeverityWitnessDoesNotMaskStrongerSourceEvidence(t *testing.T) {
	for _, sourceFact := range []string{
		"Example Server also permits remote code execution.",
		"Example Server was exploited in active attacks.",
	} {
		t.Run(sourceFact, func(t *testing.T) {
			p := &Pipeline{}
			item := scraper.RawItem{SourceID: "test:source-omission", Source: "research", Title: "Example Server denial of service", Content: "Example Server suffers a denial of service. " + sourceFact}
			draft := strings.ReplaceAll(dosWitnessDraft, "Example", "Example Server") + "affected_products: [Example Server]\n"
			validated, _, capped, err := NewBriefValidator().validateWithDoSCap(draft)
			if err != nil || !capped {
				t.Fatal("expected actual draft cap")
			}
			state := processingCandidate{Item: item, PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(item), BriefYAML: p.normalizeSeverity(validated, item, nil)}
			p.recordDoSSeverityWitness(&state, capped, nil, false)
			view := p.groundingViewWithDoSSeverity(state.BriefYAML, state)
			client := referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, out any) error {
				if !strings.Contains(prompt, sourceFact) || !strings.Contains(prompt, "pure-dos-cap/v1") || !strings.Contains(prompt, "severity: medium") {
					t.Fatal("source, label or provisional context missing")
				}
				for _, ref := range readReferenceFixture(t, prompt) {
					if strings.Contains(ref.Quote, sourceFact) && containsString(ref.Subjects, "Example Server") {
						return llm.DecodeStructured(fmt.Sprintf(`{"issues":[{"kind":"material_omission","field":"content","subject":"Example Server","source_evidence_id":%q,"source_quote":"","reason":"The source describes additional impact missing from the brief."}]}`, ref.ID), out)
					}
				}
				return errors.New("source fact not available as scoped evidence")
			}}
			result, err := NewGroundingChecker(client).Check(context.Background(), item.Title, groundingSource(item), view)
			if err != nil || result.Grounded || len(result.Issues) != 1 || !strings.Contains(result.Issues[0], sourceFact) {
				t.Fatalf("source omission failed to block: %+v %v", result, err)
			}
		})
	}
}

func TestDoSSeverityWitnessActualGroundedFinalDraft(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := scraper.RawItem{SourceID: "test:dos-final", Source: "research", URL: "https://example.test/advisory", Title: "Example denial of service", Content: "The source rates CVSS 8.7 High; crafted input causes a denial of service. Apply the vendor fix."}
	client := referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, out any) error {
		cp, err := db.GetProcessingCheckpoint(item.SourceID)
		if err != nil || cp == nil {
			t.Fatalf("candidate not checkpointed before grounding: %v", err)
		}
		var candidate processingCandidate
		if err := yaml.Unmarshal([]byte(cp.Payload), &candidate); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(candidate.BriefYAML, "kind: model_inference") || !strings.Contains(prompt, "severity: medium") || !strings.Contains(prompt, "pure-dos-cap/v1") {
			t.Fatal("candidate provenance or visible checker context missing")
		}
		return llm.DecodeStructured(`{"issues":[]}`, out)
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	draft := dosWitnessDraft + "affected_vendors: [Example]\naffected_products: [Example Server]\naction_plan:\n  immediate_actions:\n    - action: Apply the vendor fix\n      evidence: Apply the vendor fix\n"
	state := processingCandidate{Item: item, BriefYAML: draft, Score: 5, Confidence: 1}
	if err := p.processCandidate(context.Background(), p.processingInputKey(item), state); err != nil {
		t.Fatal(err)
	}
	entries, err := db.FindBySourceID(item.SourceID)
	if err != nil || len(entries) == 0 {
		t.Fatalf("final draft missing: %v", err)
	}
	final, err := db.GetDraft(entries[0].DraftID)
	if err != nil || final == nil {
		t.Fatalf("final draft missing: %v", err)
	}
	severity, basis := severityAndBasis(t, final.BriefYAML)
	if severity != "medium" || basis.Kind != "" {
		t.Fatalf("final severity=%q basis=%+v", severity, basis)
	}
}

func TestDoSSeverityWitnessSourceOverrideAndFinalValidator(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := scraper.RawItem{SourceID: "test:dos-source", Source: "nvd", URL: "https://example.test/advisory", Title: "Example denial of service", Content: "The source rates CVSS 8.7 High; crafted input causes a denial of service. Apply the vendor fix.", Metadata: map[string]string{"cvss": "8.7"}}
	client := referenceTestLLM{respond: func(_ context.Context, prompt, _ string, _ *llm.Schema, out any) error {
		cp, err := db.GetProcessingCheckpoint(item.SourceID)
		if err != nil || cp == nil {
			t.Fatalf("candidate missing: %v", err)
		}
		var candidate processingCandidate
		if err := yaml.Unmarshal([]byte(cp.Payload), &candidate); err != nil {
			t.Fatal(err)
		}
		if candidate.DoSSeverityWitness != nil || !strings.Contains(candidate.BriefYAML, "severity: high") || strings.Contains(prompt, "pure-dos-cap/v1") {
			t.Fatal("source override was misattributed to earlier cap")
		}
		return llm.DecodeStructured(`{"issues":[]}`, out)
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	draft := dosWitnessDraft + "affected_vendors: [Example]\naffected_products: [Example Server]\naction_plan:\n  immediate_actions:\n    - action: Apply the vendor fix\n      evidence: Apply the vendor fix\n"
	if err := p.processCandidate(context.Background(), p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: draft, Score: 5, Confidence: 1}); err != nil {
		t.Fatal(err)
	}
	entries, err := db.FindBySourceID(item.SourceID)
	if err != nil || len(entries) == 0 {
		t.Fatalf("final draft missing: %v", err)
	}
	final, err := db.GetDraft(entries[0].DraftID)
	if err != nil || final == nil {
		t.Fatalf("final draft missing: %v", err)
	}
	severity, basis := severityAndBasis(t, final.BriefYAML)
	if severity != "medium" || basis.Kind != "" {
		t.Fatalf("final validator's existing cap behavior changed: severity=%q basis=%+v", severity, basis)
	}
}

func TestDoSSeverityWitnessSameInputsRepairFinalDraftIsNotMisattributed(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := scraper.RawItem{SourceID: "test:repair-final", Source: "research", URL: "https://example.test/advisory", Title: "Example denial of service", Content: "The source rates CVSS 8.7 High; crafted input causes a denial of service. Apply the vendor fix."}
	extra := "affected_vendors: [Example]\naffected_products: [Example Server]\naction_plan:\n  immediate_actions:\n    - action: Apply the vendor fix\n      evidence: Apply the vendor fix\n"
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, _ string, _ *llm.Schema, out any) error {
		switch llm.CallMetadataFromContext(ctx).Stage {
		case "grounding":
			return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"references","brief_quote":"https://false.example/unverified","reason":"This reference is not in the source."}]}`, out)
		case "grounding_repair":
			return structuredFromText(strings.Replace(dosWitnessDraft, "severity: high", "severity: medium", 1)+extra, out)
		case "grounding_recheck":
			if !strings.Contains(prompt, "severity: medium") || !strings.Contains(prompt, "kind: model_inference") || !strings.Contains(prompt, "pure-dos-cap/v1") {
				t.Fatal("recheck lost prior-cap distinction")
			}
			return llm.DecodeStructured(`{"issues":[]}`, out)
		default:
			return fmt.Errorf("unexpected stage %q", llm.CallMetadataFromContext(ctx).Stage)
		}
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger()})
	draft := strings.Replace(dosWitnessDraft, "references: []", "references: [https://false.example/unverified]", 1) + extra
	if err := p.processCandidate(context.Background(), p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: draft, Score: 5, Confidence: 1}); err != nil {
		t.Fatal(err)
	}
	entries, err := db.FindBySourceID(item.SourceID)
	if err != nil || len(entries) == 0 {
		t.Fatalf("final draft missing: %v", err)
	}
	final, err := db.GetDraft(entries[0].DraftID)
	if err != nil || final == nil {
		t.Fatalf("final draft missing: %v", err)
	}
	severity, basis := severityAndBasis(t, final.BriefYAML)
	if severity != "medium" || basis.Kind == SeverityOperationalPolicy {
		t.Fatalf("model-authored repair misattributed to policy: severity=%q basis=%+v", severity, basis)
	}
}

func TestDoSSeverityWitnessFailsClosedForModelSourceAndChanges(t *testing.T) {
	p := &Pipeline{}
	item := scraper.RawItem{SourceID: "test:2", Source: "sploitus", Title: "Example CVE-2026-50001", Content: "CVE-2026-50001"}
	mk := func(draft string, cap bool) processingCandidate {
		s := processingCandidate{Item: item, PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(item), BriefYAML: draft}
		p.recordDoSSeverityWitness(&s, cap, nil, false)
		return s
	}
	medium, _, capped, err := NewBriefValidator().validateWithDoSCap(strings.Replace(dosWitnessDraft, "severity: high", "severity: medium", 1))
	if err != nil || capped {
		t.Fatalf("model medium cap=%v err=%v", capped, err)
	}
	model := mk(p.normalizeSeverity(medium, item, nil), capped)
	if model.DoSSeverityWitness != nil {
		t.Fatal("model medium attributed to policy")
	}
	forged, _, capped, err := NewBriefValidator().validateWithDoSCap(strings.Replace(dosWitnessDraft, "severity: high", "severity: medium\nseverity_basis:\n  kind: operational_policy\n  rule: pure-dos-cap/v1", 1))
	if err != nil || capped || strings.Contains(forged, "severity_basis") {
		t.Fatal("model forged policy provenance through validation")
	}
	high, _, capped, err := NewBriefValidator().validateWithDoSCap(dosWitnessDraft)
	if err != nil || !capped {
		t.Fatal("expected actual cap")
	}
	base := mk(p.normalizeSeverity(high, item, nil), capped)
	if !p.validDoSSeverityWitness(base) {
		t.Fatal("expected valid witness")
	}
	for _, mutate := range []func(*processingCandidate){
		func(s *processingCandidate) {
			s.BriefYAML = strings.Replace(s.BriefYAML, "Example denial of service", "Changed denial of service", 1)
		},
		func(s *processingCandidate) { s.PolicyKey = "other" },
		func(s *processingCandidate) { s.EvidenceKey = "other" },
		func(s *processingCandidate) { s.Item.Content = "new evidence" },
		func(s *processingCandidate) { s.Item.SourceID = "other" },
		func(s *processingCandidate) { s.DoSSeverityWitness.BriefDigest = "forged" },
		func(s *processingCandidate) {
			s.BriefYAML = strings.Replace(s.BriefYAML, "kind: model_inference", "kind: operational_policy\n  rule: other-policy/v1", 1)
		},
		func(s *processingCandidate) {
			s.BriefYAML = strings.Replace(s.BriefYAML, "model_inference", "source_cvss", 1)
		},
		func(s *processingCandidate) {
			s.BriefYAML = strings.Replace(s.BriefYAML, "model_inference", "source_severity", 1)
		},
	} {
		altered := base
		witness := *base.DoSSeverityWitness
		altered.DoSSeverityWitness = &witness
		mutate(&altered)
		if p.validDoSSeverityWitness(altered) {
			t.Fatal("changed candidate accepted")
		}
		view := p.groundingViewWithDoSSeverity(altered.BriefYAML, altered)
		if strings.Contains(view, "pure-dos-cap/v1") {
			t.Fatal("invalid witness entered grounding")
		}
		if !strings.Contains(view, "severity: medium") {
			t.Fatal("invalid witness hid severity")
		}
	}
	legacy := base
	legacy.DoSSeverityWitness = nil
	if p.validDoSSeverityWitness(legacy) {
		t.Fatal("legacy witness guessed")
	}
	if view := p.groundingViewWithDoSSeverity(legacy.BriefYAML, legacy); !strings.Contains(view, "severity: medium") || strings.Contains(view, "pure-dos-cap/v1") {
		t.Fatal("missing witness hid severity or asserted a policy")
	}
	source := scraper.RawItem{SourceID: "nvd:1", Source: "nvd", Metadata: map[string]string{"cvss": "8.7"}}
	sourceState := processingCandidate{Item: source, PolicyKey: p.processingPolicyKey(), EvidenceKey: p.processingKey(source), BriefYAML: p.normalizeSeverity(high, source, nil)}
	p.recordDoSSeverityWitness(&sourceState, true, nil, false)
	if sourceState.DoSSeverityWitness != nil {
		t.Fatal("source severity override attributed to cap")
	}
	// An independently verified primary score likewise supersedes the earlier cap.
	verified := statedSeverityPipeline(map[string]float64{"CVE-2026-50001": 8.7})
	cveDraft := high + "cves:\n  - id: CVE-2026-50001\n"
	cveState := processingCandidate{Item: item, PolicyKey: verified.processingPolicyKey(), EvidenceKey: verified.processingKey(item), BriefYAML: verified.normalizeSeverity(cveDraft, item, nil)}
	verified.recordDoSSeverityWitness(&cveState, true, nil, false)
	if cveState.DoSSeverityWitness != nil || !strings.Contains(cveState.BriefYAML, "severity: high") {
		t.Fatal("verified CVSS override did not take precedence")
	}
}

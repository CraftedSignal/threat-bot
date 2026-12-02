package pipeline

import (
	"context"
	"fmt"

	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"gopkg.in/yaml.v3"
)

func TestSameHeldMergeEvidence(t *testing.T) {
	checkpoint := "policykey: p\nevidencekey: e\nattemptid: a\nmergerejecteddigest: d\nissues: [one]\nextraction: {cves: [CVE-2026-1234]}\nunknown: {nested: value}\n"
	for _, tc := range []struct {
		name, review string
		want         bool
	}{
		{"empty metadata", "policykey: ''\nevidencekey: ''\nattemptid: a\nmergerejecteddigest: d\nissues: [one]\nextraction: {cves: [CVE-2026-1234]}\nunknown: {nested: value}\n", true},
		{"missing metadata", "attemptid: a\nmergerejecteddigest: d\nissues: [one]\nextraction: {cves: [CVE-2026-1234]}\nunknown: {nested: value}\n", true},
		{"equal metadata", checkpoint, true},
		{"conflicting policy", strings.Replace(checkpoint, "policykey: p", "policykey: other", 1), false},
		{"conflicting evidence", strings.Replace(checkpoint, "evidencekey: e", "evidencekey: other", 1), false},
		{"different attempt", strings.Replace(checkpoint, "attemptid: a", "attemptid: b", 1), false},
		{"different digest", strings.Replace(checkpoint, "mergerejecteddigest: d", "mergerejecteddigest: z", 1), false},
		{"different issue", strings.Replace(checkpoint, "issues: [one]", "issues: [two]", 1), false},
		{"different extraction", strings.Replace(checkpoint, "CVE-2026-1234", "CVE-2026-9999", 1), false},
		{"unknown field", strings.Replace(checkpoint, "nested: value", "nested: changed", 1), false},
		{"malformed", "issues: [", false},
		{"duplicate key", checkpoint + "attemptid: b\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameHeldMergeEvidence(checkpoint, tc.review); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestHeldMergeProbeReplayDuringRelevanceDoesNotRecreate(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := seedMergeReview(t, db)
	checks, extractions := 0, 0
	p := mergeReviewPipeline(t, db, &checks, &extractions, nil)
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateDraftYAML("draft-existing", strings.Replace(mergeReviewYAML, "A WidgetServer vulnerability was disclosed.", "A corrected WidgetServer vulnerability scope was disclosed.", 1)); err != nil {
		t.Fatal(err)
	}
	replayed := false
	p.llmClient = &cacheOnlyReviewClient{shutdownStageLLM: p.llmClient.(shutdownStageLLM), hit: true, onRead: func() {
		if !replayed {
			replayed = true
			if e := db.QueueReplay(item.Source, item.SourceID, `{}`); e != nil {
				t.Fatal(e)
			}
		}
	}}
	if err := p.processItem(context.Background(), item); err == nil {
		t.Fatal("expected changed checkpoint to be detected")
	}
	if !replayed {
		t.Fatal("probe did not reach relevance")
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp != nil {
		t.Fatalf("checkpoint recreated: %v %v", cp, err)
	}
	pending, err := db.PendingReplays(time.Now().Add(-time.Hour))
	if err != nil || len(pending) != 1 {
		t.Fatalf("replay lost: %v %v", pending, err)
	}
}

func TestHeldMergeChangedAppliedDeltaRunsMainline(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := seedMergeReview(t, db)
	checks, extractions := 0, 0
	p := mergeReviewPipeline(t, db, &checks, &extractions, nil)
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	// The previously rejected addition is no longer an addition to this target.
	if err := db.UpdateDraftYAML("draft-existing", mergeReviewYAML+"affected_os: [Windows Server 2022]\n"); err != nil {
		t.Fatal(err)
	}
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	if cp != nil {
		t.Fatal("changed applied delta was incorrectly preserved")
	}
}

type cacheOnlyReviewClient struct {
	shutdownStageLLM
	hit                  bool
	reads, providerCalls int
	onRead               func()
	invalid              string
}

func (c *cacheOnlyReviewClient) GenerateJSON(ctx context.Context, prompt, system string, out any) error {
	c.providerCalls++
	return c.shutdownStageLLM.GenerateJSON(ctx, prompt, system, out)
}
func (c *cacheOnlyReviewClient) CachedJSON(ctx context.Context, prompt, system string, out any) bool {
	c.reads++
	if c.onRead != nil {
		c.onRead()
	}
	if !c.hit {
		return false
	}
	result, ok := out.(*mergeRelevanceLLMResponse)
	if !ok {
		return false
	}
	*result = mergeRelevanceLLMResponse{Merge: boolPtr(true), ReferenceRelevant: boolPtr(true), POCRelevant: boolPtr(false), CVEs: []string{"CVE-2026-9999"}, AffectedVendors: []string{"Acme"}, AffectedProducts: []string{"WidgetServer", "SMB", "Print Spooler"}, AffectedOS: []string{"Windows Server 2022"}}
	if c.invalid == "merge" {
		result.Merge = nil
	}
	if c.invalid == "reference" {
		result.ReferenceRelevant = nil
	}
	if c.invalid == "poc" {
		result.POCRelevant = nil
	}
	return true
}

func TestProbeExtractionIsDeepCopied(t *testing.T) {
	original := &ExtractionResult{ChainedCVEs: [][]string{{"CVE-2026-1234"}}, ClaimAssessment: &ClaimAssessment{Gaps: []string{"gap"}, Evidence: []ClaimEvidence{{Detail: "detail", Provenance: &ClaimEvidenceProvenance{SourceID: "source"}}}}}
	copy := cloneMergeProbeExtraction(original)
	copy.ChainedCVEs[0][0] = "changed"
	copy.ClaimAssessment.Gaps[0] = "changed"
	copy.ClaimAssessment.Evidence[0].Detail = "changed"
	copy.ClaimAssessment.Evidence[0].Provenance.SourceID = "changed"
	if original.ChainedCVEs[0][0] != "CVE-2026-1234" || original.ClaimAssessment.Gaps[0] != "gap" || original.ClaimAssessment.Evidence[0].Detail != "detail" || original.ClaimAssessment.Evidence[0].Provenance.SourceID != "source" {
		t.Fatal("copy mutated original extraction")
	}
}

func TestProbeIncompleteCachedDecisionsFallThrough(t *testing.T) {
	for _, missing := range []string{"merge", "reference", "poc"} {
		t.Run(missing, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			item := seedMergeReview(t, db)
			checks, extractions := 0, 0
			p := mergeReviewPipeline(t, db, &checks, &extractions, nil)
			if err := p.processItem(context.Background(), item); err != nil {
				t.Fatal(err)
			}
			if err := db.UpdateDraftYAML("draft-existing", strings.Replace(mergeReviewYAML, "A WidgetServer vulnerability was disclosed.", "A corrected WidgetServer vulnerability scope was disclosed.", 1)); err != nil {
				t.Fatal(err)
			}
			client := &cacheOnlyReviewClient{shutdownStageLLM: p.llmClient.(shutdownStageLLM), hit: true, invalid: missing}
			p.llmClient = client
			if err := p.processItem(context.Background(), item); err != nil {
				t.Fatal(err)
			}
			if client.reads != 1 || client.providerCalls != 1 || checks != 2 {
				t.Fatalf("reads=%d provider=%d grounding=%d", client.reads, client.providerCalls, checks)
			}
		})
	}
}

func TestHeldMergeProbeUsesCacheOnly(t *testing.T) {
	for _, hit := range []bool{true, false} {
		t.Run(fmt.Sprintf("hit=%v", hit), func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			item := seedMergeReview(t, db)
			checks, extractions := 0, 0
			p := mergeReviewPipeline(t, db, &checks, &extractions, nil)
			if err := p.processItem(context.Background(), item); err != nil {
				t.Fatal(err)
			}
			if err := db.UpdateDraftYAML("draft-existing", strings.Replace(mergeReviewYAML, "A WidgetServer vulnerability was disclosed.", "A corrected WidgetServer vulnerability scope was disclosed.", 1)); err != nil {
				t.Fatal(err)
			}
			client := &cacheOnlyReviewClient{shutdownStageLLM: p.llmClient.(shutdownStageLLM), hit: hit}
			p.llmClient = client
			if err := p.processItem(context.Background(), item); err != nil {
				t.Fatal(err)
			}
			if client.reads != 1 {
				t.Fatalf("cache-only reads=%d", client.reads)
			}
			if hit && (client.providerCalls != 0 || checks != 1) {
				t.Fatalf("hit bought provider work: calls=%d checks=%d", client.providerCalls, checks)
			}
			if !hit && (client.providerCalls != 1 || checks != 2) {
				t.Fatalf("miss did not use existing path: calls=%d checks=%d", client.providerCalls, checks)
			}
		})
	}
}

func TestLegacyMergeHoldFallsBackWithoutOriginalExtraction(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := seedMergeReview(t, db)
	checks, extractions := 0, 0
	p := mergeReviewPipeline(t, db, &checks, &extractions, nil)
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatal(err)
	}
	var state processingCandidate
	if err = yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	state.MergeOriginalExtraction = nil
	raw, err := yaml.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	cp.Payload = string(raw)
	if err = db.PutProcessingCheckpoint(*cp); err != nil {
		t.Fatal(err)
	}
	if err = db.UpdateDraftYAML("draft-existing", strings.Replace(mergeReviewYAML, "A WidgetServer vulnerability was disclosed.", "A corrected WidgetServer vulnerability scope was disclosed.", 1)); err != nil {
		t.Fatal(err)
	}
	if err = p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if checks != 2 {
		t.Fatalf("legacy hold unexpectedly reused assessment: %d", checks)
	}
}

type cacheIntegrationCounter struct {
	llm.Client
	calls int
}

func (c *cacheIntegrationCounter) GenerateJSON(ctx context.Context, prompt, system string, out any) error {
	if system == mergeRelevanceSystemPrompt {
		c.calls++
	}
	return c.Client.GenerateJSON(ctx, prompt, system, out)
}
func TestReviewRealCachedClientReusesChangedSeverity(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := seedMergeReview(t, db)
	checks, extractions := 0, 0
	p := mergeReviewPipeline(t, db, &checks, &extractions, nil)
	live := &cacheIntegrationCounter{Client: p.llmClient}
	p.llmClient = llm.NewCachedClient(live, "review-model", db)
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	t.Logf("first relevance calls=%d checks=%d", live.calls, checks)
	if err := db.UpdateDraftYAML("draft-existing", strings.Replace(mergeReviewYAML, "severity: high", "severity: medium", 1)); err != nil {
		t.Fatal(err)
	}
	if err := p.processItem(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	t.Logf("after severity relevance calls=%d checks=%d", live.calls, checks)
	if live.calls != 1 || checks != 1 {
		t.Fatalf("cache-only probe failed to reuse original result")
	}
}

package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"gopkg.in/yaml.v3"
)

// Failure modes: validation normalizes a primary product's punctuation, the
// next preparation appends the same machine gap again, and the changed input
// buys a different batch request instead of consuming the reserved result.
// Existing duplicate and legacy machine gaps must converge without removing
// independently written limitations or a different CVE's scope.
func TestPendingGroundingScopeGapStaysStableAcrossResume(t *testing.T) {
	const id = "CVE-2026-150850"
	const product = "HashBar – WordPress Notification Bar"
	const gap = "CVE-2026-150850 / HashBar - WordPress Notification Bar: status or bounds that require interpretation. The supplied primary record cannot be mapped safely to release-version ranges; verify the installed branch against current vendor guidance. Do not infer a fixed release from these bounds; a fixed release may be reported when the supplied source explicitly states it for this product and CVE."
	const otherGap = "CVE-2099-1001 / HashBar - WordPress Notification Bar: independently recorded limitation."
	for _, retained := range []bool{false, true} {
		t.Run(map[bool]string{false: "fresh", true: "retained duplicates"}[retained], func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			var prompts []string
			client := referenceTestLLM{respond: func(_ context.Context, prompt, system string, _ *llm.Schema, out any) error {
				if system != groundingSystem {
					t.Fatalf("unexpected model stage: %s", system)
				}
				prompts = append(prompts, prompt)
				return &llm.PendingBatchError{Keys: []string{"reserved-report"}}
			}}
			cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 1}
			newPipeline := func() *Pipeline {
				p := New(cfg)
				p.cveVerifier.cache["CVE-2099-1001"] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CachedAt: time.Now(), CNAChecked: true}
				p.cveVerifier.cache[id] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CachedAt: time.Now(), CNAChecked: true,
					CNAFacts: []cnaSourceFact{{CVEID: id, Product: product, Kind: "affected", Text: `{"vendor":"DevItems","product":"HashBar – WordPress Notification Bar","defaultStatus":"unaffected","versions":[{"version":"0","status":"affected","lessThan":"2.0.9","versionType":"custom","changes":[{"at":"2.0.9","status":"unaffected"}]}]}`}}}
				return p
			}
			item := scraper.RawItem{SourceID: "nvd:" + id, Source: "nvd", Title: "HashBar " + id, Content: "HashBar WordPress Notification Bar security advisory " + id, Enriched: true}
			doc := map[string]any{"id": "scope-resume", "slug": "scope-resume", "title": "HashBar " + id, "summary": "HashBar advisory.", "severity": "medium", "published_at": "2026-12-01T00:00:00Z", "content": "## Recommendation\nConsult the vendor advisory for remediation.", "affected_products": []string{product}, "source_assessment": map[string]any{"gaps": []string{"Vendor advisory requires manual review.", otherGap}}}
			if retained {
				doc["source_assessment"].(map[string]any)["gaps"] = []string{"Vendor advisory requires manual review.", otherGap, gap, gap, strings.Replace(gap, "Do not infer a fixed release from these bounds; a fixed release may be reported when the supplied source explicitly states it for this product and CVE.", "Do not infer a fixed release from this record.", 1)}
			}
			raw, err := yaml.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			p := newPipeline()
			ctx, _ := llm.WithStructuredBatch(context.Background())
			err = p.processCandidate(ctx, p.processingInputKey(item), processingCandidate{Item: item, BriefYAML: string(raw), Score: 5, Confidence: 1})
			var pending *llm.PendingBatchError
			if !errors.As(err, &pending) {
				t.Fatalf("initial call did not retain pending grounding: %v", err)
			}
			_, state, _ := pendingCheckpoint(t, db, item.SourceID)
			first := state.BriefYAML
			for range 3 {
				ctx, _ = llm.WithStructuredBatch(context.Background())
				if err := newPipeline().processItem(ctx, item); !errors.As(err, &pending) {
					t.Fatalf("resume did not retain original pending round: %v", err)
				}
			}
			_, state, _ = pendingCheckpoint(t, db, item.SourceID)
			if state.BriefYAML != first {
				t.Fatalf("resuming pending grounding changed the prepared brief:\nfirst:\n%s\nnext:\n%s", first, state.BriefYAML)
			}
			for _, prompt := range prompts[1:] {
				if prompt != prompts[0] {
					t.Fatal("unchanged source bought a different grounding request after resume")
				}
			}
			assessment, _ := asStringMap(parseBriefFrontmatter(state.BriefYAML)["source_assessment"])
			gaps := yamlStringList(assessment["gaps"])
			if len(gaps) != 3 || gaps[0] != "Vendor advisory requires manual review." || gaps[1] != otherGap || gaps[2] != gap {
				t.Fatalf("machine scope gap did not converge while preserving other gaps: %q", gaps)
			}
			if state.GroundingAttemptCount != 1 || state.GroundingDeferredReservation == "" {
				t.Fatalf("pending result lost its original bounded round: %+v", state)
			}
			if seen, _ := db.HasSeen(item.SourceID); seen {
				t.Fatal("pending check authorized publication")
			}
		})
	}
}

package pipeline

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
)

func TestNewDraftIndexesGroundedProductIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, finalProducts string
		repair              bool
	}{
		{name: "removed", finalProducts: "[]", repair: true},
		{name: "changed", finalProducts: "[Real Widget]", repair: true},
		{name: "retained", finalProducts: "[Invented Widget]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			initial := validWindowsPathBriefYAML + "\nthreat_actor: Sample Group\naffected_vendors: [Acme]\naffected_products: [Invented Widget]\nreferences: [https://example.test/alternate]\n"
			final := strings.Replace(initial, "affected_products: [Invented Widget]", "affected_products: "+tc.finalProducts, 1)
			checks, repairs := 0, 0
			client := referenceTestLLM{respond: func(_ context.Context, _, _ string, _ *llm.Schema, out any) error {
				switch v := out.(type) {
				case *groundingReport:
					checks++
					if tc.repair && checks == 1 {
						v.Issues = []groundingIssue{{Kind: groundingKindUnsupported, Field: "affected_products", BriefQuote: "Invented Widget", Reason: "Product not supported by source."}}
					}
					return nil
				case *revisedBrief:
					repairs++
					return structuredFromText(final, out)
				default:
					return fmt.Errorf("unexpected provider call %T", out)
				}
			}}
			p := New(Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 3})
			item := scraper.RawItem{SourceID: "test:" + tc.name, Source: "sigma-hq", Title: "CVE-2026-12345 detection", Content: "CVE-2026-12345 detection source", URL: "https://example.test/source", SigmaRule: &scraper.SigmaRule{Title: "Rule"}}
			extraction := &ExtractionResult{CVEs: []string{"CVE-2026-12345"}, AffectedVendors: []string{"Acme"}, AffectedProducts: []string{"Invented Widget"}, VulnClass: "rce", ClaimAssessment: &ClaimAssessment{Claim: "A distinct source claim"}}
			state := processingCandidate{Item: item, Extraction: extraction, BriefYAML: initial, Score: 5, Confidence: 1}
			if err := p.processCandidate(context.Background(), p.processingInputKey(item), state); err != nil {
				t.Fatal(err)
			}
			entries, err := db.FindBySourceID(item.SourceID)
			if err != nil || len(entries) == 0 {
				reason, held, qerr := db.PipelineQuarantineReason(item.SourceID)
				seen, serr := db.HasSeen(item.SourceID)
				t.Fatalf("new draft not indexed: %v %v; held=%v reason=%q qerr=%v seen=%v serr=%v calls=%d/%d", entries, err, held, reason, qerr, seen, serr, checks, repairs)
			}
			draft, err := db.GetDraft(entries[0].DraftID)
			if err != nil || draft == nil {
				t.Fatalf("draft missing: %v", err)
			}
			var products []string
			switch tc.name {
			case "changed":
				products = []string{"Real Widget"}
			case "retained":
				products = []string{"Invented Widget"}
			}
			wantP := ProductFingerprint([]string{"Acme"}, products)
			wantF := Fingerprint([]string{"Acme"}, products, "rce")
			if got := entries[0].ProductFingerprintHash; got != wantP {
				t.Errorf("product fingerprint = %q, want %q; draft=%s", got, wantP, draft.BriefYAML)
			}
			if got := entries[0].FingerprintHash; got != wantF {
				t.Errorf("class fingerprint = %q, want %q", got, wantF)
			}
			claimRows, err := db.FindByClaimKey(ClaimKey(extraction))
			if err != nil || len(claimRows) == 0 || claimRows[0].DraftID != draft.ID {
				t.Errorf("existing claim key changed: %v %v", claimRows, err)
			}
			if entries[0].CVEID != "CVE-2026-12345" {
				t.Errorf("CVE index lost: %+v", entries[0])
			}
			aliases, err := db.FindBySourceURLHash(SourceURLHashes("https://example.test/alternate")[0])
			if err != nil || len(aliases) == 0 {
				t.Errorf("alternate reference lost: %v %v", aliases, err)
			}
			if len(aliases) > 0 && (aliases[0].ProductFingerprintHash != "" || aliases[0].FingerprintHash != "") {
				t.Errorf("URL alias unexpectedly gained product identity: %+v", aliases[0])
			}
			if tc.repair && (repairs != 1 || checks != 2) {
				t.Errorf("grounding calls: checks=%d repairs=%d", checks, repairs)
			}
		})
	}
}

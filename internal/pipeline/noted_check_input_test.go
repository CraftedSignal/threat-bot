package pipeline

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

const (
	notedCheckCVE     = "CVE-2026-150001"
	notedCheckClaim   = "Attackers already use the flaw against hospitals."
	kernelReleaseList = "Source-listed unaffected kernel releases"
)

// notedCheckItem drives one item through the normal pipeline. Every visit is a
// new process on the same database, as after a restart.
type notedCheckItem struct {
	t          *testing.T
	db         *storage.DB
	item       scraper.RawItem
	record     CVEMeta // what the CVE sources say at the next visit
	correction string
	reports    []groundingReport // answers of the checker, in order; then "no issues"
	waiting    bool              // the answer of a recheck is not there yet
	stages     []string
	repairs    []string // what a correction and a recheck were asked, prompts
	rechecks   []string
	logs       bytes.Buffer
}

func newNotedCheckItem(t *testing.T, source, title, content, brief string, extraction *ExtractionResult, facts []cnaSourceFact) *notedCheckItem {
	t.Helper()
	db := mustOpenTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	n := &notedCheckItem{t: t, db: db,
		item:   scraper.RawItem{SourceID: source + ":" + notedCheckCVE, Source: source, Title: title, URL: "https://source.example/" + notedCheckCVE, Content: content, Enriched: true},
		record: CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CNAChecked: true, CNAFacts: facts}}
	n.item.Revision = n.item.ContentRevision()
	p := n.process()
	state := processingCandidate{Item: n.item, Extraction: extraction, BriefYAML: brief, Score: 5, Confidence: 1, PinnedInput: n.item.EvidenceRevision()}
	if err := p.saveCandidate(p.processingInputKey(n.item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	return n
}

func (n *notedCheckItem) process() *Pipeline {
	gate := paidadmission.New()
	gate.Release()
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, system string, _ *llm.Schema, out any) error {
		stage := llm.CallMetadataFromContext(ctx).Stage
		n.stages = append(n.stages, stage)
		if system == groundingRepairSystemPrompt {
			n.repairs = append(n.repairs, prompt)
			return structuredFromText(n.correction, out)
		}
		report, ok := out.(*groundingReport)
		if !ok {
			return fmt.Errorf("unexpected model stage %q", stage)
		}
		if stage == "grounding_recheck" {
			n.rechecks = append(n.rechecks, prompt)
			if n.waiting {
				return &llm.PendingBatchError{Keys: []string{"noted-recheck"}}
			}
		}
		if len(n.reports) > 0 {
			*report, n.reports = n.reports[0], n.reports[1:]
		}
		return nil
	}}
	p := New(Config{DB: n.db, LLMClient: client, Logger: slog.New(slog.NewTextHandler(&n.logs, nil)), MaxGroundingAttempts: 2, RetryBackoff: -time.Second, PaidAdmission: gate})
	record := n.record
	record.CachedAt = time.Now()
	p.cveVerifier.cache[notedCheckCVE] = &record
	offlineCVELookups(p)
	return p
}

func (n *notedCheckItem) visit() {
	n.t.Helper()
	// Waiting work is due again a millisecond after the visit that left it.
	if cp, err := n.db.GetProcessingCheckpoint(n.item.SourceID); err != nil {
		n.t.Fatal(err)
	} else if cp != nil {
		time.Sleep(time.Until(cp.RetryAt))
	}
	if err := n.process().Process(context.Background(), []scraper.RawItem{n.item}); err != nil {
		n.t.Fatal(err)
	}
}

func (n *notedCheckItem) drafts() []string {
	n.t.Helper()
	var briefs []string
	for draft, err := range n.db.DraftsWithStatus(storage.StatusPending) {
		if err != nil {
			n.t.Fatal(err)
		}
		briefs = append(briefs, draft.BriefYAML)
	}
	return briefs
}

// disputedClaim is the answer of a check that disputes the claim about attacks,
// and what else is given.
func disputedClaim(disputed ...groundingIssue) []groundingReport {
	claim := groundingIssue{Kind: groundingKindUnsupported, Field: "content", BriefQuote: notedCheckClaim, Reason: "The source reports no attacks."}
	return []groundingReport{{Issues: append([]groundingIssue{claim}, disputed...)}}
}

const kernelBrief = `id: brief-2026-12-28-example-driver
slug: 2026-12-example-driver
title: Linux kernel use-after-free in the example driver (CVE-2026-150001)
summary: A use-after-free in the example driver of the Linux kernel is fixed.
severity: medium
published_at: 2026-12-28T00:00:00Z
content: The example driver of the Linux kernel has a use-after-free, tracked as CVE-2026-150001. Attackers already use the flaw against hospitals.
affected_vendors: [Linux]
affected_products: [Linux]
cves: [CVE-2026-150001]
`

func kernelItem(t *testing.T, brief string, disputed ...groundingIssue) *notedCheckItem {
	t.Helper()
	description := "In the Linux kernel, a use-after-free in the example driver has been resolved."
	n := newNotedCheckItem(t, "nvd", "Linux kernel "+notedCheckCVE, notedCheckCVE+": "+description, brief,
		&ExtractionResult{AffectedVendors: []string{"Linux"}, AffectedProducts: []string{"Linux"}, CVEs: []string{notedCheckCVE}},
		[]cnaSourceFact{
			{CVEID: notedCheckCVE, Product: "Linux", Kind: "affected", Text: `{"vendor":"Linux","product":"Linux","defaultStatus":"affected","versions":[{"version":"5.10.236","lessThanOrEqual":"5.10.*","status":"unaffected","versionType":"semver"},{"version":"6.1.134","lessThanOrEqual":"6.1.*","status":"unaffected","versionType":"semver"}]}`},
			{CVEID: notedCheckCVE, Product: "Linux", Kind: "description", Text: description},
		})
	n.correction = strings.Replace(brief, " "+notedCheckClaim, "", 1)
	n.reports = disputedClaim(disputed...)
	return n
}

// disputedRelease is a finding about one line of the list that code adds.
func disputedRelease(field string) groundingIssue {
	return groundingIssue{Kind: groundingKindUnsupported, Field: field, BriefQuote: notedCheckCVE + ": Linux 6.1.134 through 6.1.* is listed as unaffected.", Reason: "The source does not call the whole 6.1 series unaffected."}
}

// gatewayItem is a CVE whose product only the extraction names.
func gatewayItem(t *testing.T, affected, correctedAffected string, disputed ...groundingIssue) *notedCheckItem {
	t.Helper()
	description := "A gateway has a use-after-free."
	brief := strings.NewReplacer("Linux kernel use-after-free in the example driver", "Use-after-free in a gateway", "the example driver of the Linux kernel", "a gateway", "The example driver of the Linux kernel", "A gateway",
		"affected_vendors: [Linux]\naffected_products: [Linux]\n", affected).Replace(kernelBrief)
	n := newNotedCheckItem(t, "nvd", notedCheckCVE, notedCheckCVE+": "+description, brief,
		&ExtractionResult{AffectedVendors: []string{"Example Vendor"}, AffectedProducts: []string{"Example Gateway"}, CVEs: []string{notedCheckCVE}},
		[]cnaSourceFact{{CVEID: notedCheckCVE, Kind: "description", Text: description}})
	n.correction = strings.NewReplacer(" "+notedCheckClaim, "", affected, correctedAffected).Replace(brief)
	n.reports = disputedClaim(disputed...)
	return n
}

// Facts that code puts into a brief are easily lost when a model corrects it. A
// correction gets them back before it is checked, like a brief that was just
// written, unless the check disputed them: what is checked is what is published.
// On 1 January a critical ArangoDB flaw was published without its product. It
// matched no customer and had no page, and nobody had disputed the product.
func TestCorrectionKeepsWhatCodeStates(t *testing.T) {
	const affected = "affected_vendors: [Example Vendor]\naffected_products: [Example Gateway]\n"
	for _, tc := range []struct {
		name          string
		item          func(*testing.T) *notedCheckItem
		kept, removed []string
	}{
		{"kernel releases", func(t *testing.T) *notedCheckItem { return kernelItem(t, kernelBrief) }, []string{kernelReleaseList}, nil},
		{"vendor and product", func(t *testing.T) *notedCheckItem { return gatewayItem(t, affected, "") }, []string{"Example Vendor", "Example Gateway"}, nil},
		{"only the vendor is disputed", func(t *testing.T) *notedCheckItem {
			return gatewayItem(t, affected, "", groundingIssue{Kind: groundingKindUnsupported, Field: "affected_vendors", BriefQuote: "Example Vendor", Reason: "The source names no vendor."})
		}, []string{"Example Gateway"}, []string{"Example Vendor"}},
		// This finding asks for more, it disputes nothing.
		{"a fact about the product is missing", func(t *testing.T) *notedCheckItem {
			return gatewayItem(t, affected, "", groundingIssue{Kind: groundingKindMaterialOmission, Field: "affected_products", Subject: notedCheckCVE, SourceQuote: notedCheckCVE + ": A gateway has a use-after-free.", Reason: "The brief leaves out the kind of flaw."})
		}, []string{"Example Vendor", "Example Gateway"}, nil},
		// A finding names the list by its heading or as part of the text.
		{"a line of the list is disputed", func(t *testing.T) *notedCheckItem {
			return kernelItem(t, kernelBrief, disputedRelease(kernelReleaseList))
		}, []string{"Linux"}, []string{kernelReleaseList}},
		{"a line of the list is disputed as text", func(t *testing.T) *notedCheckItem {
			return kernelItem(t, kernelBrief, disputedRelease("content"))
		}, []string{"Linux"}, []string{kernelReleaseList}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := tc.item(t)
			n.waiting = true
			n.visit()
			noted := retainedCandidate(t, n.process(), n.item)
			n.waiting = false
			n.visit()
			drafts := n.drafts()
			if noted.GroundingDeferredStage != "grounding_recheck" || len(drafts) != 1 || len(n.rechecks) != 2 || n.rechecks[0] != n.rechecks[1] {
				t.Fatalf("want one checked correction and its draft: stage=%q drafts=%d rechecks=%d\n%s", noted.GroundingDeferredStage, len(drafts), len(n.rechecks), n.logs.String())
			}
			for name, brief := range map[string]string{"checked": noted.BriefYAML, "published": drafts[0]} {
				for _, fact := range tc.kept {
					if !strings.Contains(brief, fact) {
						t.Errorf("the %s brief lost %q:\n%s", name, fact, brief)
					}
				}
				for _, claim := range append(tc.removed, notedCheckClaim) {
					if strings.Contains(brief, claim) {
						t.Errorf("the %s brief still states %q:\n%s", name, claim, brief)
					}
				}
			}
		})
	}
}

// What a check disputed in one round stays out in the next, where a correction
// answers another finding. Nor is it put back for that correction.
func TestDisputedFactStaysOutInTheNextRound(t *testing.T) {
	t.Run("product", func(t *testing.T) {
		n := gatewayItem(t, "affected_vendors: [Example Vendor]\naffected_products: [Example Gateway]\n", "affected_vendors: [Example Vendor]\n",
			groundingIssue{Kind: groundingKindUnsupported, Field: "affected_products", BriefQuote: "Example Gateway", Reason: "The source names no product."})
		brief := n.nextRound(strings.Replace(n.correction, "affected_vendors: [Example Vendor]\n", "", 1))
		if !strings.Contains(brief, "Example Vendor") || strings.Contains(brief+n.repairs[1], "Example Gateway") {
			t.Fatalf("want the vendor and not the disputed product:\n%s", brief)
		}
	})
	t.Run("kernel releases", func(t *testing.T) {
		n := kernelItem(t, kernelBrief, disputedRelease("content"))
		brief := n.nextRound(n.correction)
		if strings.Contains(brief, kernelReleaseList) || strings.Contains(n.repairs[1], kernelReleaseList) {
			t.Fatalf("the disputed list is back (in the published brief: %t):\n%s", strings.Contains(brief, kernelReleaseList), n.repairs[1])
		}
	})
}

// nextRound has the check of the first correction dispute a new claim, answers
// that with the second correction and returns the published brief.
func (n *notedCheckItem) nextRound(second string) string {
	n.t.Helper()
	const late = "The vendor fixed it within a day."
	n.correction = strings.Replace(n.correction, "tracked as "+notedCheckCVE+".", "tracked as "+notedCheckCVE+". "+late, 1)
	n.reports = append(n.reports, groundingReport{Issues: []groundingIssue{{Kind: groundingKindUnsupported, Field: "content", BriefQuote: late, Reason: "The source states no date."}}})
	n.visit()
	if state := retainedCandidate(n.t, n.process(), n.item); len(state.Issues) != 1 || !strings.Contains(state.BriefYAML, late) {
		n.t.Fatalf("fixture: want a retained correction with one new finding, got %v\n%s", state.Issues, state.BriefYAML)
	}

	n.correction = second
	n.visit()
	drafts := n.drafts()
	if len(drafts) != 1 || len(n.repairs) != 2 || strings.Contains(drafts[0], late) {
		n.t.Fatalf("want one draft after the second correction, got %v\n%s", drafts, n.logs.String())
	}
	return drafts[0]
}

// withoutReleaseList saves the noted check as v0.14.50 and earlier left it: their
// corrections lost the list of kernel releases.
func (n *notedCheckItem) withoutReleaseList() {
	n.t.Helper()
	p := n.process()
	state := retainedCandidate(n.t, p, n.item)
	doc := parseBriefFrontmatter(state.BriefYAML)
	content, _, found := strings.Cut(stringFromAny(doc["content"]), "\n\n## "+kernelReleaseList)
	if !found {
		n.t.Fatalf("fixture: the correction has no list of releases:\n%s", state.BriefYAML)
	}
	doc["content"] = content
	brief, err := yaml.Marshal(doc)
	if err != nil {
		n.t.Fatal(err)
	}
	state.BriefYAML = string(brief)
	p.recordDoSSeverityWitness(&state, state.DoSSeverityWitness != nil, nil, false)
	state.GroundingDeferredInputDigest = p.groundingInputDigest(state)
	state.GroundingDeferredScopeDigest = state.GroundingDeferredInputDigest
	if err := p.saveCandidate(p.processingInputKey(n.item), state, time.Now()); err != nil {
		n.t.Fatal(err)
	}
}

// A visit can prepare a brief differently from the one whose check is noted: it
// puts back a product that the check disputed, or something that the release
// which noted the check left out. The check was sent, paid for and answered, but
// its input no longer matched. The item was held without a word, at every visit
// for up to ten days: 89 Linux kernel CVEs on 1 January alone.
//
// The answer belongs to the brief it was asked about. That brief is used.
func TestAnswerToCheckOfCorrectionIsUsed(t *testing.T) {
	for _, tc := range []struct {
		name string
		item func(*testing.T) *notedCheckItem
		// what only the visit puts into the brief
		restored string
	}{
		{"kernel releases left out", func(t *testing.T) *notedCheckItem { return kernelItem(t, kernelBrief) }, kernelReleaseList},
		// The checker is told that code, not the model, lowered this severity.
		{"kernel releases left out, severity capped", func(t *testing.T) *notedCheckItem {
			return kernelItem(t, strings.NewReplacer("severity: medium", "severity: high", "use-after-free", "denial of service").Replace(kernelBrief))
		}, kernelReleaseList},
		{"disputed product removed", func(t *testing.T) *notedCheckItem {
			return gatewayItem(t, "affected_products: [Example Gateway]\n", "",
				groundingIssue{Kind: groundingKindUnsupported, Field: "affected_vendors", BriefQuote: "Example Vendor", Reason: "The source names no vendor."},
				groundingIssue{Kind: groundingKindUnsupported, Field: "affected_products", BriefQuote: "Example Gateway", Reason: "The source names no product."})
		}, "Example Gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := tc.item(t)
			n.waiting = true
			n.visit()
			if tc.restored == kernelReleaseList {
				n.withoutReleaseList()
			}
			noted := retainedCandidate(t, n.process(), n.item)
			if noted.GroundingDeferredStage != "grounding_recheck" || strings.Contains(noted.BriefYAML, tc.restored) {
				t.Fatalf("fixture: no check of a correction without %q is noted: %+v\n%s", tc.restored, noted, n.logs.String())
			}
			n.visit()
			n.waiting = false
			n.visit()

			if want := []string{"grounding", "grounding_repair", "grounding_recheck", "grounding_recheck", "grounding_recheck"}; !slices.Equal(n.stages, want) {
				t.Fatalf("model calls = %v, want %v\n%s", n.stages, want, n.logs.String())
			}
			if n.rechecks[1] != n.rechecks[2] {
				t.Fatal("the answer was asked for with another brief than the one it is about")
			}
			drafts := n.drafts()
			if len(drafts) != 1 || strings.Contains(drafts[0], notedCheckClaim) || strings.Contains(drafts[0], tc.restored) {
				t.Fatalf("want one draft with the brief that was checked, got %v", drafts)
			}
			if seen, err := n.db.HasSeen(n.item.SourceID); err != nil || !seen {
				t.Fatalf("the item is still open: seen=%v err=%v", seen, err)
			}
		})
	}
}

// An upgrade that words the evidence differently, or a corrected CVE record,
// makes every noted check one about evidence that no longer exists. Its answer
// must not be used, and it must not be waited for either: v0.14.31 left 46
// Chrome CVEs behind that way. The brief is checked against what the sources
// say now, as a further attempt, so the number of checks stays limited.
func TestCheckIsRepeatedWhenItsEvidenceChanged(t *testing.T) {
	n := kernelItem(t, kernelBrief)
	n.waiting = true
	n.visit()
	before := retainedCandidate(t, n.process(), n.item)

	n.waiting = false
	n.record.CNAFacts = append(slices.Clone(n.record.CNAFacts), cnaSourceFact{CVEID: notedCheckCVE, Product: "Linux", Kind: "workaround", Text: "Unload the example driver."})
	n.visit()
	if drafts := n.drafts(); len(drafts) != 0 || len(n.rechecks) != 1 {
		t.Fatalf("a check of other evidence was used: drafts=%d rechecks=%d", len(drafts), len(n.rechecks))
	}
	n.visit()
	if want := []string{"grounding", "grounding_repair", "grounding_recheck", "grounding"}; !slices.Equal(n.stages, want) {
		t.Fatalf("model calls = %v, want the brief checked once more\n%s", n.stages, n.logs.String())
	}
	if drafts := n.drafts(); len(drafts) != 1 {
		t.Fatalf("drafts = %d, want 1\n%s", len(drafts), n.logs.String())
	}
	if before.GroundingAttemptCount != 1 || !strings.Contains(n.logs.String(), "evidence changed after its last check was noted") {
		t.Fatalf("attempts before=%d; the repeated check must be visible in the log:\n%s", before.GroundingAttemptCount, n.logs.String())
	}
}

// Evidence that changes again and again buys no more checks than any other item
// gets. Then the item is put aside where an operator sees it.
func TestChangingEvidenceEndsWithinTheAttemptLimit(t *testing.T) {
	n := kernelItem(t, kernelBrief)
	n.reports = nil
	n.waiting = true
	for i := range 12 {
		n.reports = disputedClaim()
		n.record.CNAFacts = append(slices.Clone(n.record.CNAFacts[:2]), cnaSourceFact{CVEID: notedCheckCVE, Product: "Linux", Kind: "workaround", Text: fmt.Sprintf("Unload the example driver, revision %d.", i)})
		// The correction never settles: each round notes another check.
		n.correction = strings.Replace(kernelBrief, notedCheckClaim, fmt.Sprintf("Revision %d.", i), 1)
		n.visit()
	}
	if len(n.rechecks) > 2 {
		t.Fatalf("noted %d checks, the limit is 2 attempts", len(n.rechecks))
	}
	if reason, held, err := n.db.PipelineQuarantineReason(n.item.SourceID); err != nil || !held {
		t.Fatalf("the item is not put aside: reason=%q held=%v err=%v stages=%v\n%s", reason, held, err, n.stages, n.logs.String())
	}
}

// A CVE source that does not answer is no changed evidence. The noted check
// keeps its round and its answer is used once the source is back. Until then
// the log says why the item is held.
func TestUnavailableEvidenceKeepsNotedCheck(t *testing.T) {
	n := kernelItem(t, kernelBrief)
	n.waiting = true
	n.visit()
	before := retainedCandidate(t, n.process(), n.item)

	n.waiting = false
	complete := n.record
	n.record.CNAFacts, n.record.CNAUnavailable, n.record.CNAGap = nil, true, "unknown: CNA affected, remediation and prerequisite coverage unavailable"
	for range 3 {
		n.visit()
	}
	during := retainedCandidate(t, n.process(), n.item)
	if len(n.rechecks) != 1 || during.GroundingDeferredReservation != before.GroundingDeferredReservation || during.GroundingAttemptCount != 1 {
		t.Fatalf("an outage changed the noted check: rechecks=%d attempts=%d", len(n.rechecks), during.GroundingAttemptCount)
	}
	if got := strings.Count(n.logs.String(), `msg="item held"`); got != 3 || !strings.Contains(n.logs.String(), "primary evidence refresh unavailable") {
		t.Fatalf("held visits in the log = %d, want 3 with their reason:\n%s", got, n.logs.String())
	}

	n.record = complete
	n.visit()
	if drafts := n.drafts(); len(drafts) != 1 || len(n.rechecks) != 2 || n.rechecks[0] != n.rechecks[1] {
		t.Fatalf("the answer was not used after the outage: drafts=%d rechecks=%d\n%s", len(drafts), len(n.rechecks), n.logs.String())
	}
}

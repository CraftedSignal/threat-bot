package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

const django132092AffectedWithPackage = `{"vendor":"djangoproject","product":"Django","packageName":"django","defaultStatus":"unaffected","versions":[{"status":"affected","version":"6.1","lessThan":"6.1.4","versionType":"python"},{"status":"unaffected","version":"6.1.4","versionType":"python"},{"status":"affected","version":"6.0","lessThan":"6.0.11","versionType":"python"},{"status":"unaffected","version":"6.0.11","versionType":"python"},{"status":"affected","version":"5.2","lessThan":"5.2.20","versionType":"python"},{"status":"unaffected","version":"5.2.20","versionType":"python"}]}`

func TestStaleCNAFindingMigrationIsExactAndKeepsOtherIssues(t *testing.T) {
	var record cnaSourceRecord
	if err := json.Unmarshal([]byte(`{"affected":[`+django132092AffectedWithPackage+`]}`), &record); err != nil {
		t.Fatal(err)
	}
	facts, _ := record.sourceFacts("CVE-2026-132092")
	primary := primaryRecordFacts{Included: facts}
	state := processingCandidate{Item: scraper.RawItem{Source: "nvd", SourceID: "nvd:CVE-2026-132092"}, GroundingRecheckFailed: true, Issues: []string{staleDjangoIssue, "summary: another unsupported claim"}, GroundingIssueHistory: []string{"prior"}, GroundingAttemptCount: 1}
	for name, mutate := range map[string]func(*processingCandidate, *primaryRecordFacts){
		"other candidate": func(s *processingCandidate, _ *primaryRecordFacts) { s.Item.SourceID = "nvd:CVE-2026-132093" },
		"different issue": func(s *processingCandidate, _ *primaryRecordFacts) { s.Issues[0] += " extra" },
		"changed fact":    func(_ *processingCandidate, p *primaryRecordFacts) { p.Included[0].Text += " " },
		"different package": func(_ *processingCandidate, p *primaryRecordFacts) {
			p.Included[0].Text = strings.Replace(p.Included[0].Text, `"packageName":"django"`, `"packageName":"other"`, 1)
		},
		"different platform": func(_ *processingCandidate, p *primaryRecordFacts) {
			p.Included[0].Text = strings.Replace(p.Included[0].Text, `"versions":`, `"platforms":["Other OS"],"versions":`, 1)
		},
		"incomplete": func(_ *processingCandidate, p *primaryRecordFacts) { p.Truncated = true },
	} {
		t.Run(name, func(t *testing.T) {
			s := state
			s.Issues = append([]string(nil), state.Issues...)
			p := primary
			p.Included = append([]cnaSourceFact(nil), primary.Included...)
			mutate(&s, &p)
			if removeStaleCNAFinding(&s, p) {
				t.Fatal("wrong evidence or finding triggered migration")
			}
		})
	}
	if !removeStaleCNAFinding(&state, primary) || len(state.Issues) != 1 || state.Issues[0] != "summary: another unsupported claim" || state.GroundingAttemptCount != 1 || len(state.GroundingIssueHistory) != 1 {
		t.Fatalf("migration discarded unrelated state: %+v", state)
	}
}

func TestStaleCNAFindingResumesSavedBriefAndHoldsOnOutage(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := scraper.RawItem{Source: "nvd", SourceID: "nvd:CVE-2026-132092", Title: "Django CVE-2026-132092", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-132092", Content: "Django CVE-2026-132092 affects releases before 6.1.4, 6.0.11, and 5.2.20.", Enriched: true}
	item.Revision = item.ContentRevision()
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: Django CVE-2026-132092", 1) + "\naffected_products: [Django]\n"
	var record cnaSourceRecord
	if err := json.Unmarshal([]byte(`{"affected":[`+django132092AffectedWithPackage+`]}`), &record); err != nil {
		t.Fatal(err)
	}
	facts, gap := record.sourceFacts("CVE-2026-132092")
	calls := 0
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, system string, _ *llm.Schema, out any) error {
		calls++
		if llm.CallMetadataFromContext(ctx).Stage != "grounding" {
			t.Fatalf("unexpected provider call %q", llm.CallMetadataFromContext(ctx).Stage)
		}
		if !strings.Contains(prompt, "fixed release 6.1.4") || !strings.Contains(prompt, "within the same release branch") {
			t.Fatalf("corrected evidence missing")
		}
		return errors.New("grounding unavailable")
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 2, RetryBackoff: -time.Second})
	p.cveVerifier.cache["CVE-2026-132092"] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CachedAt: time.Now(), CNAChecked: true, CNAFacts: facts, CNAGap: gap}
	if _, err := db.RecordGroundingAttempt(item.SourceID); err != nil {
		t.Fatal(err)
	}
	history, _ := trackGroundingIssueCycle(nil, []string{staleDjangoIssue})
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1, Issues: []string{staleDjangoIssue}, GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingRecheckFailed: true, GroundingIssueHistory: history, GroundingAttemptCount: 1}
	if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	var hold durableGroundingHoldError
	if err := p.processItem(context.Background(), item); !errors.As(err, &hold) {
		t.Fatalf("last check outage did not hold: %v", err)
	}
	if err := p.processItem(context.Background(), item); err != nil && !errors.As(err, &hold) {
		t.Fatalf("hold retried: %v", err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil || !strings.Contains(cp.Payload, "cnaendpointrecheckpending: true") {
		t.Fatalf("marker missing: %v", err)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || seen || calls != 1 {
		t.Fatalf("candidate consumed or repeated: seen=%v calls=%d err=%v", seen, calls, err)
	}
}

func TestStaleCNAFindingCannotBypassOtherGroundingFindings(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	item := scraper.RawItem{Source: "nvd", SourceID: "nvd:CVE-2026-132092", Title: "Django CVE-2026-132092", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-132092", Content: "Django CVE-2026-132092 affects releases before 6.1.4, 6.0.11, and 5.2.20.", Enriched: true}
	item.Revision = item.ContentRevision()
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: Django CVE-2026-132092", 1) + "\naffected_products: [Django]\n"
	var record cnaSourceRecord
	if err := json.Unmarshal([]byte(`{"affected":[`+django132092AffectedWithPackage+`]}`), &record); err != nil {
		t.Fatal(err)
	}
	facts, gap := record.sourceFacts("CVE-2026-132092")
	calls := []string{}
	stop := errors.New("repair unavailable")
	client := referenceTestLLM{respond: func(ctx context.Context, prompt, system string, _ *llm.Schema, out any) error {
		stage := llm.CallMetadataFromContext(ctx).Stage
		calls = append(calls, stage)
		switch stage {
		case "grounding":
			return llm.DecodeStructured(`{"issues":[{"kind":"unsupported_claim","field":"summary","brief_quote":"Detects a Windows binary path.","reason":"The source describes no Windows process detection."}]}`, out)
		case "grounding_repair":
			return stop
		default:
			t.Fatalf("unexpected provider call %q", stage)
			return nil
		}
	}}
	p := New(Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 3, RetryBackoff: -time.Second})
	p.cveVerifier.cache["CVE-2026-132092"] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CachedAt: time.Now(), CNAChecked: true, CNAFacts: facts, CNAGap: gap}
	if _, err := db.RecordGroundingAttempt(item.SourceID); err != nil {
		t.Fatal(err)
	}
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1, Issues: []string{staleDjangoIssue}, GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingRecheckFailed: true, GroundingAttemptCount: 1}
	if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := p.processItem(context.Background(), item); !errors.Is(err, stop) {
		t.Fatalf("unsupported issue was bypassed: %v", err)
	}
	if strings.Join(calls, ",") != "grounding,grounding_repair" {
		t.Fatalf("unexpected stages: %v", calls)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || seen {
		t.Fatalf("unresolved candidate consumed: seen=%v err=%v", seen, err)
	}
}

func TestPendingCNARecheckRehydratesAfterDatabaseReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	item := scraper.RawItem{Source: "nvd", SourceID: "nvd:CVE-2026-132092", Title: "Django CVE-2026-132092", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-132092", Content: "Django CVE-2026-132092 affects releases before 6.1.4, 6.0.11, and 5.2.20.", Enriched: true}
	item.Revision = item.ContentRevision()
	brief := strings.Replace(validWindowsPathBriefYAML, "title: Windows Path Detection", "title: Django CVE-2026-132092", 1) + "\naffected_products: [Django]\n"
	calls := 0
	client := referenceTestLLM{respond: func(context.Context, string, string, *llm.Schema, any) error {
		calls++
		return errors.New("test provider outage")
	}}
	cfg := Config{DB: db, LLMClient: client, Logger: quietLogger(), MaxGroundingAttempts: 3, RetryBackoff: -time.Second}
	p := New(cfg)
	if _, err := db.RecordGroundingAttempt(item.SourceID); err != nil {
		t.Fatal(err)
	}
	state := processingCandidate{Item: item, BriefYAML: brief, Score: 5, Confidence: 1, GroundingFindingPolicy: groundingFindingPolicyVersion, GroundingIssueHistory: []string{"prior"}, GroundingAttemptCount: 1, CNAEndpointRecheckPending: true}
	if err := p.saveCandidate(p.processingInputKey(item), state, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg.DB = db
	var record cnaSourceRecord
	if err := json.Unmarshal([]byte(`{"affected":[`+django132092AffectedWithPackage+`]}`), &record); err != nil {
		t.Fatal(err)
	}
	facts, gap := record.sourceFacts("CVE-2026-132092")
	makePipe := func(f []cnaSourceFact) *Pipeline {
		p := New(cfg)
		p.cveVerifier.cache["CVE-2026-132092"] = &CVEMeta{Exists: true, Verification: CVEVerification{Status: "verified", Source: "cve_program"}, CachedAt: time.Now(), CNAChecked: true, CNAFacts: f, CNAGap: gap}
		return p
	}
	unavailable := New(cfg)
	unavailable.cveVerifier.client = &http.Client{Transport: &mockNVDTransport{handler: func(*http.Request) (*http.Response, error) { return nil, errors.New("offline") }}}
	var hold durableGroundingHoldError
	if err := unavailable.processItem(context.Background(), item); !errors.As(err, &hold) {
		t.Fatalf("unavailable evidence not held: %v", err)
	}
	changed := append([]cnaSourceFact(nil), facts...)
	changed[0].Text += " "
	if err := makePipe(changed).processItem(context.Background(), item); !errors.As(err, &hold) {
		t.Fatalf("changed evidence not held: %v", err)
	}
	if calls != 0 {
		t.Fatalf("unavailable/changed evidence bought %d calls", calls)
	}
	if err := makePipe(facts).processItem(context.Background(), item); err == nil {
		t.Fatal("expected test provider outage")
	}
	if calls != 1 {
		t.Fatalf("corrected evidence did not reach exactly one fresh check: %d", calls)
	}
	// Crash after reserving the final attempt, before the checkpoint records it.
	if _, err := db.RecordGroundingAttempt(item.SourceID); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg.DB = db
	if err := makePipe(facts).processItem(context.Background(), item); !errors.As(err, &hold) {
		t.Fatalf("exhausted durable reservation did not hold: %v", err)
	}
	if attempts, reserved, err := db.ReserveGroundingAttemptWithinLimit(item.SourceID, 3); err != nil || reserved || attempts != 3 || calls != 1 {
		t.Fatalf("crash recovery changed accounting or called provider: attempts=%d reserved=%v calls=%d err=%v", attempts, reserved, calls, err)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || seen {
		t.Fatalf("pending candidate consumed: %v %v", seen, err)
	}
}

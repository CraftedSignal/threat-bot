package pipeline

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

func TestInvalidRoundupMergeIsHeldBeforeModelCalls(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	var ids []string
	for n := 0; n < 51; n++ {
		ids = append(ids, fmt.Sprintf("CVE-2026-%05d", 10000+n))
	}
	base := "id: broken-roundup\ntitle: 'Microsoft CVE-2026-10000'\ntags: [roundup]\naffected_vendors: [Microsoft]\ncves: [" + strings.Join(ids, ", ") + "]\n"
	if err := db.CreateDraft(&storage.Draft{ID: "broken", Status: storage.StatusApproved, Source: "nvd", BriefYAML: base, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	client := shutdownStageLLM{generate: func(context.Context, string, string) (string, error) {
		calls++
		return "", errors.New("unexpected model call")
	}, generateJSON: func(context.Context, string, string, any) error { calls++; return errors.New("unexpected model call") }}
	p := newDedupTestPipeline(t, db)
	p.llmClient = client
	p.grounding = NewGroundingChecker(client).WithLogger(quietLogger())
	p.autoPublish = true
	p.publisher = &shutdownTestPublisher{}
	item := scraper.RawItem{SourceID: "nvd:CVE-2026-10001", Source: "nvd", Title: "CVE-2026-10001", Content: "Vendor security update", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-10001"}
	for i := 0; i < 2; i++ {
		err := p.mergeIntoDraft(context.Background(), "broken", &ExtractionResult{CVEs: []string{"CVE-2026-10001"}}, item)
		if !errors.Is(err, errMergeReviewRequired) {
			t.Fatalf("attempt %d: wanted review hold, got %v", i, err)
		}
	}
	if calls != 0 {
		t.Fatalf("invalid target caused %d model calls", calls)
	}
	draft, err := db.GetDraft("broken")
	if err != nil || draft.BriefYAML != base {
		t.Fatalf("draft changed: %+v, %v", draft, err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp == nil {
		t.Fatalf("candidate not retained: %+v, %v", cp, err)
	}
	var state processingCandidate
	if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
		t.Fatal(err)
	}
	if !state.ReviewHold || !strings.Contains(strings.Join(state.Issues, " "), "roundup lists 51 CVEs") {
		t.Fatalf("missing review context: %+v", state)
	}
	seen, err := db.HasSeen(item.SourceID)
	if err != nil || seen {
		t.Fatalf("source prematurely marked seen: %v, %v", seen, err)
	}
	// An editorial correction changes the target identity. The old hold must
	// not suppress assessment of the source against the corrected roundup.
	corrected := strings.Replace(base, "Microsoft CVE-2026-10000", "Microsoft security updates", 1)
	if err := db.UpdateDraftYAML("broken", corrected); err != nil {
		t.Fatal(err)
	}
	err = p.mergeIntoDraft(context.Background(), "broken", &ExtractionResult{CVEs: []string{"CVE-2026-10001"}}, item)
	if !errors.Is(err, errMergeRelevanceUnavailable) || calls != 1 {
		t.Fatalf("corrected target did not resume assessment: err=%v calls=%d", err, calls)
	}
}

func TestInvalidRoundupStillRoutesNonAuthoritativeSourceSeparately(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	var ids []string
	for n := 0; n < 51; n++ {
		ids = append(ids, fmt.Sprintf("CVE-2026-%05d", 10000+n))
	}
	base := "id: broken-roundup\ntitle: 'Microsoft CVE-2026-10000'\ntags: [roundup]\naffected_vendors: [Microsoft]\ncves: [" + strings.Join(ids, ", ") + "]\n"
	if err := db.CreateDraft(&storage.Draft{ID: "broken", Status: storage.StatusApproved, Source: "nvd", BriefYAML: base, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	p := newDedupTestPipeline(t, db)
	p.autoPublish = true
	p.publisher = &shutdownTestPublisher{}
	item := scraper.RawItem{SourceID: "third-party:report", Source: "sploitus", Title: "Independent research", Content: "Independent report", URL: "https://research.example/report"}
	err := p.mergeIntoDraft(context.Background(), "broken", &ExtractionResult{CVEs: []string{"CVE-2026-10001"}}, item)
	if !errors.Is(err, errNonAuthoritativeRoundupSource) {
		t.Fatalf("independent report lost separate-story route: %v", err)
	}
	cp, err := db.GetProcessingCheckpoint(item.SourceID)
	if err != nil || cp != nil {
		t.Fatalf("independent report incorrectly retained as a merge hold: %+v, %v", cp, err)
	}
}

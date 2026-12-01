package publisher

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

type digestCountingClient struct{ calls int }

func (c *digestCountingClient) Generate(context.Context, string, string) (string, error) {
	c.calls++
	return "model-generated digest", nil
}

func TestUpdatedDigestUsesCurrentApprovedSummaryNotStoredGeneratedText(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	oldIDs, _ := json.Marshal([]string{"old"})
	if err := db.SaveDigestCluster(storage.DigestCluster{
		DigestID:   "daily-" + now.AddDate(0, 0, -1).Format("2006-01-02"),
		ClusterKey: normalizeTitle("Example Issue (CVE-2026-1234)"),
		BriefIDs:   string(oldIDs), Summary: "Unverified old generated recommendation.",
	}); err != nil {
		t.Fatal(err)
	}
	for i, summary := range []string{"Current approved one.", "Current approved two."} {
		id := fmt.Sprintf("current-%d", i)
		draft := storage.Draft{ID: id, Status: storage.StatusApproved, Source: "test", CreatedAt: now,
			BriefYAML: fmt.Sprintf("id: %s\ntitle: 'Example Issue (CVE-2026-%04d)'\nsummary: '%s'\nseverity: high\n", id, 1000+i, summary)}
		if err := db.CreateDraft(&draft); err != nil {
			t.Fatal(err)
		}
	}
	client := &digestCountingClient{}
	digest, err := GenerateDigest(context.Background(), db, DigestConfig{LookbackHours: 24, Now: now, LLMClient: client})
	if err != nil {
		t.Fatal(err)
	}
	if client.calls != 0 || len(digest.Categories) != 1 || len(digest.Categories[0].Briefs) != 1 {
		t.Fatalf("unexpected digest: calls=%d, digest=%+v", client.calls, digest)
	}
	entry := digest.Categories[0].Briefs[0]
	if !entry.IsUpdate || strings.Contains(entry.Summary, "Unverified old") || !strings.Contains(entry.Summary, "Current approved one.") || !strings.Contains(entry.Summary, "Current approved two.") {
		t.Errorf("update must use current approved summaries: %+v", entry)
	}
}
func (c *digestCountingClient) GenerateJSON(context.Context, string, string, any) error {
	c.calls++
	return nil
}
func (c *digestCountingClient) GenerateStructured(context.Context, string, string, *llm.Schema, any) error {
	c.calls++
	return nil
}

func TestDigestUsesApprovedBriefSummariesWithoutModelCalls(t *testing.T) {
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	for i, summary := range []string{"First scoped finding.", "Second scoped finding.", "Third scoped finding.", "Fourth scoped finding."} {
		id := fmt.Sprintf("weekly-%d", i)
		content := fmt.Sprintf("id: %s\ntitle: 'Example Issue (CVE-2026-%04d)'\nsummary: '%s'\nseverity: high\n", id, 1000+i, summary)
		d := storage.Draft{ID: id, Status: storage.StatusApproved, Score: 9, Source: "test", BriefYAML: content, CreatedAt: now.Add(-time.Duration(i) * time.Minute)}
		if err := db.CreateDraft(&d); err != nil {
			t.Fatal(err)
		}
		if err := db.UpdateDraftStatus(id, storage.StatusApproved, ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []storage.Draft{
		{ID: "excluded-pending", Status: storage.StatusPending, Source: "test", CreatedAt: now,
			BriefYAML: "id: excluded-pending\ntitle: 'Example Issue (CVE-2026-2000)'\nsummary: 'Unapproved claim.'\nseverity: high\n"},
		{ID: "excluded-disputed", Status: storage.StatusApproved, Source: "test", CreatedAt: now,
			BriefYAML: "id: excluded-disputed\ntitle: 'Example Issue (CVE-2026-2001)'\nsummary: 'Disputed claim.'\nclaim_state: disputed\nseverity: high\n"},
	} {
		if err := db.CreateDraft(&d); err != nil {
			t.Fatal(err)
		}
	}
	client := &digestCountingClient{}
	result, err := GenerateDigest(context.Background(), db, DigestConfig{LookbackHours: 168, Now: now, LLMClient: client})
	if err != nil {
		t.Fatal(err)
	}
	if client.calls != 0 {
		t.Errorf("weekly digest made %d model calls, want 0", client.calls)
	}
	if result.TotalBriefs != 1 || len(result.Categories) != 1 || len(result.Categories[0].Briefs) != 1 {
		t.Fatalf("unexpected digest: %+v", result)
	}
	summary := result.Categories[0].Briefs[0].Summary
	for _, want := range []string{"CVE-2026-1000", "First scoped finding.", "CVE-2026-1001", "Second scoped finding.", "CVE-2026-1002", "Third scoped finding.", "3 of 4"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary %q must contain %q", summary, want)
		}
	}
	if strings.Contains(summary, "Fourth scoped finding.") || strings.Contains(summary, "model-generated") || strings.Contains(summary, "Unapproved claim.") || strings.Contains(summary, "Disputed claim.") {
		t.Errorf("unexpected or unbounded summary: %q", summary)
	}
	// The same clustered-summary work must also be free of model calls daily.
	daily, err := GenerateDigest(context.Background(), db, DigestConfig{LookbackHours: 24, Now: now, LLMClient: client})
	if err != nil {
		t.Fatal(err)
	}
	if client.calls != 0 || daily.Categories[0].Briefs[0].Summary != summary {
		t.Errorf("daily digest used the model or changed approved excerpts: calls=%d, digest=%+v", client.calls, daily)
	}
}

func TestDigestClusterSummaryHandlesMissingAndDuplicateSummaries(t *testing.T) {
	cluster := briefCluster{BriefIDs: []string{"one", "two", "three", "missing"}}
	briefs := map[string]*BundleBrief{
		"one":   {Title: "CVE-2026-1234", Summary: "A scoped finding."},
		"two":   {Title: "CVE-2026-1234", Summary: "A scoped finding."},
		"three": {Title: "CVE-2026-5678", Summary: "  "},
	}
	summary := digestClusterSummary(cluster, briefs)
	if summary != "Showing 1 of 4 related briefs: CVE-2026-1234: A scoped finding." {
		t.Errorf("unexpected duplicate or missing-summary handling: %q", summary)
	}
	if got := digestClusterSummary(cluster, nil); got != "4 related briefs." {
		t.Errorf("unexpected fallback without approved text: %q", got)
	}
}

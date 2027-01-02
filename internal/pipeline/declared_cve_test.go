package pipeline

import (
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// Failure modes: a report that declares its CVE is dropped as a duplicate of,
// or merged into, the brief about another CVE that its text names as well, such
// as a flaw from the same vendor advisory or the one whose fix was incomplete;
// a second report about a CVE that has a brief gets a brief of its own; so does
// one that declares no CVE although its text is about one that has a brief.
func TestReportMatchesBriefsByTheCVEItDeclares(t *testing.T) {
	const briefed = "CVE-2099-7001"
	complete := recoveryBase + recoveryNarrative + "cves: [" + briefed + "]\n"
	thin := recoveryBase + "cves: [" + briefed + "]\n"
	record := func(id, text string) scraper.RawItem {
		return scraper.RawItem{Source: "nvd", SourceID: "nvd:" + id, Title: id + " — " + text, Metadata: map[string]string{"cve": id}}
	}
	sibling := record("CVE-2099-7002", "WidgetServer uses default credentials")
	sibling.Content = "WidgetServer uses default credentials.\n\nVendor advisory: CVE-2099-7001 path traversal. CVE-2099-7002 default credentials. Both are fixed in version 15."
	incomplete := record("CVE-2099-7003", "WidgetServer before 3.8.10 allows script injection")
	incomplete.Content = "WidgetServer before 3.8.10 allows script injection, an incomplete fix for CVE-2099-7001. Upgrade to the patched version."
	again := scraper.RawItem{Source: "nvd", SourceID: "nvd:second-record", Title: "CVE-2099-7001 — WidgetServer path traversal", Content: "WidgetServer allows path traversal."}
	article := scraper.RawItem{Source: "the-hacker-news", SourceID: "the-hacker-news:widget", Title: "WidgetServer flaw lets attackers read files", Content: "The flaw in WidgetServer is tracked as CVE-2099-7001."}

	for _, tc := range []struct {
		name, brief, briefSource string
		item                     scraper.RawItem
		extracted                []string
		want                     DedupDecision
	}{
		{"flaw of the same advisory", complete, "nvd", sibling, []string{"CVE-2099-7002", briefed}, DedupNew},
		{"flaw of the same advisory, brief is thin", thin, "nvd", sibling, []string{"CVE-2099-7002", briefed}, DedupNew},
		{"incomplete fix", complete, "nvd", incomplete, []string{"CVE-2099-7003", briefed}, DedupNew},
		{"incomplete fix, brief from another source", complete, "msrc", incomplete, []string{"CVE-2099-7003", briefed}, DedupNew},
		{"second record of the same CVE", complete, "nvd", again, []string{briefed}, DedupSkip},
		{"article about the CVE", complete, "nvd", article, []string{briefed}, DedupSkip},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := mustOpenTestDB(t)
			defer db.Close()
			if err := db.CreateDraft(&storage.Draft{ID: "briefed", Status: storage.StatusApproved, Source: tc.briefSource, BriefYAML: tc.brief, CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			extraction := func(cves ...string) *ExtractionResult {
				return &ExtractionResult{CVEs: cves, AffectedVendors: []string{"Widget"}, AffectedProducts: []string{"WidgetServer"}}
			}
			p := New(Config{DB: db, Logger: quietLogger()})
			first := record(briefed, "WidgetServer allows path traversal")
			first.Source, first.SourceID = tc.briefSource, tc.briefSource+":"+briefed
			p.indexContent("briefed", first, []string{briefed}, extraction(briefed), tc.brief)

			if got, entries := p.dedup.CheckPostExtraction(tc.item, extraction(tc.extracted...)); got != tc.want {
				t.Fatalf("decision=%v entries=%+v, want %v", got, entries, tc.want)
			}
		})
	}
}

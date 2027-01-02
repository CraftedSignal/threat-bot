package pipeline

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// monthlyBrief is a vendor's brief of the month: one list entry and one
// paragraph for every CVE.
func monthlyBrief(vendor string, cves []string) string {
	var list, text strings.Builder
	for _, cve := range cves {
		fmt.Fprintf(&list, "  - id: %s\n    cvss: 8.8\n    description: A flaw in the %s browser engine lets a remote attacker run code through a crafted page.\n", cve, vendor)
		fmt.Fprintf(&text, "  ### %s\n  A flaw in the %s browser engine lets a remote attacker run code through a crafted page.\n\n", cve, vendor)
	}
	return fmt.Sprintf("title: %s security updates\nsummary: The security updates of %s in this month.\ntags: [vulnerability, roundup]\naffected_vendors: [%s]\naffected_products: [%s Browser]\ncves:\n%scontent: |\n%s", vendor, vendor, vendor, vendor, list.String(), text.String())
}

func testCVEs(n, first int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-2099-%05d", first+i)
	}
	return ids
}

// allocations counts the allocations of do. They show whether work was repeated
// and, unlike the time it took, do not depend on how busy the machine is.
func allocations(do func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	do()
	runtime.ReadMemStats(&after)
	return after.Mallocs - before.Mallocs
}

// The index has a row for every CVE of a monthly brief. Each row used to read
// and parse that brief again, several times over: an advisory on 151 Chrome
// CVEs stopped all other work for five minutes at every visit.
func TestDuplicateCheckReadsABriefOnceForAllItsIndexRows(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	known := testCVEs(500, 10000)
	if err := db.CreateDraft(&storage.Draft{ID: "monthly", Status: storage.StatusApproved, Source: "nvd", BriefYAML: monthlyBrief("Harbor", known), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, cve := range known {
		if err := db.IndexContent(&storage.ContentIndexEntry{CVEID: cve, ProductFingerprintHash: ProductFingerprint([]string{"Harbor"}, []string{"Harbor Browser"}), DraftID: "monthly", SourceID: "nvd:" + cve, Source: "nvd", CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	reported := append(testCVEs(100, 20000), known[:20]...)
	item := scraper.RawItem{SourceID: "cert:harbor", Source: "cert", Title: "Several vulnerabilities in Harbor Browser", URL: "https://cert.example/harbor", Content: strings.Join(reported, " ")}
	extraction := &ExtractionResult{AffectedVendors: []string{"Harbor"}, AffectedProducts: []string{"Harbor Browser"}, CVEs: reported}

	start := time.Now()
	decision, entries := NewDeduplicator(db, quietLogger()).CheckPostExtraction(item, extraction)
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("the duplicate check took %v for one stored brief", took)
	}
	if decision != DedupNew {
		t.Errorf("decision = %v with %v, want a new brief: the monthly one lacks most of the CVEs", decision, entries)
	}
}

// Every finished brief is compared with all briefs of the week. They used to be
// parsed anew each time, twenty seconds of work for a single brief.
func TestComparingFinishedBriefsParsesAStoredBriefOncePerVersion(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := New(Config{DB: db, Logger: quietLogger()})
	for i := range 40 {
		if err := db.CreateDraft(&storage.Draft{ID: fmt.Sprintf("monthly-%d", i), Status: storage.StatusApproved, Source: "nvd", BriefYAML: strings.Replace(monthlyBrief(fmt.Sprintf("Vendor%d", i), testCVEs(150, 10000+1000*i)), ", roundup", "", 1), CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	finished := "title: Harbor Gateway authentication bypass\nsummary: Harbor Gateway lets a remote attacker sign in without a password.\nseverity: high\naffected_vendors: [Harbor]\naffected_products: [Harbor Gateway]\ncves: [CVE-2099-90001]\ncontent: Harbor Gateway lets a remote attacker sign in without a password.\n"
	item := scraper.RawItem{SourceID: "nvd:CVE-2099-90001", Source: "nvd", Title: "CVE-2099-90001"}
	compare := func() (merged bool, allocated uint64) {
		t.Helper()
		var err error
		allocated = allocations(func() {
			merged, err = p.mergeSameWeekAssembledProductBrief(finished, item, nil, nil)
			if err == nil && !merged {
				merged, err = p.mergeSameIncidentAssembledProductBrief(t.Context(), finished, item, nil, nil)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		return merged, allocated
	}
	merged, first := compare()
	if merged {
		t.Fatal("the brief joined one about another product")
	}
	if _, second := compare(); second > first/3 {
		t.Errorf("the second comparison allocated %d times, the first %d times: unchanged briefs were parsed again", second, first)
	}

	// A stored brief that changes is read again: it now covers the same flaw.
	if err := db.UpdateDraftYAML("monthly-7", finished); err != nil {
		t.Fatal(err)
	}
	if merged, _ := compare(); !merged {
		t.Error("the comparison used the old text of a brief that had changed")
	}
}

// A check can go through more briefs than the cache holds. Emptying it then
// would parse all of them again at every check.
func TestFullBriefCacheKeepsWhatItHolds(t *testing.T) {
	cache := &briefFactsCache{limit: 10}
	for i := range 25 {
		draft := &storage.Draft{ID: fmt.Sprintf("draft-%d", i), BriefYAML: fmt.Sprintf("id: brief-%d\n", i)}
		if facts := cache.of(draft); facts.id != fmt.Sprintf("brief-%d", i) {
			t.Fatalf("facts of draft %d are those of %q", i, facts.id)
		}
		if want := min(i+1, 10); len(cache.known) != want {
			t.Fatalf("the cache holds %d briefs after %d, want %d", len(cache.known), i+1, want)
		}
	}
}

// A new brief must not take the ID or address of another brief of its month.
// All seven thousand of them used to be parsed for each new one.
func TestUniqueIdentityParsesAStoredBriefOncePerVersion(t *testing.T) {
	db := mustOpenTestDB(t)
	defer db.Close()
	p := New(Config{DB: db, Logger: quietLogger()})
	for i := range 40 {
		brief := fmt.Sprintf("id: brief-%d\nslug: monthly-%d\n", i, i) + monthlyBrief(fmt.Sprintf("Vendor%d", i), testCVEs(150, 10000+1000*i))
		if err := db.CreateDraft(&storage.Draft{ID: fmt.Sprintf("monthly-%d", i), Status: storage.StatusPending, Source: "nvd", BriefYAML: brief, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	fresh := "id: brief-new\nslug: harbor-gateway-bypass\npublished_at: \"" + time.Now().UTC().Format(time.RFC3339) + "\"\ntitle: Harbor Gateway authentication bypass\n"
	identify := func() (brief string, allocated uint64) {
		t.Helper()
		var err error
		allocated = allocations(func() {
			brief, err = p.ensureUniqueDraftIdentity(fresh, scraper.RawItem{SourceID: "nvd:CVE-2099-90001"})
		})
		if err != nil {
			t.Fatal(err)
		}
		return brief, allocated
	}
	brief, first := identify()
	if brief != fresh {
		t.Fatalf("a free identity was changed:\n%s", brief)
	}
	if _, second := identify(); second > first/3 {
		t.Errorf("the second check allocated %d times, the first %d times: unchanged briefs were parsed again", second, first)
	}

	// Another brief takes the address in the meantime.
	if err := db.UpdateDraftYAML("monthly-7", "id: brief-7\nslug: Harbor-Gateway-Bypass\ntitle: Harbor Gateway\n"); err != nil {
		t.Fatal(err)
	}
	if brief, _ := identify(); brief == fresh {
		t.Error("the new brief kept an address that another brief has taken")
	}

	// The address stays taken when another part of that brief cannot be read.
	if err := db.UpdateDraftYAML("monthly-7", "id: brief-7\nslug: Harbor-Gateway-Bypass\nrules:\n  - {title: First, title: Second}\n"); err != nil {
		t.Fatal(err)
	}
	if brief, _ := identify(); brief == fresh {
		t.Error("the new brief kept the address of a brief with a rule that cannot be read")
	}
}

// A vendor's bulletin has hundreds of sentences, and the brief on it can name
// a hundred CVEs. Each pair used to read the whole source and brief again: one
// IBM bulletin stopped all other work for seven minutes at every visit.
func TestOmissionEvidenceOfABulletinOnManyCVEsIsQuick(t *testing.T) {
	cves := testCVEs(130, 10000)
	var source strings.Builder
	for i, cve := range cves {
		fmt.Fprintf(&source, "CVEID: %s\nDESCRIPTION: %s in Harbor Gateway lets a remote attacker read setting %d. The attacker needs an account. CVSS Base score: 6.5\n", cve, cve, i)
	}
	brief := "title: Harbor Gateway bulletin\nsummary: The bulletin lists many flaws in Harbor Gateway.\naffected_products: [Harbor Gateway]\ncves: [" + strings.Join(cves, ", ") + "]\ncontent: " + strings.Join(cves, " ") + "\n"

	start := time.Now()
	refs := scopedOmissionEvidence(source.String(), brief)
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("collecting the evidence took %v", took)
	}
	if len(refs) == 0 {
		t.Fatal("no evidence was collected")
	}
	for _, ref := range refs {
		for _, subject := range ref.Subjects {
			if err := validateMaterialOmission(groundingIssue{Subject: subject, SourceQuote: ref.Quote}, source.String(), brief); err != nil {
				t.Errorf("%q does not support %s: %v", ref.Quote, subject, err)
			}
		}
	}
}

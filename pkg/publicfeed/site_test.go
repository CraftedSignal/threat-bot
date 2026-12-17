package publicfeed

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validSTIX(reportCount int) string {
	_ = reportCount
	return `{
  "type": "bundle",
  "id": "bundle--aaaaaaaa-aaaa-5aaa-8aaa-aaaaaaaaaaaa",
  "objects": [
    {
      "type": "identity",
      "spec_version": "2.1",
      "id": "identity--bbbbbbbb-bbbb-5bbb-8bbb-bbbbbbbbbbbb",
      "created": "2026-10-20T08:00:00.000Z",
      "modified": "2026-10-20T08:00:00.000Z",
      "name": "CraftedSignal",
      "identity_class": "organization"
    },
    {
      "type": "software",
      "spec_version": "2.1",
      "id": "software--dddddddd-dddd-5ddd-8ddd-dddddddddddd",
      "name": "Example product"
    },
    {
      "type": "report",
      "spec_version": "2.1",
      "id": "report--cccccccc-cccc-5ccc-8ccc-cccccccccccc",
      "created": "2026-10-20T08:00:00.000Z",
      "modified": "2026-10-20T08:00:00.000Z",
      "published": "2026-10-20T08:00:00.000Z",
      "name": "Threat report",
      "report_types": ["threat-report"],
      "object_refs": ["identity--bbbbbbbb-bbbb-5bbb-8bbb-bbbbbbbbbbbb"],
      "x_craftedsignal_brief_id": "brief-001",
	  "x_craftedsignal_event_id": "event-001",
	  "x_craftedsignal_revision": 2,
	  "x_craftedsignal_activity_at": "2026-10-20T08:00:00Z",
	  "x_craftedsignal_canonical_url": "https://feed.craftedsignal.io/briefs/confirmed-threat-activity/",
	  "x_craftedsignal_severity": "critical",
	  "x_craftedsignal_type": "threat",
	  "x_craftedsignal_exploitation_evidence": {"status":"confirmed_active","source_url":"https://example.com/advisory","observed_at":"2026-10-20T07:00:00Z","confidence":"high"},
	  "x_craftedsignal_epss_max": 0.91,
	  "x_craftedsignal_kev_status": "unknown",
	  "external_references": [{"source_name":"craftedsignal","external_id":"brief-001","url":"https://feed.craftedsignal.io/briefs/confirmed-threat-activity/"}]
    }
  ]
}`
}

func TestCheckSTIXAcceptsCanonicalBundle(t *testing.T) {
	if issues := CheckSTIX("bundle.json", []byte(validSTIX(1))); len(issues) != 0 {
		t.Fatalf("CheckSTIX returned issues: %#v", issues)
	}
}

func TestCheckSTIXRejectsStructuralViolations(t *testing.T) {
	tests := []struct {
		name string
		data string
		code string
	}{
		{"duplicate ids", strings.Replace(validSTIX(1), "\n  ]\n}", "\n    ,{\"type\":\"identity\",\"id\":\"identity--bbbbbbbb-bbbb-5bbb-8bbb-bbbbbbbbbbbb\",\"name\":\"Other\"}\n  ]\n}", 1), "stix.id_conflict"},
		{"missing report refs", strings.Replace(validSTIX(1), `"object_refs": ["identity--bbbbbbbb-bbbb-5bbb-8bbb-bbbbbbbbbbbb"]`, `"object_refs": []`, 1), "stix.report_refs"},
		{"unresolved report refs", strings.Replace(validSTIX(1), `identity--bbbbbbbb-bbbb-5bbb-8bbb-bbbbbbbbbbbb"]`, `identity--dddddddd-dddd-5ddd-8ddd-dddddddddddd"]`, 1), "stix.unresolved_ref"},
		{"imprecise timestamps", strings.ReplaceAll(validSTIX(1), ".000Z", "Z"), "stix.timestamp_precision"},
		{"missing report timestamp", strings.Replace(validSTIX(1), "      \"published\": \"2026-10-20T08:00:00.000Z\",\n", "", 1), "stix.timestamp_required"},
		{"software versioning fields", strings.Replace(validSTIX(1), "      \"id\": \"software--dddddddd-dddd-5ddd-8ddd-dddddddddddd\",", "      \"id\": \"software--dddddddd-dddd-5ddd-8ddd-dddddddddddd\",\n      \"created\": \"2026-10-20T08:00:00.000Z\",", 1), "stix.not_applicable"},
		{"missing canonical url", strings.Replace(validSTIX(1), "\t  \"x_craftedsignal_canonical_url\": \"https://feed.craftedsignal.io/briefs/confirmed-threat-activity/\",\n", "", 1), "stix.canonical_url"},
		{"null score", strings.Replace(validSTIX(1), "\t  \"x_craftedsignal_epss_max\": 0.91,\n", "\t  \"x_craftedsignal_cvss_max\": null,\n\t  \"x_craftedsignal_epss_max\": 0.91,\n", 1), "stix.null"},
		{"nested null", strings.Replace(validSTIX(1), `"confidence":"high"`, `"confidence":"high","detail":null`, 1), "stix.null"},
		{"invalid external reference URL", strings.Replace(validSTIX(1), `"url":"https://feed.craftedsignal.io/briefs/confirmed-threat-activity/"`, `"url":"CVE-2026-67279"`, 1), "stix.external_reference"},
		{"invalid score", strings.Replace(validSTIX(1), "\"x_craftedsignal_epss_max\": 0.91", "\"x_craftedsignal_epss_max\": \"high\"", 1), "stix.report_contract"},
		{"invalid revision", strings.Replace(validSTIX(1), "\"x_craftedsignal_revision\": 2", "\"x_craftedsignal_revision\": 2.5", 1), "stix.report_contract"},
		{"invalid kev status", strings.Replace(validSTIX(1), "\"x_craftedsignal_kev_status\": \"unknown\"", "\"x_craftedsignal_kev_status\": \"yes\"", 1), "stix.report_contract"},
		{"invalid exploitation evidence", strings.Replace(validSTIX(1), "\"status\":\"confirmed_active\"", "\"status\":\"observed\"", 1), "stix.report_contract"},
		{"extra bundle field", strings.Replace(validSTIX(1), "\"objects\": [", "\"spec_version\": \"2.1\",\n  \"objects\": [", 1), "stix.bundle_fields"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requireIssue(t, CheckSTIX("bundle.json", []byte(tt.data)), tt.code)
		})
	}
	requireIssue(t, CheckSTIXWithReportCount("bundle.json", []byte(validSTIX(1)), 2), "stix.report_count")
}

func TestCheckSitemapRejectsDuplicatesAndProtocolOverflow(t *testing.T) {
	duplicate := []byte(`<?xml version="1.0"?><urlset><url><loc>https://feed.craftedsignal.io/a/</loc></url><url><loc>https://feed.craftedsignal.io/a/</loc></url></urlset>`)
	requireIssue(t, CheckSitemap(duplicate), "sitemap.duplicate")

	var large strings.Builder
	large.WriteString(`<urlset>`)
	for i := 0; i < 50001; i++ {
		fmt.Fprintf(&large, `<url><loc>https://feed.craftedsignal.io/%d/</loc></url>`, i)
	}
	large.WriteString(`</urlset>`)
	requireIssue(t, CheckSitemap([]byte(large.String())), "sitemap.limit")
}

func TestCheckSitemapSiteValidatesIndexAndAllShards(t *testing.T) {
	root := t.TempDir()
	writeSitemapFixture(t, root, "sitemap.xml", `<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>https://feed.craftedsignal.io/sitemap-0001.xml</loc></sitemap><sitemap><loc>https://feed.craftedsignal.io/sitemap-0002.xml</loc></sitemap></sitemapindex>`)
	writeSitemapFixture(t, root, "sitemap-0001.xml", `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://feed.craftedsignal.io/briefs/a/</loc><lastmod>2026-11-13T00:00:00Z</lastmod></url></urlset>`)
	writeSitemapFixture(t, root, "sitemap-0002.xml", `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://feed.craftedsignal.io/vendors/example/</loc></url></urlset>`)

	if issues := CheckSitemapSite(root); len(issues) != 0 {
		t.Fatalf("CheckSitemapSite returned issues: %#v", issues)
	}
}

func TestCheckSitemapSiteRejectsDuplicateLocationsAcrossShards(t *testing.T) {
	root := t.TempDir()
	writeSitemapFixture(t, root, "sitemap.xml", `<sitemapindex><sitemap><loc>https://feed.craftedsignal.io/sitemap-0001.xml</loc></sitemap><sitemap><loc>https://feed.craftedsignal.io/sitemap-0002.xml</loc></sitemap></sitemapindex>`)
	for i := 1; i <= 2; i++ {
		writeSitemapFixture(t, root, fmt.Sprintf("sitemap-%04d.xml", i), `<urlset><url><loc>https://feed.craftedsignal.io/briefs/repeated/</loc></url></urlset>`)
	}

	requireIssue(t, CheckSitemapSite(root), "sitemap.duplicate")
}

func TestCheckSitemapSiteRejectsUnsafeAndInvalidShardLocations(t *testing.T) {
	for name, location := range map[string]string{
		"external":       "https://example.org/sitemap.xml",
		"path traversal": "https://feed.craftedsignal.io/../outside.xml",
		"query":          "https://feed.craftedsignal.io/sitemap-0001.xml?x=1",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeSitemapFixture(t, root, "sitemap.xml", fmt.Sprintf(`<sitemapindex><sitemap><loc>%s</loc></sitemap></sitemapindex>`, location))
			requireIssue(t, CheckSitemapSite(root), "sitemap.location")
		})
	}
}

func TestCheckSitemapSiteRecursesAndRejectsCycles(t *testing.T) {
	root := t.TempDir()
	writeSitemapFixture(t, root, "sitemap.xml", `<sitemapindex><sitemap><loc>https://feed.craftedsignal.io/nested/index.xml</loc></sitemap></sitemapindex>`)
	writeSitemapFixture(t, root, "nested/index.xml", `<sitemapindex><sitemap><loc>https://feed.craftedsignal.io/sitemap.xml</loc></sitemap></sitemapindex>`)
	requireIssue(t, CheckSitemapSite(root), "sitemap.index_cycle")
}

func TestCheckSitemapSiteRejectsOversizedIndexOrShard(t *testing.T) {
	root := t.TempDir()
	indexPath := filepath.Join(root, "sitemap.xml")
	if err := os.WriteFile(indexPath, []byte(`<sitemapindex><sitemap><loc>https://feed.craftedsignal.io/sitemap-0001.xml</loc></sitemap></sitemapindex>`), 0o600); err != nil {
		t.Fatal(err)
	}
	shardPath := filepath.Join(root, "sitemap-0001.xml")
	file, err := os.Create(shardPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(shardPath, MaxSitemapBytes+1); err != nil {
		t.Fatal(err)
	}
	requireIssue(t, CheckSitemapSite(root), "sitemap.bytes_limit")
}

func writeSitemapFixture(t *testing.T, root, relativePath, content string) {
	t.Helper()
	path := filepath.Join(root, relativePath)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

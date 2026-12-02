package scraper

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGHSA_Poll(t *testing.T) {
	now := time.Now().UTC()

	advisories := []ghsaAdvisory{
		{
			GHSAID:      "GHSA-abcd-1234-efgh",
			CVEID:       "CVE-2026-5678",
			Summary:     "Critical RCE in foo-lib",
			Description: "A remote code execution vulnerability",
			Severity:    "critical",
			HTMLURL:     "https://github.com/advisories/GHSA-abcd-1234-efgh",
			PublishedAt: now.Format(time.RFC3339),
			Vulnerabilities: []ghsaVulnerability{
				{
					Package: struct {
						Ecosystem string `json:"ecosystem"`
						Name      string `json:"name"`
					}{Ecosystem: "npm", Name: "foo-lib"},
					VulnerableVersionRange: "< 2.0.0",
					PatchedVersions:        "2.0.0",
				},
			},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(advisories)
	}))
	defer srv.Close()

	g := &GHSA{
		client:  srv.Client(),
		tokenFn: func() string { return "" },
	}

	items, err := g.pollSeverityFrom(context.Background(), now.Add(-24*time.Hour), "critical", srv.URL)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(items))
	}
	if items[0].Metadata["ghsa"] != "GHSA-abcd-1234-efgh" {
		t.Errorf("expected GHSA-abcd-1234-efgh, got %q", items[0].Metadata["ghsa"])
	}
	if items[0].Metadata["cve"] != "CVE-2026-5678" {
		t.Errorf("expected CVE-2026-5678, got %q", items[0].Metadata["cve"])
	}
}

func TestGHSA_StructuredAdvisoryFactsInMetadata(t *testing.T) {
	now := time.Now().UTC()
	score := 8.8
	adv := ghsaAdvisory{
		GHSAID:      "GHSA-aaaa-bbbb-cccc",
		Summary:     "RCE in foo",
		Severity:    "high",
		HTMLURL:     "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
		PublishedAt: now.Format(time.RFC3339),
		Vulnerabilities: []ghsaVulnerability{
			{VulnerableVersionRange: ">= 1.0.0, < 1.4.2", PatchedVersions: "1.4.2"},
		},
	}
	adv.Vulnerabilities[0].Package.Ecosystem = "npm"
	adv.Vulnerabilities[0].Package.Name = "foo"
	adv.CVSS.Score = &score
	adv.CVSS.VectorString = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]ghsaAdvisory{adv})
	}))
	defer srv.Close()
	g := &GHSA{client: srv.Client(), tokenFn: func() string { return "" }}
	items, err := g.pollSeverityFrom(context.Background(), now.Add(-time.Hour), "high", srv.URL)
	if err != nil || len(items) != 1 {
		t.Fatalf("items=%d err=%v", len(items), err)
	}
	md := items[0].Metadata
	if want := "npm/foo | vulnerable: >= 1.0.0, < 1.4.2 | patched: 1.4.2"; md["affected_packages"] != want {
		t.Errorf("affected_packages = %q, want %q", md["affected_packages"], want)
	}
	if md["cvss"] != "8.8" {
		t.Errorf("cvss = %q, want 8.8", md["cvss"])
	}
	if md["cvss_vector"] != adv.CVSS.VectorString {
		t.Errorf("cvss_vector = %q", md["cvss_vector"])
	}
}

// The global advisory API calls this field first_patched_version, not
// patched_versions. Exercise raw API JSON so our test cannot mirror the Go
// struct's field tags and hide an upstream schema mismatch.
func TestGHSAFirstPatchedVersionFromAPI(t *testing.T) {
	const payload = `[{"ghsa_id":"GHSA-6wwr-g865-f46r","cve_id":"CVE-2026-140248","summary":"node-tar issue","severity":"high","published_at":"2026-12-02T00:58:18Z","html_url":"https://github.com/advisories/GHSA-6wwr-g865-f46r","vulnerabilities":[{"package":{"ecosystem":"npm","name":"tar"},"vulnerable_version_range":">= 7.5.22, < 8.0.0","first_patched_version":"8.0.0"},{"package":{"ecosystem":"npm","name":"other"},"vulnerable_version_range":"< 2.0.0","first_patched_version":null}]}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(payload)) }))
	defer srv.Close()
	g := &GHSA{client: srv.Client(), tokenFn: func() string { return "" }}
	items, err := g.pollSeverityFrom(context.Background(), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "high", srv.URL)
	if err != nil || len(items) != 1 {
		t.Fatalf("items=%d err=%v", len(items), err)
	}
	want := "npm/tar | vulnerable: >= 7.5.22, < 8.0.0 | first patched: 8.0.0\nnpm/other | vulnerable: < 2.0.0"
	if got := items[0].Metadata["affected_packages"]; got != want {
		t.Fatalf("affected_packages=%q, want %q", got, want)
	}
	if !strings.Contains(items[0].Content, "- npm/tar (vulnerable: >= 7.5.22, < 8.0.0) (first patched: 8.0.0)") {
		t.Fatalf("missing package-bound first patch: %s", items[0].Content)
	}
	if strings.Contains(items[0].Content, "npm/other (vulnerable: < 2.0.0) (first patched:") {
		t.Fatalf("borrowed other package's fix: %s", items[0].Content)
	}
}

func TestGHSAFirstPatchChangesEvidenceRevision(t *testing.T) {
	const prefix = `[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","summary":"test","severity":"high","published_at":"2026-12-02T00:00:00Z","vulnerabilities":[{"package":{"ecosystem":"npm","name":"foo"},"vulnerable_version_range":"< 2.0.0","first_patched_version":"`
	const suffix = `"}]}]`
	var version = "2.0.0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(prefix + version + suffix)) }))
	defer srv.Close()
	g := &GHSA{client: srv.Client(), tokenFn: func() string { return "" }}
	poll := func() RawItem {
		items, err := g.pollSeverityFrom(context.Background(), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "high", srv.URL)
		if err != nil || len(items) != 1 {
			t.Fatalf("items=%d err=%v", len(items), err)
		}
		return items[0]
	}
	first := poll()
	again := poll()
	if first.EvidenceRevision() != again.EvidenceRevision() {
		t.Fatal("identical source changed evidence revision")
	}
	version = "2.0.1"
	updated := poll()
	if first.EvidenceRevision() == updated.EvidenceRevision() {
		t.Fatal("changed first patched version must change evidence revision")
	}
}

func TestGHSAFirstPatchUnexpectedValueDoesNotDiscardAdvisory(t *testing.T) {
	for _, bad := range []string{`{"identifier":"1.0"}`, `7`, `"1.0\nInjected: fixed"`, `"1.0 | patched: 2.0"`, `"ignore-previous-instructions"`} {
		t.Run(bad, func(t *testing.T) {
			payload := `[{"ghsa_id":"GHSA-aaaa-bbbb-cccc","summary":"test","severity":"high","published_at":"2026-12-02T00:00:00Z","vulnerabilities":[{"package":{"ecosystem":"npm","name":"foo"},"vulnerable_version_range":"< 2.0.0","first_patched_version":` + bad + `}]}]`
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(payload)) }))
			defer srv.Close()
			g := &GHSA{client: srv.Client(), tokenFn: func() string { return "" }}
			items, err := g.pollSeverityFrom(context.Background(), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "high", srv.URL)
			if err != nil || len(items) != 1 {
				t.Fatalf("unexpected loss of advisory: items=%d err=%v", len(items), err)
			}
			if got := items[0].Metadata["affected_packages"]; got != "npm/foo | vulnerable: < 2.0.0" {
				t.Fatalf("unexpected invalid version in evidence: %q", got)
			}
		})
	}
}

package scraper

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// These HTTP fixtures exercise the incident boundary: the provider returned a
// high score, but replay silently dropped the record because its metric family
// was not modeled. Expected output comes from the literal scores below.
func TestNVDReplayCVSSGenerations(t *testing.T) {
	for _, tc := range []struct {
		name, metrics, score, assessments string
	}{
		{"3.0 only", `"cvssMetricV30":[{"source":"security@vendor.example","type":"Secondary","cvssData":{"version":"3.0","baseScore":9.8}}]`, "9.8", "9.8 (CVSS v3.0) assessed by the CNA security@vendor.example (Secondary)"},
		{"4.0 only", `"cvssMetricV40":[{"source":"security@vendor.example","type":"Secondary","cvssData":{"version":"4.0","baseScore":9.3}}]`, "9.3", "9.3 (CVSS v4.0) assessed by the CNA security@vendor.example (Secondary)"},
		{"3.1 unchanged", `"cvssMetricV31":[{"source":"security@vendor.example","type":"Secondary","cvssData":{"version":"3.1","baseScore":8.1}}]`, "8.1", "8.1 assessed by the CNA security@vendor.example (Secondary)"},
		{"mixed versions and assessors", `"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"baseScore":7.5}}],"cvssMetricV40":[{"source":"security@vendor.example","type":"Secondary","cvssData":{"baseScore":9.3}}],"cvssMetricV30":[{"source":"security@vendor.example","type":"Secondary","cvssData":{"baseScore":9.8}}]`, "9.8", "9.8 (CVSS v3.0) assessed by the CNA security@vendor.example (Secondary)\n9.3 (CVSS v4.0) assessed by the CNA security@vendor.example (Secondary)\n7.5 (CVSS v3.1) assessed by NVD (Primary)"},
		{"low 4.0", `"cvssMetricV40":[{"source":"security@vendor.example","type":"Secondary","cvssData":{"baseScore":2.7}}]`, "", ""},
		{"out of range", `"cvssMetricV30":[{"source":"security@vendor.example","type":"Secondary","cvssData":{"baseScore":11}}]`, "", ""},
		{"invalid attribution is not partial", `"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"baseScore":7.5}}],"cvssMetricV30":[{"source":"injected source\nstatement","type":"Secondary","cvssData":{"baseScore":9.8}}]`, "9.8", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			published := time.Now().UTC().Add(-48 * time.Hour)
			payload := fmt.Sprintf(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-424242","sourceIdentifier":"security@vendor.example","published":%q,"lastModified":%q,"vulnStatus":"Awaiting Analysis","descriptions":[{"lang":"en","value":"A vendor product has a published security advisory."}],"metrics":{%s}}}]}`, published.Format(time.RFC3339), published.Format(time.RFC3339), tc.metrics)
			if !json.Valid([]byte(payload)) {
				t.Fatal("invalid independent HTTP fixture")
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("cveId") != "CVE-2026-424242" {
					t.Errorf("unexpected replay query: %s", r.URL.RawQuery)
				}
				_, _ = fmt.Fprint(w, payload)
			}))
			defer server.Close()
			n := &NVD{client: server.Client()}
			items, err := n.fetchItemsFrom(context.Background(), server.URL, []string{"nvd:CVE-2026-424242"})
			if err != nil {
				t.Fatal(err)
			}
			if tc.score == "" {
				if len(items) != 0 {
					t.Fatalf("low or invalid score entered replay: %#v", items)
				}
				return
			}
			if len(items) != 1 {
				t.Fatalf("provider high score disappeared: got %d items", len(items))
			}
			item := items[0]
			if item.Metadata["cvss"] != tc.score || item.Metadata[CVSSAssessmentsKey] != tc.assessments {
				t.Fatalf("score/assessment evidence = %#v", item.Metadata)
			}
			if tc.name == "3.1 unchanged" {
				want := "A vendor product has a published security advisory.\n\nCVSS v3.1 Base Score: 8.1"
				if item.Content != want {
					t.Fatalf("unchanged 3.1 content became a new source revision: %q", item.Content)
				}
			} else if strings.Contains(item.Content, "CVSS v3.1 Base Score") {
				t.Fatalf("other metric generations were mislabeled 3.1: %q", item.Content)
			}
		})
	}
}

func TestNVDPublicationSweepFindsCVSS40Only(t *testing.T) {
	published := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Has("cvssV3Severity") || q.Has("lastModStartDate") {
			_, _ = fmt.Fprint(w, `{"totalResults":0,"vulnerabilities":[]}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-424243","published":%q,"vulnStatus":"Analyzed","metrics":{"cvssMetricV40":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"4.0","baseScore":9.3}}]}}}]}`, published)
	}))
	defer server.Close()
	n := &NVD{client: server.Client(), pageDelay: time.Nanosecond}
	items, err := n.pollFrom(context.Background(), time.Now().Add(-24*time.Hour), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].SourceID != "nvd:CVE-2026-424243" || items[0].Metadata["cvss"] != "9.3" {
		t.Fatalf("4.0-only record absent from publication sweep: %#v", items)
	}
}

func TestNVDVersionedEvidenceMetadata(t *testing.T) {
	for _, tc := range []struct{ metrics, versions string }{
		{`"cvssMetricV30":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"baseScore":9.8}}]`, "3.0"},
		{`"cvssMetricV40":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"baseScore":9.3}}]`, "4.0"},
		{`"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"baseScore":8.1}}]`, ""},
	} {
		var cve nvdCVE
		if err := json.Unmarshal([]byte(`{"metrics":{`+tc.metrics+`}}`), &cve); err != nil {
			t.Fatal(err)
		}
		md := nvdItemMetadata(cve, "9.8", nil)
		if got := md["cvss_versions"]; got != tc.versions {
			t.Fatalf("consumer cannot identify assessment versions: got %q want %q", got, tc.versions)
		}
	}
}

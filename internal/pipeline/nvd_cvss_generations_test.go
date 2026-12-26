package pipeline

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// Review incident: the adapter's versioned evidence was relabeled 3.1 by
// both the writer and grounding prompt. Legacy evidence must stay identical.
func TestNVDGenerationFactsHeading(t *testing.T) {
	for _, version := range []string{"3.0", "4.0"} {
		assessment := "9.3 (CVSS v" + version + ") assessed by NVD (Primary)"
		item := scraper.RawItem{Source: "nvd", Metadata: map[string]string{
			scraper.CVSSAssessmentsKey: assessment, "cvss_versions": version,
		}}
		facts := structuredAdvisoryData(item)
		if strings.Contains(facts, "CVSS v3.1 base scores") || !strings.Contains(facts, assessment) {
			t.Fatalf("versioned facts mislabeled: %s", facts)
		}
	}
	legacy := scraper.RawItem{Source: "nvd", Metadata: map[string]string{
		scraper.CVSSAssessmentsKey: "8.1 assessed by NVD (Primary)",
	}}
	want := "\n\n<structured_advisory_facts>\nCVSS v3.1 base scores in the NVD record, one assessor per line:\n- 8.1 assessed by NVD (Primary)\n</structured_advisory_facts>"
	if got := structuredAdvisoryData(legacy); got != want {
		t.Fatalf("legacy evidence changed: %q", got)
	}
}

// A 4.0-only score admitted by the source must survive enrichment and priority.
// Existing 3.1 then 3.0 precedence is independent of the highest admission score.
func TestNVDGenerationEnrichmentAndPriority(t *testing.T) {
	for _, tc := range []struct {
		name, metrics, vector string
		score                 float64
	}{
		{"4.0 only", `"cvssMetricV40":[{"cvssData":{"baseScore":9.3,"vectorString":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}}]`, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3},
		{"3.0 precedence", `"cvssMetricV30":[{"cvssData":{"baseScore":9.8,"vectorString":"CVSS:3.0/test"}}],"cvssMetricV40":[{"cvssData":{"baseScore":10,"vectorString":"CVSS:4.0/test"}}]`, "CVSS:3.0/test", 9.8},
		{"3.1 precedence", `"cvssMetricV31":[{"cvssData":{"baseScore":9.1,"vectorString":"CVSS:3.1/test"}}],"cvssMetricV30":[{"cvssData":{"baseScore":9.8}}],"cvssMetricV40":[{"cvssData":{"baseScore":10}}]`, "CVSS:3.1/test", 9.1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var response nvdDetailResponse
			if err := json.Unmarshal([]byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2026-424243","metrics":{`+tc.metrics+`}}}]}`), &response); err != nil {
				t.Fatal(err)
			}
			score, vector := cvssScoreVectorFromNVD(&response)
			if score != tc.score || vector != tc.vector {
				t.Fatalf("enrichment lost score/vector: %v %q", score, vector)
			}
			priority := ComputePriority(PriorityInput{CVEs: []BundleCVE{{ID: "CVE-2026-424243", CVSS: score, CVSSVector: vector}}, SourceConfidence: 0.9})
			if priority.Tier != "high" || priority.Score != 4 {
				t.Fatalf("enrichment lost high priority: %+v", priority)
			}
		})
	}
}

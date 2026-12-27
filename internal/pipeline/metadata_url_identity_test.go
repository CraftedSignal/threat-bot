package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// Incident failure cases, specified before the production repair:
//   - An older pending CVE's decimal score must not block a different CVE.
//   - A version or version list must not identify an unrelated article.
//   - A blocked candidate must not bridge decimal and version-list collisions.
//   - Actual URL aliases, subject CVEs and titles must keep their ordering guard.
//   - Complete primary and single metadata URLs must retain interior parentheses
//     and apostrophes, so distinct advisory suffixes cannot collapse together.
//
// Exercise normal bounded SQLite delivery and Pipeline.Process, including the
// ready-checkpoint/fresh-prefetch split. The first factual check stays pending;
// each independent source must nevertheless enter processing in this same pass.
func TestMetadataURLIdentityDoesNotStarveNormalAdmission(t *testing.T) {
	for _, tc := range []struct {
		name           string
		metadata       []map[string]string
		overlap        string
		primaryPrefix  string
		metadataPrefix string
		wantFresh      int
	}{
		{name: "shared decimal", metadata: []map[string]string{{"cvss": "8.8"}, {"cvss": "8.8"}}, wantFresh: 1},
		{name: "shared version list", metadata: []map[string]string{{"cvss_versions": "3.1,4.0"}, {"cvss_versions": "3.1,4.0"}}, wantFresh: 1},
		{name: "decimal version bridge", metadata: []map[string]string{{"cvss": "8.8"}, {"cvss": "8.8", "cvss_versions": "3.1,4.0"}, {"cvss": "7.7", "cvss_versions": "3.1,4.0"}}, wantFresh: 2},
		{name: "primary parentheses retain advisory suffix", metadata: []map[string]string{{}, {}}, primaryPrefix: "https://vendor.example/advisories/(2026)/", wantFresh: 1},
		{name: "primary apostrophe retains advisory suffix", metadata: []map[string]string{{}, {}}, primaryPrefix: "https://vendor.example/advisories/vendor's/", wantFresh: 1},
		{name: "metadata parentheses retain advisory suffix", metadata: []map[string]string{{}, {}}, metadataPrefix: "https://vendor.example/advisories/(2026)/", wantFresh: 1},
		{name: "metadata apostrophe retains advisory suffix", metadata: []map[string]string{{}, {}}, metadataPrefix: "https://vendor.example/advisories/vendor's/", wantFresh: 1},
		{name: "real URL alias stays ordered", metadata: []map[string]string{{}, {}}, overlap: "url"},
		{name: "same subject CVE stays ordered", metadata: []map[string]string{{}, {}}, overlap: "cve"},
		{name: "same title stays ordered", metadata: []map[string]string{{}, {}}, overlap: "title"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, client, _ := newReadinessPipeline(t) // A real on-disk scratch SQLite database.
			client.generate = func(context.Context, string, string) (string, error) {
				return "", &llm.PendingBatchError{Keys: []string{"fixture-assembly-pending"}}
			}
			client.generateJSON = func(_ context.Context, _, system string, _ any) error {
				if system != groundingSystem {
					t.Fatalf("unexpected uncached model boundary %q", system)
				}
				return &llm.PendingBatchError{Keys: []string{"fixture-grounding-pending"}}
			}
			var items []scraper.RawItem
			for i, metadata := range tc.metadata {
				cve := fmt.Sprintf("CVE-2099-%04d", 9101+i)
				item := scraper.RawItem{SourceID: "nvd:" + cve, Source: "nvd", Title: fmt.Sprintf("Product%d security notice %s", i, cve),
					URL: "https://nvd.nist.gov/vuln/detail/" + cve, Content: strings.Repeat(fmt.Sprintf("Product%d has a documented security configuration issue. ", i), 5), Enriched: true, Metadata: metadata}
				item.Metadata["cve"] = cve
				if tc.primaryPrefix != "" {
					item.URL = tc.primaryPrefix + cve
				}
				if tc.metadataPrefix != "" {
					item.Metadata["reference_url"] = tc.metadataPrefix + cve
				}
				if i > 0 {
					switch tc.overlap {
					case "url":
						item.Metadata["reference_url"] = items[0].URL + "?utm_source=syndication"
					case "cve":
						item.Metadata["cve"] = items[0].Metadata["cve"]
					case "title":
						item.Title = items[0].Title
					}
				}
				items = append(items, item)
				// Fully cached synthetic primary records prevent all source/network
				// verification. Only real pipeline/SQLite state transitions run.
				p.cveVerifier.cache[cve] = &CVEMeta{Exists: true, CachedAt: time.Now(), CNAChecked: true,
					Verification: CVEVerification{Status: "verified", Source: "fixture", CheckedAt: time.Now()}}
			}
			seed := structuredWaveCandidate(t, p, items[0].SourceID, "Product0")
			cp, err := p.db.GetProcessingCheckpoint(seed.SourceID)
			if err != nil || cp == nil {
				t.Fatalf("seed checkpoint: %v %v", cp, err)
			}
			var state processingCandidate
			if err := yaml.Unmarshal([]byte(cp.Payload), &state); err != nil {
				t.Fatal(err)
			}
			state.Item = items[0]
			state.PolicyKey = p.processingPolicyKey()
			state.EvidenceKey = p.processingKey(items[0])
			state.Extraction.CVEs = []string{items[0].Metadata["cve"]}
			if err := p.saveCandidate(p.processingInputKey(items[0]), state, time.Time{}); err != nil {
				t.Fatal(err)
			}
			var queued []storage.IngestionCandidate
			client.responses = map[string]string{}
			for _, item := range items {
				raw, err := json.Marshal(item)
				if err != nil {
					t.Fatal(err)
				}
				queued = append(queued, storage.IngestionCandidate{SourceID: item.SourceID, Source: item.Source, Revision: item.ContentRevision(), Payload: string(raw)})
			}
			for _, item := range items[1:] {
				client.responses[item.SourceID+":extraction"] = `{"summary":"A product security configuration issue.","affected_vendors":["Example"],"affected_products":["Independent Product"]}`
			}
			if err := p.db.CommitIngestion("nvd", time.Time{}, queued); err != nil {
				t.Fatal(err)
			}
			delivered, err := p.db.NextIngestionCandidates(200)
			if err != nil || len(delivered) != len(items) {
				t.Fatalf("normal queue delivery: count=%d err=%v", len(delivered), err)
			}
			var work []scraper.RawItem
			for _, row := range delivered {
				var item scraper.RawItem
				if err := json.Unmarshal([]byte(row.Payload), &item); err != nil {
					t.Fatal(err)
				}
				work = append(work, item)
			}
			if err := p.Process(context.Background(), work); err != nil {
				t.Fatal(err)
			}
			if got := p.Decisions(time.Hour).Processed; got != tc.wantFresh {
				t.Errorf("independent fresh candidates entering normal processing = %d, want %d while earlier CVE remains pending", got, tc.wantFresh)
			}
			pending, err := p.db.GetProcessingCheckpoint(items[0].SourceID)
			if err != nil || pending == nil {
				t.Fatalf("pending predecessor lost: %v %v", pending, err)
			}
			if err := yaml.Unmarshal([]byte(pending.Payload), &state); err != nil || state.GroundingDeferredReservation == "" {
				t.Fatalf("fixture did not reach an actually pending reserved check: stage=%s err=%v", state.GroundingDeferredStage, err)
			}
			for _, item := range items {
				if seen, err := p.db.HasSeen(item.SourceID); err != nil || seen {
					t.Errorf("pending/ordered source consumed: %s seen=%v err=%v", item.SourceID, seen, err)
				}
				if row, err := p.db.IngestionCandidateForRevision(item.SourceID, item.ContentRevision()); err != nil || row == nil {
					t.Errorf("normal queue lost immutable candidate %s: %v", item.SourceID, err)
				}
			}
			for draft, err := range p.db.DraftsWithStatus("pending") {
				if err != nil {
					t.Fatal(err)
				}
				t.Errorf("pending/duplicate work produced draft %s", draft.ID)
			}
		})
	}
}

// URL parser failure cases are hand specified independently of production
// normalization: dotted numeric/semver/list metadata is not a hostname, while
// explicit and bare domains, valid IP literals, IDNs, local test URLs and
// embedded HTTP references retain their canonical identities and aliases.
func TestMetadataURLIdentityCandidateParsing(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		want      []string
	}{
		{"decimal", "8.8", nil},
		{"short version", "3.1", nil},
		{"semver", "1.2.3", nil},
		{"prefixed semver", "v1.2.3", nil},
		{"version list", "3.1,4.0", nil},
		{"numeric list", "1.2.3.4,2.0.0.0", nil},
		{"CVSS vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", nil},
		{"mail address", "disclosure@example.com", nil},
		{"explicit short numeric host", "https://8.8/advisory", nil},
		{"invalid host punctuation", "https://bad,host.example/advisory", nil},
		{"unsupported scheme", "ftp://example.com/advisory", nil},
		{"tracking aliases", "http://Example.com:80//research/case/?utm_source=newsletter&b=2&a=1#frag", []string{"example.com/research/case?a=1&b=2"}},
		{"bare domain", "example.com/advisory", []string{"example.com/advisory"}},
		{"bare IPv4", "127.0.0.1:8080/advisory", []string{"127.0.0.1:8080/advisory"}},
		{"explicit IPv4", "http://127.0.0.1:8080/advisory", []string{"127.0.0.1:8080/advisory"}},
		{"explicit IPv6", "http://[2001:db8::1]:8080/advisory", []string{"[2001:db8::1]:8080/advisory"}},
		{"bare IDN", "bücher.example/advisory", []string{"bücher.example/advisory"}},
		{"explicit IDN", "https://bücher.example/advisory", []string{"bücher.example/advisory"}},
		{"local test", "http://localhost:8080/advisory", []string{"localhost:8080/advisory"}},
		{"local domain", "service.local/advisory", []string{"service.local/advisory"}},
		{"embedded references", "See https://one.example/a and http://two.example/b.", []string{"one.example/a", "two.example/b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want []string
			for _, normalized := range tc.want {
				hash := sha256.Sum256([]byte(normalized))
				want = append(want, fmt.Sprintf("%x", hash))
			}
			if got := SourceURLHashes(tc.raw); !reflect.DeepEqual(got, want) {
				t.Errorf("URL identities for %q = %v, want canonical hosts/paths %v", tc.raw, got, tc.want)
			}
		})
	}
}

// Metadata is untyped source data: even a syntactically plausible bare domain
// may be a filename or product value. Only explicit HTTP(S) references in that
// context may contribute URL identity; the primary URL retains bare addresses.
func TestMetadataURLIdentityRequiresExplicitMetadataReferences(t *testing.T) {
	item := scraper.RawItem{URL: "primary.example/advisory", Metadata: map[string]string{
		"artifact": "readme.md", "product": "vendor.component", "cvss": "8.8", "version": "1.2.3", "versions": "3.1,4.0",
		"reference_url": "https://vendor.example/advisory?utm_source=feed", "other_context": "See http://research.example/report.",
	}}
	got := sourceURLHashesForRawItem(item)
	want := map[string]bool{}
	for _, normalized := range []string{"primary.example/advisory", "vendor.example/advisory", "research.example/report"} {
		hash := sha256.Sum256([]byte(normalized))
		want[fmt.Sprintf("%x", hash)] = true
	}
	if len(got) != len(want) {
		t.Errorf("raw source URL identities = %d, want only primary URL and 2 explicit metadata URLs", len(got))
	}
	for _, hash := range got {
		if !want[hash] {
			t.Errorf("non-URL metadata became URL identity %s", hash)
		}
	}
}

// Embedded prose and JSON keep extraction semantics rather than becoming a
// single complete URL. Single asserted URL values are covered by the real
// queue/pipeline punctuation cases above.
func TestMetadataURLIdentityExtractsEmbeddedProseAndJSON(t *testing.T) {
	item := scraper.RawItem{URL: "primary.example/advisory", Metadata: map[string]string{
		"prose":                "See https://research.example/first and http://research.example/second.",
		"vendor_advisory_urls": `["https://vendor.example/first","https://vendor.example/second"]`,
	}}
	got := sourceURLHashesForRawItem(item)
	want := map[string]bool{}
	for _, normalized := range []string{"primary.example/advisory", "research.example/first", "research.example/second", "vendor.example/first", "vendor.example/second"} {
		hash := sha256.Sum256([]byte(normalized))
		want[fmt.Sprintf("%x", hash)] = true
	}
	if len(got) != len(want) {
		t.Errorf("embedded references yielded %d identities, want %d", len(got), len(want))
	}
	for _, hash := range got {
		if !want[hash] {
			t.Errorf("unexpected embedded reference identity %s", hash)
		}
	}
}

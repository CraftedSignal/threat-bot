package publisher

// Before-code incident ledger: time-separated Follina snapshots differ, one
// accepted page fails today's editorial source contract, and the global held
// retry must neither invent a canonical value from brief order nor block an
// unrelated refresh when a separately accepted canonical anchor exists.
import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

func TestStorageEPSSPreservesCanonicalAcceptedRiskAcrossHistoricalHolds(t *testing.T) {
	for _, mode := range []string{"accepted_anchor", "reversed_order", "missing_anchor", "missing_cve", "checksum_mismatch", "malformed_envelope", "future_scope", "missing_scope", "invalid_risk", "intra_brief_conflict"} {
		t.Run(mode, func(t *testing.T) {
			p, store, _, _ := storagePublisherFixture(t)
			p.UseSegmented = true
			p.publicKey = testPublicKey
			const shared = "CVE-2022-30190"
			const unrelated = "CVE-2026-1234"
			old := epssIncidentBrief("historical-follina", "2024-01-02T12:00:00Z", shared)
			old.CVEs = []BundleCVE{{ID: shared, EPSS: 0.93596, EPSSPercentile: 0.99834, CVSS: 7.8, KEV: true, KEVStatus: "true"}}
			if mode == "intra_brief_conflict" {
				old.CVEs = append(old.CVEs, old.CVEs[0])
				old.CVEs[1].EPSS = 0.5
			}
			later := epssIncidentBrief("office-child-processes", "2026-08-03T08:54:21Z", shared)
			later.CVEs = []BundleCVE{{ID: shared, EPSS: 0.99374, EPSSPercentile: 0.99937, CVSS: 7.8}}
			// Exact incident boundary: accepted old page has no attributed URL.
			later.References = nil
			good := epssIncidentBrief("unrelated-risk", time.Now().UTC().Add(-time.Hour).Format(time.RFC3339), unrelated)
			// Pinned incident anchor differs from today's cache percentile below.
			anchor := CVEScore{EPSS: 0.98494, EPSSPercentile: 0.99919, CVSS: 7.8, KEV: true}
			acceptedAt := time.Now().UTC().Add(-24 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
			canonical := CVEMetadata{LastRefresh: acceptedAt, Scores: map[string]CVEScore{shared: anchor}}
			if mode == "missing_cve" {
				delete(canonical.Scores, shared)
			}
			if mode == "future_scope" {
				canonical.LastRefresh = time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
			}
			if mode == "missing_scope" {
				canonical.LastRefresh = ""
			}
			if mode == "invalid_risk" {
				canonical.Scores[shared] = CVEScore{EPSS: -0.1, EPSSPercentile: 1.2, CVSS: 11}
			}

			manifest := NewSegmentManifest()
			manifest.Version = "1"
			briefs := []BundleBrief{old, later, good}
			pages := map[string][]byte{}
			segmentChecksums := map[string]string{}
			seedErr := p.withAtomicPublication("seed independently accepted risk snapshots", func() error {
				for i, b := range briefs {
					month := []string{"2024-01", "2026-08", time.Now().UTC().Format("2006-01")}[i]
					env, err := EncryptSegment(&SegmentContent{Briefs: []BundleBrief{b}}, "1", acceptedAt, p.publicKey)
					if err != nil {
						return err
					}
					path := segmentPath(month)
					checksum, err := p.putFile("output/"+path, env, "", "")
					if err != nil {
						return err
					}
					segmentChecksums[b.ID] = checksum
					manifest.Segments = append(manifest.Segments, SegmentEntry{Path: path, Checksum: checksum, BriefCount: 1})
					page, err := briefToMarkdown(b)
					if err != nil {
						return err
					}
					pages[b.ID] = page
					if _, err = p.stageStorageFile(publicMarkdownPath(b), page); err != nil {
						return err
					}
				}
				if mode == "reversed_order" {
					manifest.Segments[0], manifest.Segments[1] = manifest.Segments[1], manifest.Segments[0]
				}
				if mode != "missing_anchor" {
					raw, err := json.Marshal(canonical)
					if err != nil {
						return err
					}
					env, err := encryptRaw(raw, "1", acceptedAt, p.publicKey)
					if err != nil {
						return err
					}
					if mode == "malformed_envelope" {
						env.Content = "not-base64"
					}
					checksum, err := p.putFile(cveMetadataPath, env, "", "")
					if err != nil {
						return err
					}
					if mode == "checksum_mismatch" {
						checksum = strings.Repeat("a", 64)
					}
					manifest.CVEMeta = &CVEMetaEntry{Path: cveMetadataPath, Checksum: checksum}
				}
				return p.putJSONFile(manifestPath, manifest, "", "")
			})
			// These corrupt anchors cannot enter a native accepted storage head:
			// preserve that earlier gate instead of bypassing it for a fixture.
			if mode == "checksum_mismatch" || mode == "malformed_envelope" {
				want := "selection checksum mismatch"
				if mode == "malformed_envelope" {
					want = "invalid encrypted content"
				}
				if seedErr == nil || !strings.Contains(seedErr.Error(), want) {
					t.Fatalf("invalid canonical anchor seed bypassed native gate: %v", seedErr)
				}
				return
			}
			if seedErr != nil {
				t.Fatal(seedErr)
			}
			ctx := context.Background()
			before, _, err := store.ReadHead(ctx, feedstore.Feed)
			if err != nil {
				t.Fatal(err)
			}
			cache := epssCacheServing(t, "cve,epss,percentile\n"+shared+",0.98494,0.9992\n"+unrelated+",0.8,0.9\n")
			kev := scraper.NewKEVCatalog()
			if err := kev.Replace([]string{shared}); err != nil {
				t.Fatal(err)
			}
			err = p.RefreshEPSS(cache, kev, EPSSRefreshConfig{MinScoreDelta: 0.01}, p.logger)
			after, _, headErr := store.ReadHead(ctx, feedstore.Feed)
			if headErr != nil {
				t.Fatal(headErr)
			}
			valid := mode == "accepted_anchor" || mode == "reversed_order"
			if !valid {
				if err == nil || after.Root != before.Root {
					t.Fatalf("unproven canonical risk accepted: mode=%s err=%v moved=%v", mode, err, after.Root != before.Root)
				}
				return
			}
			if err != nil {
				t.Fatalf("canonical accepted risk could not preserve held history and refresh unrelated CVE: %v", err)
			}
			if after.Root == before.Root {
				t.Fatal("unrelated refresh did not commit")
			}
			current, _, err := p.fetchManifest()
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range current.Segments {
				segment, _, err := p.fetchManifestSegment(entry)
				if err != nil {
					t.Fatal(err)
				}
				b := segment.Briefs[0]
				if b.ID == good.ID {
					if b.CVEs[0].EPSS != 0.8 {
						t.Fatal("unrelated score not refreshed")
					}
					continue
				}
				if entry.Checksum != segmentChecksums[b.ID] {
					t.Fatalf("held historical segment changed: %s", b.ID)
				}
				_, page, err := store.Resolve(ctx, feedstore.Feed, after.Root, publicMarkdownPath(b))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(page, pages[b.ID]) {
					t.Fatalf("held historical public snapshot changed: %s", b.ID)
				}
			}
			_, raw, err := store.Resolve(ctx, feedstore.Feed, after.Root, cveMetadataPath)
			if err != nil {
				t.Fatal(err)
			}
			meta := decryptCVEMetadata(t, raw)
			if !reflect.DeepEqual(meta.Scores[shared], anchor) {
				t.Fatalf("canonical risk guessed from historical order or replaced by fresh authority: got%+v want%+v", meta.Scores[shared], anchor)
			}
			if meta.Scores[unrelated].EPSS != 0.8 {
				t.Fatal("unrelated metadata update missing")
			}
		})
	}
}

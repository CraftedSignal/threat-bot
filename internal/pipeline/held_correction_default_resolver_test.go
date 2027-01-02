package pipeline

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/llm"
	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// Incident RED before resolver repair: this drives ordinary Process, real
// SQLite, default NVD/CNA parsing and guarded HTTP acquisition. It never sets
// heldEvidenceProvider. The exact retained held YAML enumerates 33 releases of
// ONE Easypanel product, not 33 independent product identities. Foreign and
// ambiguous edges must still fail closed before any scripted model call.
func TestHeldCorrectionDefaultResolverNativeProductIdentity(t *testing.T) {
	for _, mode := range []string{"actual-retained", "single-range", "multiple-ranges", "different-products", "ambiguous-range", "foreign-product-link", "foreign-prefix-link", "foreign-cve-link", "foreign-cve-advisory"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "native.db")
			db, err := storage.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			raw, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			beforeBytes, err := os.ReadFile("testdata/held-correction/CVE-2026-160309-before.yaml")
			if err != nil {
				t.Fatal(err)
			}
			before := string(beforeBytes)
			var doc map[string]any
			if err := yaml.Unmarshal(beforeBytes, &doc); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "single-range":
				doc["affected_products"] = []string{"Easypanel (< 2.32.2)"}
			case "multiple-ranges":
				doc["affected_products"] = []string{"Easypanel (= 2.0)", "easypanel (= 2.1)"}
			case "different-products":
				doc["affected_products"] = []string{"Easypanel (< 2.32.2)", "OtherPanel (< 1.0)"}
			case "ambiguous-range":
				doc["affected_products"] = []string{"Easypanel (>=)"}
			case "foreign-product-link", "foreign-prefix-link", "foreign-cve-link", "foreign-cve-advisory":
				doc["affected_products"] = []string{"Easypanel"}
			}
			if mode != "actual-retained" {
				b, _ := yaml.Marshal(doc)
				before = string(b)
			}
			notes, _ := json.Marshal([]string{storage.EditorialHoldNotePrefix + heldCorrectionResponseFinding})
			draft := &storage.Draft{ID: "held", Source: "nvd", SourceIDs: `["nvd:CVE-2026-160309"]`, Status: storage.StatusPending, BriefYAML: before, ValidationNotes: string(notes), CreatedAt: time.Now().Add(-30 * 24 * time.Hour)}
			if err := db.CreateDraft(draft); err != nil {
				t.Fatal(err)
			}
			const cve = "CVE-2026-160309"
			const advisory = "https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1756/"
			for _, v := range []struct{ id, source string }{{"nvd:" + cve, "nvd"}, {"anssi:" + advisory, "anssi"}, {"pwn-watch:" + cve, "pwn-watch"}} {
				if err := db.MarkSeenRevision(v.id, v.source, cve, "original", "original-evidence"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := raw.Exec(`INSERT INTO content_index(cve_id,draft_id,source_id,source,created_at) VALUES(?,'held',?,'nvd',?)`, cve, "nvd:"+cve, time.Now().Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
			if err := db.QuarantineGivenUpItem("anssi:"+advisory, "anssi", "Whole advisory CVE-2026-160325", "original-paid-context", "retained foreign-candidate hold", "v39"); err != nil {
				t.Fatal(err)
			}
			var quarantineBefore string
			const quarantineSQL = `SELECT json_array(source_id,source,title,raw_output,error_message,created_at,given_up_build) FROM pipeline_quarantine WHERE source_id=?`
			if err := raw.QueryRow(quarantineSQL, "anssi:"+advisory).Scan(&quarantineBefore); err != nil {
				t.Fatal(err)
			}
			doc["affected_products"] = []string{"Easypanel (< 2.32.2)"}
			doc["action_plan"] = easypanelHunt
			doc["content"] = "CERT-FR includes CVE-2026-160309 in CERTFR-2026-AVI-1756 and identifies Easypanel versions before 2.32.2 as affected. The CNA description states versions up to 2.32.0; these scope statements are attributed to their respective sources.\n\n## Recommendation\nUpgrade to Easypanel 2.32.2 following the corrective bulletin linked by CERT-FR. The Easypanel July 8 release describes security hardening but does not name CVE-2026-160309."
			revisedBytes, _ := yaml.Marshal(doc)
			revised := string(revisedBytes)
			calls := 0
			client := heldCorrectionScript{shutdownStageLLM: shutdownStageLLM{generate: func(context.Context, string, string) (string, error) { calls++; return revised, nil }, generateJSON: func(_ context.Context, prompt, system string, out any) error {
				calls++
				switch v := out.(type) {
				case *QualityScore:
					*v = QualityScore{Credibility: 5, Actionability: 5, Novelty: 5}
				case *ExtractionResult:
					*v = ExtractionResult{CVEs: []string{cve}, AffectedVendors: []string{"Easypanel"}, AffectedProducts: []string{"Easypanel"}, Summary: "CERT-FR links the corrective bulletin"}
				case *groundingReport:
					if !strings.Contains(prompt, "CERTFR-2026-AVI-1756") || !strings.Contains(prompt, "2.32.2") {
						t.Fatal("complete current evidence absent from normal checker")
					}
					*v = groundingReport{}
				default:
					return structuredFromText(revised, out)
				}
				return nil
			}}}
			var visited []string
			transport := &mockNVDTransport{handler: func(req *http.Request) (*http.Response, error) {
				visited = append(visited, req.URL.String())
				var body, contentType string
				switch req.URL.Host {
				case "services.nvd.nist.gov":
					body = `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-160309","published":"2026-12-27T00:00:00.000","lastModified":"2026-12-28T00:00:00.000","descriptions":[{"lang":"en","value":"A vulnerability was found in Easypanel up to 2.32.0."}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.9}}]}}}]}`
					contentType = "application/json"
				case "cveawg.mitre.org":
					body = `{"cveMetadata":{"cveId":"CVE-2026-160309","state":"PUBLISHED"},"containers":{"cna":{"providerMetadata":{"orgId":"fixture"},"descriptions":[{"lang":"en","value":"A vulnerability was found in Easypanel up to 2.32.0."}],"affected":[{"vendor":"Easypanel","product":"Easypanel","versions":[{"version":"2.32.0","status":"affected"}]}]}}}`
					contentType = "application/json"
				case "www.cert.cyber.gouv.fr":
					product, subject := "Easypanel", cve
					if mode == "foreign-product-link" {
						product = "OtherPanel"
					}
					if mode == "foreign-prefix-link" {
						product = "EasypanelEnterprise"
					}
					if mode == "foreign-cve-link" {
						product = "Easypanel pour CVE-2026-160325"
					}
					if mode == "foreign-cve-advisory" {
						subject = "CVE-2026-160325"
					}
					body = fmt.Sprintf(`<article><h1>CERTFR-2026-AVI-1756</h1><p>%s affects Easypanel before 2.32.2.</p><li>Bulletin de sécurité %s: <a href="https://easypanel.io/changelog/2-32-2">release</a></li></article>`, subject, product)
					contentType = "text/html"
				case "easypanel.io":
					body = `<article><h1>Easypanel 2.32.2</h1><p>July 8: security hardening around project access, file uploads, logs and WordPress. This release page does not name a CVE.</p></article>`
					contentType = "text/html"
				default:
					return nil, fmt.Errorf("unregistered HTTP request refused: %s", req.URL.Host)
				}

				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{contentType}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			}}
			original := http.DefaultTransport
			http.DefaultTransport = transport
			defer func() { http.DefaultTransport = original }()
			disabled := false
			p := New(Config{DB: db, RulesLLMClient: pathRule{}, LLMClient: llm.NewCachedClient(client, "held-native-script", db), Publisher: &heldCorrectionTestPublisher{}, AutoPublish: true, Build: "native-default-resolver", QualityThreshold: 1, Logger: quietLogger(), RetryBackoff: -time.Second})
			p.EnableHeldCorrections(NewUnbriefedCVEMonitor(db, config.UnbriefedCVEConfig{Enabled: &disabled, MinAge: time.Minute}, quietLogger()))
			p.cveVerifier.client.Transport = transport
			p.enricher.client.Transport = transport
			if p.heldEvidenceProvider != nil {
				t.Fatal("default resolver replaced by injected provider")
			}
			if err := p.Process(context.Background(), nil); err != nil {
				t.Fatal(err)
			}
			after, err := db.GetDraft("held")
			if err != nil {
				t.Fatal(err)
			}
			positive := mode == "actual-retained" || mode == "single-range" || mode == "multiple-ranges"
			if got := after.BriefYAML != before; got != positive {
				t.Fatalf("default resolver correction=%v want%v calls=%d HTTP=%v", got, positive, calls, visited)
			}
			if !positive && calls != 0 {
				t.Fatalf("ambiguous/foreign edge funded correction: %d calls", calls)
			}
			if positive && (!strings.Contains(after.BriefYAML, "CERTFR-2026-AVI-1756") || !strings.Contains(after.BriefYAML, "2.32.2")) {
				t.Fatal("accepted stale remediation")
			}
			var quarantineAfter string
			if err := raw.QueryRow(quarantineSQL, "anssi:"+advisory).Scan(&quarantineAfter); err != nil {
				t.Fatal(err)
			}
			if quarantineAfter != quarantineBefore {
				t.Fatal("independent foreign advisory candidate mutated")
			}
		})
	}
}

// A corruption in an unrelated ordinary checkpoint fails closed for optional
// held/manual ownership checks, but cannot globally prevent normal ingestion.
func TestHeldCorrectionMalformedForeignOwnerDoesNotStopOrdinaryProcess(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "native.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const corrupt = "item: [PRIVATE_CHECKPOINT_SENTINEL"
	if err := db.PutProcessingCheckpoint(storage.ProcessingCheckpoint{SourceID: "foreign:broken", InputKey: "original", Payload: corrupt}); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	ordinaryCalls := 0
	client := shutdownStageLLM{generateJSON: func(_ context.Context, _ string, _ string, out any) error {
		ordinaryCalls++
		if v, ok := out.(*QualityScore); ok {
			*v = QualityScore{Credibility: 1, Actionability: 1, Novelty: 1}
			return nil
		}
		return fmt.Errorf("unexpected ordinary stage")
	}}
	p := New(Config{DB: db, LLMClient: client, Publisher: &heldCorrectionTestPublisher{}, AutoPublish: true, Logger: slog.New(slog.NewJSONHandler(&logs, nil)), QualityThreshold: 3.5})
	p.EnableHeldCorrections(NewUnbriefedCVEMonitor(db, config.UnbriefedCVEConfig{}, quietLogger()))
	item := shutdownPipelineItem("ordinary:unrelated", "test-feed")
	if err := p.Process(context.Background(), []scraper.RawItem{item}); err != nil {
		t.Fatalf("optional correction stopped ordinary Process: %v", err)
	}
	if seen, err := db.HasSeen(item.SourceID); err != nil || !seen || ordinaryCalls != 1 {
		t.Fatalf("ordinary visit lost: seen=%v calls=%d err=%v", seen, ordinaryCalls, err)
	}
	next := shutdownPipelineItem("ordinary:second", "test-feed")
	if err := p.Process(context.Background(), []scraper.RawItem{next}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(logs.String(), "held_correction_unavailable") != 1 || strings.Contains(logs.String(), "PRIVATE_CHECKPOINT_SENTINEL") {
		t.Fatalf("missing/unpaced safe typed diagnostic: %s", logs.String())
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.Process(canceled, []scraper.RawItem{shutdownPipelineItem("ordinary:canceled", "test-feed")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation swallowed: %v", err)
	}
	gate := paidadmission.New()
	p.admission = gate
	held := shutdownPipelineItem("ordinary:deferred", "test-feed")
	if err := p.Process(context.Background(), []scraper.RawItem{held}); !errors.Is(err, paidadmission.ErrDeferred) {
		t.Fatalf("global admission swallowed: %v", err)
	}
	if seen, _ := db.HasSeen(held.SourceID); seen {
		t.Fatal("global deferred item consumed")
	}
	if ordinaryCalls != 2 {
		t.Fatalf("unexpected correction/canceled/deferred inference: %d", ordinaryCalls)
	}
	cp, err := db.GetProcessingCheckpoint("foreign:broken")
	if err != nil || cp == nil || cp.Payload != corrupt {
		t.Fatal("foreign corrupt owner was modified")
	}
	if _, err := db.DraftCandidateOwners(); err == nil {
		t.Fatal("held ownership no longer fails closed")
	}
}

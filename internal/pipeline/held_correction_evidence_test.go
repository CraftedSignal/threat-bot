package pipeline

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Pre-code parser/native HTTP boundary: arbitrary navigation/footer/HTTP
// clocks must not become paid evidence; the target must actually be listed;
// only explicit in-article corrective vendor edges are followed. Oversized,
// unstructured and non-public input fail closed rather than truncate evidence.
func TestHeldCorrectionEvidenceDocumentHTTPBoundary(t *testing.T) {
	e := NewContentEnricher()
	body := `<html><nav>delivery chrome99</nav><main><article><h1>Easypanel advisory</h1><p>CVE-2026-160309 affects Easypanel before2.32.2.</p><h2>Solutions</h2><p>Refer to the vendor bulletin for corrections.</p><ul><li>Bulletin de sécurité Easypanel <a href="https://easypanel.io/changelog/2-32-2">release</a></li><li><a href="https://foreign.example/privacy">privacy</a></li></ul></article></main><footer>poll timestamp99</footer></html>`
	e.client = &http.Client{Transport: &mockNVDTransport{handler: func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	}}}
	doc, err := e.fetchCorrectionDocument(context.Background(), "https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1756/")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(doc.Text, "chrome") || strings.Contains(doc.Text, "timestamp") || !strings.Contains(doc.Text, "CVE-2026-160309") {
		t.Fatal("chrome or missing factual evidence", doc.Text)
	}
	edges := doc.correctiveLinks("Easypanel", "CVE-2026-160309")
	if len(edges) != 1 || edges[0] != "https://easypanel.io/changelog/2-32-2" {
		t.Fatalf("corrective evidence edges=%v", edges)
	}
	if _, err := e.fetchCorrectionDocument(context.Background(), "http://127.0.0.1/private"); err == nil {
		t.Fatal("private source accepted")
	}
	body = strings.Repeat("x", maxFetchBytes+1)
	if _, err := e.fetchCorrectionDocument(context.Background(), "https://vendor.example/advisory"); err == nil {
		t.Fatal("oversized evidence silently truncated")
	}
	body = `<html><nav>CVE-2026-160309</nav><body>unstructured page</body></html>`
	if _, err := e.fetchCorrectionDocument(context.Background(), "https://vendor.example/advisory"); err == nil {
		t.Fatal("navigation-only subject became complete evidence")
	}
}

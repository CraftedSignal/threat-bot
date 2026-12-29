package pipeline

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/internal/urlsafe"
	"golang.org/x/net/html"
)

type correctionDocumentLink struct{ URL, Context string }
type correctionDocument struct {
	Text, RawSHA256 string
	Links           []correctionDocumentLink
}

// This evidence-only reader shares the source URL/redirect transport, byte and
// deadline owners. A complete article is required; no silent excerpt/truncation
// or navigation/footer fallback can create another paid evidence identity.
func (e *ContentEnricher) fetchCorrectionDocument(ctx context.Context, address string) (correctionDocument, error) {
	if !urlsafe.IsPublicHTTPURL(address) {
		return correctionDocument{}, fmt.Errorf("correction evidence URL is not public HTTP")
	}
	ctx, cancel := context.WithTimeout(ctx, enrichTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return correctionDocument{}, err
	}
	req.Header.Set("User-Agent", enrichUserAgent)
	req.Header.Set("Accept", "text/html")
	resp, err := e.client.Do(req)
	if err != nil {
		return correctionDocument{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return correctionDocument{}, fmt.Errorf("correction evidence HTTP %d", resp.StatusCode)
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "text/html" {
		return correctionDocument{}, fmt.Errorf("correction evidence is not HTML")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes+1))
	if err != nil {
		return correctionDocument{}, err
	}
	if len(raw) > maxFetchBytes || !utf8.Valid(raw) {
		return correctionDocument{}, fmt.Errorf("correction evidence invalid or oversized")
	}
	root, err := html.Parse(strings.NewReader(string(raw)))
	if err != nil {
		return correctionDocument{}, err
	}
	var article, main *html.Node
	var find func(*html.Node)
	find = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if n.Data == "article" && article == nil {
				article = n
			}
			if n.Data == "main" && main == nil {
				main = n
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			find(child)
		}
	}
	find(root)
	if article == nil {
		article = main
	}
	if article == nil {
		return correctionDocument{}, fmt.Errorf("correction evidence lacks complete semantic article")
	}
	text := correctionNodeText(article)
	if text == "" {
		return correctionDocument{}, fmt.Errorf("correction article empty")
	}
	doc := correctionDocument{Text: text, RawSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	base, _ := url.Parse(address)
	var links func(*html.Node)
	links = func(n *html.Node) {
		if correctionChrome(n) {
			return
		}
		if n.Type == html.ElementNode && n.Data == "a" {
			for _, a := range n.Attr {
				if a.Key == "href" {
					u, err := url.Parse(a.Val)
					if err == nil {
						u = base.ResolveReference(u)
						if urlsafe.IsPublicHTTPURL(u.String()) {
							context := n.Parent
							if context == nil {
								context = n
							}
							doc.Links = append(doc.Links, correctionDocumentLink{u.String(), correctionNodeText(context)})
						}
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			links(c)
		}
	}
	links(article)
	return doc, nil
}
func correctionChrome(n *html.Node) bool {
	if n.Type != html.ElementNode {
		return false
	}
	switch n.Data {
	case "script", "style", "nav", "header", "footer", "aside", "form":
		return true
	}
	return false
}
func correctionNodeText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if correctionChrome(n) {
			return
		}
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
			b.WriteByte(' ')
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
		if n.Type == html.ElementNode {
			switch n.Data {
			case "p", "li", "tr", "h1", "h2", "h3", "div", "br":
				b.WriteByte('\n')
			}
		}
	}
	walk(n)
	var lines []string
	for _, line := range strings.Split(b.String(), "\n") {
		if line = strings.Join(strings.Fields(line), " "); line != "" {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}
func (d correctionDocument) correctiveLinks(product, subject string) []string {
	var out []string
	product = strings.ToLower(strings.TrimSpace(product))
	if product == "" {
		return nil
	}
	for _, link := range d.Links {
		text := strings.ToLower(link.Context)
		u, err := url.Parse(link.URL)
		if err != nil || productNameLocation(link.Context, product) == nil {
			continue
		}
		// An explicitly scoped neighboring CVE cannot lend its corrective
		// bulletin to this subject, even when both share a product/article.
		if ids := ExtractCVEsFromText("", link.Context); len(ids) > 0 && (len(ids) != 1 || ids[0] != subject) {
			continue
		}
		if !containsAny(text, []string{"bulletin", "security advisory", "sécurité", "correctif", "changelog", "security release"}) {
			continue
		}
		if strings.Contains(u.Hostname(), "nvd.nist.gov") || strings.Contains(u.Hostname(), "cve.org") {
			continue
		}
		if !slices.Contains(out, link.URL) {
			out = append(out, link.URL)
		}
	}
	return out
}

func (p *Pipeline) resolveHeldCorrectionEvidence(ctx context.Context, draft *storage.Draft) (*heldCorrectionEvidence, error) {
	doc := parseBriefFrontmatter(draft.BriefYAML)
	subjects := []string{}
	for id := range briefCVEIDs(doc) {
		subjects = append(subjects, id)
	}
	slices.Sort(subjects)
	if len(subjects) != 1 {
		return nil, fmt.Errorf("held correction requires exact single subject")
	}
	id := subjects[0]
	// Qualification is read-only and uses full exact IDs, never displayed caps,
	// replay/alert state or the quarantined whole-advisory candidate payload.
	monitor := p.heldMonitor
	if monitor == nil {
		return nil, fmt.Errorf("held correction coverage owner is unavailable")
	}
	coverage, ok := ctx.Value(heldCoverageKey{}).(heldCoverage)
	if !ok {
		coverage.Cases, coverage.Err = monitor.qualifying(ctx, p.clock(), draftCache{})
	}
	cases, err := coverage.Cases, coverage.Err
	if err != nil {
		return nil, err
	}
	var sourceIDs []string
	for _, c := range cases {
		if c.cve == id {
			sourceIDs = c.ids
			break
		}
	}
	if len(sourceIDs) == 0 {
		return nil, fmt.Errorf("no current qualified source association")
	}
	fetched, err := scraper.NewNVD().FetchItems(ctx, []string{"nvd:" + id})
	if err != nil || len(fetched) != 1 {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("current primary source is unavailable or filtered")
	}
	item := fetched[0]
	if item.SourceID != "nvd:"+id {
		return nil, fmt.Errorf("current primary source mismatch")
	}
	verifier := NewCVEVerifier(nil, nil)
	verifier.client = p.cveVerifier.client
	if _, err := verifier.checkCVE(ctx, id); err != nil {
		return nil, err
	}
	meta := verifier.GetMeta(id)
	if meta == nil || !meta.Exists || meta.CNAUnavailable || !meta.CNAChecked {
		return nil, fmt.Errorf("complete current primary record unavailable")
	}
	evidence := &heldCorrectionEvidence{Version: 1, Subjects: subjects, Item: item, Primary: map[string]*CVEMeta{id: meta}}
	product, unambiguous := singleProductIdentity(yamlStringList(doc["affected_products"]))
	if !unambiguous {
		return nil, fmt.Errorf("unambiguous held product required")
	}
	// Preserve complete current primary text and its exact original identity.
	evidence.Provenance = append(evidence.Provenance, heldCorrectionEvidenceSource{SourceID: item.SourceID, URL: item.URL, Revision: item.ContentRevision(), Text: item.ModelContent()})
	fetchedURLs := map[string]bool{}
	edges := 0
	for _, sid := range sourceIDs {
		source, address, ok := strings.Cut(sid, ":")
		if !ok || (source != "anssi" && source != "cert-bund") {
			continue
		}
		if !urlsafe.IsPublicHTTPURL(address) || fetchedURLs[address] {
			continue
		}
		advisory, err := p.enricher.fetchCorrectionDocument(ctx, address)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(ExtractCVEsFromText("", advisory.Text), id) {
			continue
		}
		links := advisory.correctiveLinks(product, id)
		if len(links) == 0 {
			continue
		}
		if len(links) > maxVendorAdvisoryFetches {
			return nil, fmt.Errorf("too many corrective vendor edges")
		}
		evidence.Item.Content += "\nCurrent authoritative advisory (" + address + "):\n" + advisory.Text
		evidence.Provenance = append(evidence.Provenance, heldCorrectionEvidenceSource{SourceID: sid, URL: address, RawSHA256: advisory.RawSHA256, Text: advisory.Text})
		fetchedURLs[address] = true
		for _, link := range links {
			if fetchedURLs[link] {
				continue
			}
			vendor, err := p.enricher.fetchCorrectionDocument(ctx, link)
			if err != nil {
				return nil, err
			}
			evidence.Item.Content += "\nVendor bulletin linked by authoritative advisory (" + link + "):\n" + vendor.Text
			evidence.Provenance = append(evidence.Provenance, heldCorrectionEvidenceSource{SourceID: sid, URL: link, RawSHA256: vendor.RawSHA256, Text: vendor.Text})
			fetchedURLs[link] = true
			edges++
		}
		break
	}
	if edges == 0 {
		return nil, fmt.Errorf("no exact subject to authoritative advisory to corrective vendor edge")
	}
	// New evidence is pinned in the independent intent. No original queue,
	// revision, seen, quarantine or paid manifest is changed by this read.
	evidence.Item.Enriched = true
	evidence.Item.NeedsFullArticle = false
	if err := evidence.validate(subjects); err != nil {
		return nil, err
	}
	return evidence, nil
}

type heldCoverageKey struct{}
type heldCoverage struct {
	Cases []UnbriefedCVE
	Err   error
}

func (p *Pipeline) heldCorrectionCoverage(ctx context.Context) (context.Context, []string) {
	if p.heldMonitor == nil {
		return ctx, nil
	}
	drafts := draftCache{}
	cases, err := p.heldMonitor.qualifying(ctx, p.clock(), drafts)
	coverage := heldCoverage{Cases: cases, Err: err}
	var ids []string
	if err == nil {
		for _, c := range cases {
			listing, lookupErr := p.heldMonitor.listing(c.cve, drafts)
			if lookupErr != nil {
				coverage.Err = lookupErr
				ids = nil
				break
			}
			for _, draft := range listing.waiting {
				if !slices.Contains(ids, draft.ID) {
					ids = append(ids, draft.ID)
				}
			}
		}
	}
	return context.WithValue(ctx, heldCoverageKey{}, coverage), ids
}

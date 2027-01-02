package scraper

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/craftedsignal/threat-bot/internal/cna"
)

const (
	nvdAPIURL         = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	nvdResultsPerPage = 100
	// Critical CVEs get up to 150 slots; high CVEs fill the remaining 50.
	// This prevents a high-volume Patch Tuesday from crowding out critical CVEs.
	nvdMaxCritical = 150
	nvdMaxHigh     = 50
	nvdRateDelay   = 6 * time.Second
	// The awaiting-analysis sweep reads every CVE published in the window, so
	// it pages; 5 pages cover more than NVD publishes in a typical day.
	nvdMaxSweepPages = 5
	// Corrections can concern old publications and need their own bounded sweep.
	// Hitting this cap is an incomplete poll, so the caller retains its cursor.
	nvdMaxModifiedPages = 5
	nvdModifiedPageSize = 2000
	nvdListPageSize     = 2000 // the most NVD returns at once
)

// NVD scrapes NIST National Vulnerability Database for high/critical CVEs.
// Critical CVEs are fetched first and given priority within the result cap.
type NVD struct {
	client *http.Client
	logger *slog.Logger
	// pageDelay is the pause after a request that keeps the bot within NVD's
	// public rate limit; zero means nvdRateDelay.
	pageDelay time.Duration
	// request is held during a request and the pause before it. NVD counts the
	// requests of an address, so a poll and lookups by ID share the limit.
	request sync.Mutex
	last    time.Time // when the last request ended
}

func NewNVD() *NVD {
	// NVD's services.nvd.nist.gov routinely exceeds 90s during busy windows.
	// 180s is the empirical p99 from prod logs; beyond that, per-page retries
	// compound latency without adding signal.
	return &NVD{
		client: &http.Client{Timeout: 180 * time.Second},
		logger: slog.Default(),
	}
}

func (n *NVD) WithLogger(logger *slog.Logger) *NVD {
	n.logger = logger
	return n
}

func (n *NVD) Name() string { return "nvd" }

func (n *NVD) Poll(ctx context.Context, since time.Time) ([]RawItem, error) {
	items, _, err := n.pollWindow(ctx, since, nvdAPIURL)
	return items, err
}

// PollThrough reads NVD from since and reports the end of the window it read
// completely. A correction backlog larger than the modified-record page budget
// is read oldest first, one bounded window per poll, so the source catches up
// instead of failing every poll on the same oversized window.
func (n *NVD) PollThrough(ctx context.Context, since time.Time) ([]RawItem, time.Time, error) {
	return n.pollWindow(ctx, since, nvdAPIURL)
}

func (n *NVD) pollFrom(ctx context.Context, since time.Time, apiURL string) ([]RawItem, error) {
	items, _, err := n.pollWindow(ctx, since, apiURL)
	return items, err
}

func (n *NVD) pollWindow(ctx context.Context, since time.Time, apiURL string) ([]RawItem, time.Time, error) {
	now := time.Now().UTC()
	window, err := n.modifiedWindow(ctx, apiURL, since.UTC(), now)
	if err != nil {
		return nil, time.Time{}, err
	}
	items, err := n.pollRange(ctx, apiURL, since.UTC(), window)
	through := window.end
	if overlap := now.Add(-nvdIndexOverlap); through.After(overlap) {
		through = overlap
	}
	return items, through, err
}

func (n *NVD) pollRange(ctx context.Context, apiURL string, since time.Time, window nvdWindow) ([]RawItem, error) {
	pubStart := since.Format("2006-01-02T15:04:05.000")
	pubEnd := window.end.Format("2006-01-02T15:04:05.000")

	critical, err := n.pollSeverity(ctx, apiURL, pubStart, pubEnd, "CRITICAL", nvdMaxCritical)
	if err != nil {
		return nil, err
	}

	remaining := nvdMaxHigh
	if len(critical) < nvdMaxCritical {
		// Unused critical slots can be reallocated to high.
		remaining += nvdMaxCritical - len(critical)
	}

	high, err := n.pollSeverity(ctx, apiURL, pubStart, pubEnd, "HIGH", remaining)
	if err != nil && len(critical) == 0 {
		return nil, err
	}

	// Third pass: catch entries whose primary CVSS is "Awaiting
	// Analysis" but a secondary source (Red Hat, Linux kernel CNA,
	// vendor PSIRT) has scored them ≥7.0. NVD's cvssV3Severity URL
	// filter only honors primary scoring, so without this pass we
	// miss every high-CVSS Linux kernel CVE between publication and
	// NVD-analyst review (~weeks).
	awaiting, err := n.pollAwaitingAnalysis(ctx, apiURL, pubStart, pubEnd)
	if err != nil {
		// Non-fatal: keep whatever critical+high already gave us.
		n.log("awaiting-analysis sweep failed", "error", boundedScraperError(err))
	}
	modified, modifiedErr := n.pollModified(ctx, apiURL, pubStart, pubEnd, window.first)
	if modifiedErr != nil && window.overflow > 0 && errors.Is(modifiedErr, errNVDModifiedPageLimit) {
		// The overflow was measured and logged when the window was chosen.
		modifiedErr = nil
	}

	// A record can appear in both date windows. Prefer its newest evidence,
	// rather than letting the publication pass hide a later correction.
	var items []RawItem
	seen := make(map[string]int)
	for _, batch := range [][]RawItem{critical, high, awaiting, modified} {
		for _, item := range batch {
			if i, ok := seen[item.SourceID]; ok {
				if item.UpdatedAt.After(items[i].UpdatedAt) {
					items[i] = item
				}
				continue
			}
			seen[item.SourceID] = len(items)
			items = append(items, item)
		}
	}
	if modifiedErr != nil {
		return items, fmt.Errorf("NVD modified-record sweep incomplete: %w", modifiedErr)
	}
	return items, nil
}

// nvdWindow is the part of [since, now] one poll reads. first, when set, is the
// already-fetched first page of the window's modified records. overflow counts
// modified records beyond the page budget in a window that cannot be narrowed
// further; the sweep reads the budget and the poll still moves past it.
type nvdWindow struct {
	end      time.Time
	first    *nvdModifiedPage
	overflow int
}

type nvdModifiedPage struct {
	items []RawItem
	total int
}

// nvdMinModifiedWindow bounds narrowing: a window this short that still holds
// more modified records than the page budget cannot be read completely.
const nvdMinModifiedWindow = time.Minute

// nvdIndexOverlap is re-read on the next poll near the present, so a record
// NVD indexes shortly after its modification time is not skipped. Re-reading
// is harmless: seen revisions are filtered and queued items are keyed by
// revision.
const nvdIndexOverlap = 15 * time.Minute

// modifiedWindow chooses the window this poll reads completely. NVD reports a
// window's modified-record total with every page, so the window is halved,
// oldest part kept, until that total fits the page budget. The first request
// fetches a full page, which the sweep reuses when it fits, as it usually
// does. Later probes only need the total and fetch a single record; they only
// happen while catching up on a backlog.
func (n *NVD) modifiedWindow(ctx context.Context, apiURL string, start, end time.Time) (nvdWindow, error) {
	budget := nvdMaxModifiedPages * nvdModifiedPageSize
	perPage := nvdModifiedPageSize
	for {
		items, total, err := n.fetchPageMode(ctx, n.modifiedQuery(apiURL, start, end, 0, perPage), true)
		if err != nil {
			return nvdWindow{}, fmt.Errorf("NVD modified-record sweep incomplete: %w", err)
		}
		span := end.Sub(start)
		if total <= budget || span <= nvdMinModifiedWindow {
			window := nvdWindow{end: end}
			if perPage == nvdModifiedPageSize {
				window.first = &nvdModifiedPage{items: items, total: total}
			}
			if total > budget {
				// A bulk NVD update can modify more records in one minute than
				// a poll may read. Read the budget and move on: a cursor stuck
				// on this minute would stop all NVD ingestion.
				window.overflow = total - budget
				n.log("NVD modified records beyond the page budget skipped", "skipped", window.overflow, "window", span.String())
			}
			return window, nil
		}
		end = start.Add(span / 2)
		perPage = 1
	}
}

func (n *NVD) modifiedQuery(apiURL string, start, end time.Time, startIndex, perPage int) string {
	return fmt.Sprintf("%s?lastModStartDate=%s&lastModEndDate=%s&resultsPerPage=%d&startIndex=%d", apiURL,
		start.Format("2006-01-02T15:04:05.000"), end.Format("2006-01-02T15:04:05.000"), perPage, startIndex)
}

// pollModified uses modification dates without a publication-date restriction:
// a correction to a years-old CVE still belongs in this polling window. The
// same score filter as normal ingestion includes secondary-scored records.
func (n *NVD) pollModified(ctx context.Context, apiURL, start, end string, first *nvdModifiedPage) ([]RawItem, error) {
	var items []RawItem
	for page := range nvdMaxModifiedPages {
		startIndex := page * nvdModifiedPageSize
		var batch []RawItem
		var total int
		if page == 0 && first != nil {
			batch, total = first.items, first.total
		} else {
			query := fmt.Sprintf("%s?lastModStartDate=%s&lastModEndDate=%s&resultsPerPage=%d&startIndex=%d", apiURL, start, end, nvdModifiedPageSize, startIndex)
			var err error
			batch, total, err = n.fetchPageMode(ctx, query, true)
			if err != nil {
				return items, err
			}
		}
		items = append(items, batch...)
		if startIndex+nvdModifiedPageSize >= total {
			return items, nil
		}
	}
	return items, fmt.Errorf("%w (%d pages)", errNVDModifiedPageLimit, nvdMaxModifiedPages)
}

var errNVDModifiedPageLimit = errors.New("modified-record page limit reached")

// pollAwaitingAnalysis reads every non-rejected CVE published in the
// window. NVD API 2.0 has no filter for vuln status "Awaiting Analysis", so
// the sweep relies on extractCVSS reading any source's score: entries scored
// only by a secondary source still pass the score filter inside fetchPage.
// NVD's boolean filters are presence flags, so only noRejected is sent; an
// empty hasCertAlerts= would keep just CVEs with CERT alerts, and
// isVulnerable without a cpeName is rejected with HTTP 404.
func (n *NVD) pollAwaitingAnalysis(ctx context.Context, apiURL, pubStart, pubEnd string) ([]RawItem, error) {
	var allItems []RawItem
	for page := range nvdMaxSweepPages {
		startIndex := page * nvdResultsPerPage
		url := fmt.Sprintf("%s?pubStartDate=%s&pubEndDate=%s&noRejected&resultsPerPage=%d&startIndex=%d",
			apiURL, pubStart, pubEnd, nvdResultsPerPage, startIndex)
		items, totalResults, err := n.fetchPage(ctx, url)
		if err != nil {
			if len(allItems) > 0 {
				return allItems, nil
			}
			return nil, err
		}
		allItems = append(allItems, items...)
		if startIndex+nvdResultsPerPage >= totalResults {
			break
		}
	}
	return allItems, nil
}

func (n *NVD) rateDelay() time.Duration {
	if n.pageDelay > 0 {
		return n.pageDelay
	}
	return nvdRateDelay
}

// log is a small wrapper so the scraper can emit warnings without
// requiring a *slog.Logger field on every call site.
func (n *NVD) log(msg string, args ...any) {
	if n.logger != nil {
		n.logger.Warn(msg, args...)
	}
}

func (n *NVD) pollSeverity(ctx context.Context, apiURL, pubStart, pubEnd, severity string, max int) ([]RawItem, error) {
	var allItems []RawItem
	startIndex := 0

	for len(allItems) < max {
		url := fmt.Sprintf("%s?pubStartDate=%s&pubEndDate=%s&cvssV3Severity=%s&resultsPerPage=%d&startIndex=%d",
			apiURL, pubStart, pubEnd, severity, nvdResultsPerPage, startIndex)

		items, totalResults, err := n.fetchPage(ctx, url)
		if err != nil {
			if len(allItems) > 0 && ctx.Err() == nil {
				return allItems, nil
			}
			return nil, err
		}

		allItems = append(allItems, items...)
		startIndex += nvdResultsPerPage

		if startIndex >= totalResults {
			break
		}
	}

	if len(allItems) > max {
		allItems = allItems[:max]
	}
	return allItems, nil
}

// FetchItems returns the items for the given source IDs ("nvd:CVE-…"), built
// as a poll builds them, by querying each CVE. A wide poll cannot replay older
// CVEs: its result caps keep only the oldest of the window. CVEs that NVD no
// longer lists, or that no longer pass the score filter, are left out.
func (n *NVD) FetchItems(ctx context.Context, sourceIDs []string) ([]RawItem, error) {
	return n.fetchItemsFrom(ctx, nvdAPIURL, sourceIDs)
}

func (n *NVD) fetchItemsFrom(ctx context.Context, apiURL string, sourceIDs []string) ([]RawItem, error) {
	var items []RawItem
	var errs []error
	for _, sourceID := range sourceIDs {
		cveID := strings.TrimPrefix(sourceID, "nvd:")
		page, _, err := n.fetchPage(ctx, fmt.Sprintf("%s?cveId=%s", apiURL, cveID))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sourceID, err))
			continue
		}
		items = append(items, page...)
	}
	return items, errors.Join(errs...)
}

// ItemsSince returns every record published since then that passes the score
// filter, or an error if it could not read all of them.
func (n *NVD) ItemsSince(ctx context.Context, since time.Time) ([]RawItem, error) {
	return n.itemsSinceFrom(ctx, nvdAPIURL, since)
}

func (n *NVD) itemsSinceFrom(ctx context.Context, apiURL string, since time.Time) ([]RawItem, error) {
	start, end := since.UTC().Format("2006-01-02T15:04:05.000"), time.Now().UTC().Format("2006-01-02T15:04:05.000")
	var items []RawItem
	for startIndex := 0; ; startIndex += nvdListPageSize {
		page, total, err := n.fetchPage(ctx, fmt.Sprintf("%s?pubStartDate=%s&pubEndDate=%s&noRejected&resultsPerPage=%d&startIndex=%d",
			apiURL, start, end, nvdListPageSize, startIndex))
		if err != nil {
			return nil, err
		}
		items = append(items, page...)
		if startIndex+nvdListPageSize >= total {
			return items, nil
		}
	}
}

func (n *NVD) fetchPage(ctx context.Context, url string) ([]RawItem, int, error) {
	return n.fetchPageMode(ctx, url, false)
}

func (n *NVD) fetchPageMode(ctx context.Context, url string, includeCorrections bool) ([]RawItem, int, error) {
	n.request.Lock()
	defer n.request.Unlock()
	select {
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	case <-time.After(time.Until(n.last.Add(n.rateDelay()))):
	}
	defer func() { n.last = time.Now() }()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := n.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer discardClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, 0, statusErrorf(resp.StatusCode, "NVD API HTTP %d: %s", resp.StatusCode, string(body))
	}

	var result nvdResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, 0, fmt.Errorf("decoding NVD response: %w", err)
	}

	var items []RawItem
	for _, vuln := range result.Vulnerabilities {
		cve := vuln.CVE

		// A downgrade or retraction must still reach an already-published CVE.
		// Publication-window ingestion keeps its high/critical threshold.
		score, scoreStr := n.extractCVSS(cve)
		correctionOnly := score < 7.0 || strings.EqualFold(cve.VulnStatus, "Rejected")
		if correctionOnly && !includeCorrections {
			continue
		}

		published := parseNVDTimestamp(cve.Published)
		updated := parseNVDTimestamp(cve.LastModified)
		if updated.IsZero() {
			updated = published
		}

		description := n.extractDescription(cve)
		cpeList := n.extractCPEs(cve)

		var contentParts []string
		contentParts = append(contentParts, description)
		scoreLabel := "CVSS v3.1 Base Score"
		if cve.Metrics.hasAdditionalVersions() {
			scoreLabel = "Highest reported CVSS Base Score"
		}
		contentParts = append(contentParts, fmt.Sprintf("\n%s: %s", scoreLabel, scoreStr))
		if len(cpeList) > 0 {
			contentParts = append(contentParts, fmt.Sprintf("\nAffected Products:\n- %s", strings.Join(cpeList, "\n- ")))
		}

		titleDesc := description
		if len(titleDesc) > 100 {
			// The limit can fall inside a character: drop its leading bytes
			// rather than keep a title that is not UTF-8.
			titleDesc = strings.ToValidUTF8(titleDesc[:100], "") + "..."
		}

		items = append(items, RawItem{
			SourceID:          fmt.Sprintf("nvd:%s", cve.ID),
			Source:            "nvd",
			Title:             fmt.Sprintf("%s — %s", cve.ID, titleDesc),
			URL:               fmt.Sprintf("https://nvd.nist.gov/vuln/detail/%s", cve.ID),
			Content:           strings.Join(contentParts, "\n"),
			PublishedAt:       published,
			UpdatedAt:         updated,
			Metadata:          nvdItemMetadata(cve, scoreStr, cpeList),
			CorroborationOnly: correctionOnly,
		})
	}

	return items, result.TotalResults, nil
}

func parseNVDTimestamp(value string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
}

// nvdItemMetadata records NVD's own vendor data (CNA and vulnerable CPEs) on
// the item so downstream routing can check vendor claims without another
// NVD request. CPEs are space-separated (CPE URIs never contain spaces).
func nvdItemMetadata(cve nvdCVE, scoreStr string, cpes []string) map[string]string {
	md := map[string]string{
		"cve":  cve.ID,
		"cvss": scoreStr,
	}
	if assessments := nvdCVSSAssessments(cve); assessments != "" {
		md[CVSSAssessmentsKey] = assessments
		if cve.Metrics.hasAdditionalVersions() {
			var versions []string
			for _, assessment := range cve.Metrics.assessments() {
				versions = append(versions, assessment.version)
			}
			slices.Sort(versions)
			md[CVSSVersionsKey] = strings.Join(slices.Compact(versions), ",")
		}
	}
	if id := strings.TrimSpace(cve.SourceIdentifier); id != "" {
		md["source_identifier"] = id
	}
	if status := strings.TrimSpace(cve.VulnStatus); status != "" {
		md["vuln_status"] = status
	}
	if len(cpes) > 0 {
		md["cpes"] = strings.Join(cpes, " ")
	}
	if ranges := nvdAffectedRanges(cve); ranges != "" {
		md["affected_ranges"] = ranges
	}
	var advisoryURLs []string
	cnaDomain := nvdCNADomain(cve.SourceIdentifier)
	for _, ref := range cve.References {
		vendorTagged := false
		for _, tag := range ref.Tags {
			if strings.EqualFold(strings.TrimSpace(tag), "Vendor Advisory") && strings.TrimSpace(ref.URL) != "" {
				vendorTagged = true
				break
			}
		}
		if strings.TrimSpace(ref.URL) == "" || (!vendorTagged && !referenceMatchesCNADomain(ref.URL, cnaDomain)) {
			continue
		}
		advisoryURLs = append(advisoryURLs, strings.TrimSpace(ref.URL))
	}
	if len(advisoryURLs) > 0 {
		if encoded, err := json.Marshal(advisoryURLs); err == nil {
			md["vendor_advisory_urls"] = string(encoded)
		}
	}
	return md
}

// nvdCNADomain returns the domain from NVD's CNA/source identifier when it is
// vendor-specific. Coordinators and third-party CNAs cannot establish that an
// untagged reference is a vendor advisory.
func nvdCNADomain(sourceIdentifier string) string {
	return cna.VendorDomain(sourceIdentifier)
}

func referenceMatchesCNADomain(rawURL, cnaDomain string) bool {
	if cnaDomain == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	return host == cnaDomain || strings.HasSuffix(host, "."+cnaDomain)
}

// extractCVSS returns the highest valid base score across supported CVSS
// generations and metric sources (Primary + Secondary). Admission is conservative:
// any high assessment qualifies; attributed evidence retains differing scores.
// NVD assigns Primary only after
// analyst review; for "Awaiting Analysis" entries the only score
// present is from a downstream source like Red Hat or the Linux
// kernel CNA. Honoring those means we catch high-impact CVEs
// (CVE-2026-31431, the Linux kernel crypto fix at 7.8 HIGH) on the
// day they're published rather than waiting for primary review.
func (n *NVD) extractCVSS(cve nvdCVE) (float64, string) {
	if m := cve.Metrics; m != nil {
		var best float64
		for _, assessment := range m.assessments() {
			if score := assessment.metric.CVSSData.BaseScore; score > best && score <= 10 {
				best = score
			}
		}
		if best > 0 {
			return best, fmt.Sprintf("%.1f", best)
		}
	}
	return 0, "0.0"
}

// CVSSAssessmentsKey is the item metadata key for the supported CVSS base scores of
// an NVD record with the assessor of each, one per line. The "cvss" key keeps
// the highest score.
const CVSSAssessmentsKey = "cvss_assessments"

// CVSSVersionsKey identifies explicitly versioned assessments. It is absent
// for legacy 3.1-only evidence to preserve existing source revisions.
const CVSSVersionsKey = "cvss_versions"

const (
	nvdAnalystSource = "nvd@nist.gov"
	// cisaADPSource is the identifier NVD's source list gives CISA-ADP.
	cisaADPSource = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
)

// An assessor identifier is an e-mail address or a UUID. Anything else does
// not go into a prompt.
var nvdAssessorPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*(?:@[A-Za-z0-9][A-Za-z0-9.-]*)?$`)

// nvdCVSSAssessments names the assessor of each supported CVSS base score of a
// record. NVD's analysts, the CNA and CISA-ADP assess a CVE independently and
// often differ; the highest score alone does not say whose it is. An entry
// that cannot be attributed leaves the whole list out, so a brief never
// states a partial one.
func nvdCVSSAssessments(cve nvdCVE) string {
	if cve.Metrics == nil {
		return ""
	}
	type assessment struct {
		score float64
		line  string
	}
	var found []assessment
	for _, value := range cve.Metrics.assessments() {
		metric := value.metric
		source, score := strings.TrimSpace(metric.Source), metric.CVSSData.BaseScore
		if score <= 0 || score > 10 || len(source) > 100 || !nvdAssessorPattern.MatchString(source) || metric.Type != "Primary" && metric.Type != "Secondary" {
			return ""
		}
		assessor := source
		switch {
		case source == nvdAnalystSource:
			assessor = "NVD"
		case source == cisaADPSource:
			assessor = "CISA-ADP"
		case source == strings.TrimSpace(cve.SourceIdentifier):
			assessor = "the CNA " + source
		}
		scoreLabel := fmt.Sprintf("%.1f", score)
		if cve.Metrics.hasAdditionalVersions() {
			scoreLabel += " (CVSS v" + value.version + ")"
		}
		found = append(found, assessment{score, fmt.Sprintf("%s assessed by %s (%s)", scoreLabel, assessor, metric.Type)})
	}
	// Highest first, as the "cvss" key. The order of the record must not make
	// the same assessments new evidence.
	slices.SortFunc(found, func(a, b assessment) int {
		return cmp.Or(cmp.Compare(b.score, a.score), cmp.Compare(a.line, b.line))
	})
	lines := make([]string, 0, len(found))
	for _, a := range found {
		lines = append(lines, a.line)
	}
	return strings.Join(slices.Compact(lines), "\n")
}

func (n *NVD) extractDescription(cve nvdCVE) string {
	for _, desc := range cve.Descriptions {
		if desc.Lang == "en" {
			return desc.Value
		}
	}
	if len(cve.Descriptions) > 0 {
		return cve.Descriptions[0].Value
	}
	return ""
}

func (n *NVD) extractCPEs(cve nvdCVE) []string {
	seen := make(map[string]bool)
	var cpes []string
	for _, config := range cve.Configurations {
		for _, node := range config.Nodes {
			for _, match := range node.CPEMatch {
				// vulnerable:false entries are platform/context CPEs (e.g. the
				// OS an app runs on), not affected software.
				if !match.Vulnerable || match.Criteria == "" {
					continue
				}
				if !seen[match.Criteria] {
					seen[match.Criteria] = true
					cpes = append(cpes, match.Criteria)
				}
			}
		}
	}
	return cpes
}

// NVD API 2.0 response types.

type nvdResponse struct {
	TotalResults    int                `json:"totalResults"`
	Vulnerabilities []nvdVulnerability `json:"vulnerabilities"`
}

type nvdVulnerability struct {
	CVE nvdCVE `json:"cve"`
}

type nvdCVE struct {
	SourceIdentifier string             `json:"sourceIdentifier"`
	ID               string             `json:"id"`
	Published        string             `json:"published"`
	LastModified     string             `json:"lastModified"`
	VulnStatus       string             `json:"vulnStatus"`
	Descriptions     []nvdDescription   `json:"descriptions"`
	Metrics          *nvdMetrics        `json:"metrics"`
	Configurations   []nvdConfiguration `json:"configurations"`
	References       []nvdReference     `json:"references"`
}

type nvdReference struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags"`
}

type nvdDescription struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdMetrics struct {
	CvssMetricV31 []nvdCvssMetric `json:"cvssMetricV31"`
	CvssMetricV30 []nvdCvssMetric `json:"cvssMetricV30"`
	CvssMetricV40 []nvdCvssMetric `json:"cvssMetricV40"`
}

type nvdVersionedAssessment struct {
	metric  nvdCvssMetric
	version string
}

func (m *nvdMetrics) assessments() []nvdVersionedAssessment {
	if m == nil {
		return nil
	}
	var values []nvdVersionedAssessment
	for _, family := range []struct {
		version string
		metrics []nvdCvssMetric
	}{{"3.1", m.CvssMetricV31}, {"3.0", m.CvssMetricV30}, {"4.0", m.CvssMetricV40}} {
		for _, metric := range family.metrics {
			values = append(values, nvdVersionedAssessment{metric, family.version})
		}
	}
	return values
}

// Preserve existing 3.1-only evidence bytes and their source revisions. When
// another generation is present, name every generation so scores remain distinct.
func (m *nvdMetrics) hasAdditionalVersions() bool {
	return m != nil && (len(m.CvssMetricV30) > 0 || len(m.CvssMetricV40) > 0)
}

type nvdCvssMetric struct {
	Source   string `json:"source"`
	Type     string `json:"type"`
	CVSSData struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"cvssData"`
}

type nvdConfiguration struct {
	Nodes []nvdNode `json:"nodes"`
}

type nvdNode struct {
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
}

type nvdCPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

// versionRange renders the bounds of m as "<op> v, ..." (for example
// ">= 1.0, < 1.4.2"), or "" when the match carries no version bound.
func (m nvdCPEMatch) versionRange() string {
	var parts []string
	for _, b := range []struct{ op, v string }{
		{">=", m.VersionStartIncluding},
		{">", m.VersionStartExcluding},
		{"<=", m.VersionEndIncluding},
		{"<", m.VersionEndExcluding},
	} {
		if v := strings.TrimSpace(b.v); v != "" {
			parts = append(parts, b.op+" "+v)
		}
	}
	return strings.Join(parts, ", ")
}

// nvdAffectedRanges renders the vulnerable version ranges NVD lists per
// product as one "vendor product: range; range" line per product, in first-seen
// order. Matches without a version bound add nothing.
func nvdAffectedRanges(cve nvdCVE) string {
	var order []string
	ranges := map[string][]string{}
	for _, config := range cve.Configurations {
		for _, node := range config.Nodes {
			for _, match := range node.CPEMatch {
				if !match.Vulnerable {
					continue
				}
				r := match.versionRange()
				if r == "" {
					continue
				}
				parts := strings.Split(match.Criteria, ":")
				if len(parts) < 5 {
					continue
				}
				name := strings.ReplaceAll(parts[3], "_", " ") + " " + strings.ReplaceAll(parts[4], "_", " ")
				if parts[3] == "*" || parts[3] == "-" {
					name = strings.ReplaceAll(parts[4], "_", " ")
				}
				if !slices.Contains(ranges[name], r) {
					if _, ok := ranges[name]; !ok {
						order = append(order, name)
					}
					ranges[name] = append(ranges[name], r)
				}
			}
		}
	}
	lines := make([]string, 0, len(order))
	for _, name := range order {
		lines = append(lines, name+": "+strings.Join(ranges[name], "; "))
	}
	return strings.Join(lines, "\n")
}

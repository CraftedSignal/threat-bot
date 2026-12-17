package publicfeed

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Feed-site artifact checks: the STIX bundle and sitemap rules that the
// feedcheck command applies to the generated public site.

var stixMillisPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`)

func validSTIXURI(value string) bool {
	parsed, err := url.ParseRequestURI(strings.TrimSpace(value))
	return err == nil && parsed.Scheme != ""
}

type stixBundle struct {
	Type    string                   `json:"type"`
	ID      string                   `json:"id"`
	Objects []map[string]interface{} `json:"objects"`
}

// CheckSTIX validates a STIX 2.1 bundle's internal structure.
func CheckSTIX(path string, data []byte) []Issue {
	return checkSTIX(path, data, -1)
}

// CheckSTIXWithReportCount also validates the report count declared by the
// matching manifest entry.
func CheckSTIXWithReportCount(path string, data []byte, expected int) []Issue {
	return checkSTIX(path, data, expected)
}

func checkSTIX(path string, data []byte, expected int) []Issue {
	var topLevel map[string]json.RawMessage
	if err := json.Unmarshal(data, &topLevel); err != nil {
		return []Issue{issue(path, "json", "stix.json", err.Error())}
	}
	var bundle stixBundle
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&bundle); err != nil {
		return []Issue{issue(path, "json", "stix.json", err.Error())}
	}
	if bundle.Type != "bundle" || bundle.ID == "" || bundle.Objects == nil {
		return []Issue{issue(path, "type/id/objects", "stix.bundle", "STIX bundle requires type=bundle, id, and objects")}
	}

	var issues []Issue
	for key := range topLevel {
		if key != "type" && key != "id" && key != "objects" {
			issues = append(issues, issue(path, key, "stix.bundle_fields", "STIX bundle top level may contain only type, id, and objects"))
		}
	}
	byID := make(map[string][]byte, len(bundle.Objects))
	reports := 0
	for i, object := range bundle.Objects {
		id, _ := object["id"].(string)
		typeName, _ := object["type"].(string)
		field := "objects[" + strconv.Itoa(i) + "]"
		issues = append(issues, checkSTIXNulls(path, field, object)...)
		if id == "" || typeName == "" {
			issues = append(issues, issue(path, field, "stix.object", "every STIX object requires type and id"))
			continue
		}
		canonical, _ := json.Marshal(object)
		if previous, exists := byID[id]; exists {
			code := "stix.id_duplicate"
			message := "duplicate object ID " + id
			if !bytes.Equal(previous, canonical) {
				code = "stix.id_conflict"
				message = "conflicting representations share object ID " + id
			}
			issues = append(issues, issue(path, field+".id", code, message))
		} else {
			byID[id] = canonical
		}
		for _, timestamp := range []string{"created", "modified", "published", "valid_from", "valid_until", "first_seen", "last_seen"} {
			if raw, exists := object[timestamp]; exists {
				value, ok := raw.(string)
				if ok && stixMillisPattern.MatchString(value) {
					continue
				}
				issues = append(issues, issue(path, field+"."+timestamp, "stix.timestamp_precision", "STIX timestamps must be UTC with millisecond precision"))
			}
		}
		if references, exists := object["external_references"]; exists {
			items, ok := references.([]interface{})
			if !ok {
				issues = append(issues, issue(path, field+".external_references", "stix.external_reference", "external_references must be an array"))
			} else {
				for j, raw := range items {
					reference, ok := raw.(map[string]interface{})
					if !ok {
						issues = append(issues, issue(path, fmt.Sprintf("%s.external_references[%d]", field, j), "stix.external_reference", "external reference must be an object"))
						continue
					}
					if value, exists := reference["url"]; exists {
						uri, ok := value.(string)
						if !ok || !validSTIXURI(uri) {
							issues = append(issues, issue(path, fmt.Sprintf("%s.external_references[%d].url", field, j), "stix.external_reference", "external reference URL must be an absolute URI"))
						}
					}
				}
			}
		}
		var requiredTimestamps []string
		switch typeName {
		case "identity", "report", "indicator", "attack-pattern", "threat-actor", "vulnerability", "relationship":
			requiredTimestamps = []string{"created", "modified"}
			if object["spec_version"] != "2.1" {
				issues = append(issues, issue(path, field+".spec_version", "stix.spec_version", "STIX 2.1 objects require spec_version 2.1"))
			}
		}
		switch typeName {
		case "report":
			requiredTimestamps = append(requiredTimestamps, "published")
		case "indicator":
			requiredTimestamps = append(requiredTimestamps, "valid_from")
		}
		for _, timestamp := range requiredTimestamps {
			if _, exists := object[timestamp]; !exists {
				issues = append(issues, issue(path, field+"."+timestamp, "stix.timestamp_required", typeName+" requires "+timestamp))
			}
		}
		if typeName == "software" {
			for _, name := range []string{"created_by_ref", "created", "modified"} {
				if _, exists := object[name]; exists {
					issues = append(issues, issue(path, field+"."+name, "stix.not_applicable", "software SCOs must not contain "+name))
				}
			}
		}
		if typeName == "report" {
			reports++
			refs := stringSlice(object["object_refs"])
			if len(refs) == 0 {
				issues = append(issues, issue(path, field+".object_refs", "stix.report_refs", "report must reference at least one object"))
			}
			canonicalURL, _ := object["x_craftedsignal_canonical_url"].(string)
			briefID, _ := object["x_craftedsignal_brief_id"].(string)
			if !validURL(canonicalURL) || !strings.HasPrefix(canonicalURL, "https://feed.craftedsignal.io/briefs/") {
				issues = append(issues, issue(path, field+".x_craftedsignal_canonical_url", "stix.canonical_url", "report requires a canonical CraftedSignal brief URL"))
			}
			if !hasCanonicalExternalReference(object["external_references"], briefID, canonicalURL) {
				issues = append(issues, issue(path, field+".external_references", "stix.canonical_url", "report requires matching craftedsignal external reference"))
			}
			issues = append(issues, checkSTIXReportContract(path, field, object)...)
		}
	}
	for i, object := range bundle.Objects {
		if object["type"] != "report" {
			continue
		}
		for _, ref := range stringSlice(object["object_refs"]) {
			if _, exists := byID[ref]; !exists {
				issues = append(issues, issue(path, fmt.Sprintf("objects[%d].object_refs", i), "stix.unresolved_ref", "report reference does not resolve: "+ref))
			}
		}
	}
	if expected >= 0 && reports != expected {
		issues = append(issues, issue(path, "report_count", "stix.report_count", fmt.Sprintf("manifest declares %d reports, bundle contains %d", expected, reports)))
	}
	return sorted(issues)
}

func checkSTIXNulls(path, field string, value interface{}) []Issue {
	var issues []Issue
	switch typed := value.(type) {
	case nil:
		return []Issue{issue(path, field, "stix.null", "STIX properties must not be null; omit unavailable optional properties")}
	case map[string]interface{}:
		for name, child := range typed {
			issues = append(issues, checkSTIXNulls(path, field+"."+name, child)...)
		}
	case []interface{}:
		for i, child := range typed {
			issues = append(issues, checkSTIXNulls(path, field+"["+strconv.Itoa(i)+"]", child)...)
		}
	}
	return issues
}

func checkSTIXReportContract(path, field string, object map[string]interface{}) []Issue {
	var issues []Issue
	for _, name := range []string{
		"x_craftedsignal_brief_id",
		"x_craftedsignal_event_id",
		"x_craftedsignal_severity",
		"x_craftedsignal_type",
	} {
		value, ok := object[name].(string)
		if !ok || strings.TrimSpace(value) == "" {
			issues = append(issues, issue(path, field+"."+name, "stix.report_contract", name+" must be a non-empty string"))
		}
	}

	revision, ok := object["x_craftedsignal_revision"].(json.Number)
	if !ok {
		issues = append(issues, issue(path, field+".x_craftedsignal_revision", "stix.report_contract", "x_craftedsignal_revision must be an integer of at least 1"))
	} else if value, err := revision.Int64(); err != nil || value < 1 {
		issues = append(issues, issue(path, field+".x_craftedsignal_revision", "stix.report_contract", "x_craftedsignal_revision must be an integer of at least 1"))
	}

	activityAt, ok := object["x_craftedsignal_activity_at"].(string)
	if !ok || !validRFC3339(activityAt) {
		issues = append(issues, issue(path, field+".x_craftedsignal_activity_at", "stix.report_contract", "x_craftedsignal_activity_at must be RFC3339"))
	}

	evidence, ok := object["x_craftedsignal_exploitation_evidence"].(map[string]interface{})
	if !ok || !validSTIXExploitationEvidence(evidence) {
		issues = append(issues, issue(path, field+".x_craftedsignal_exploitation_evidence", "stix.report_contract", "x_craftedsignal_exploitation_evidence does not match the public evidence contract"))
	}

	for _, name := range []string{"x_craftedsignal_cvss_max", "x_craftedsignal_epss_max"} {
		value, exists := object[name]
		if !exists {
			continue
		}
		if _, ok := value.(json.Number); !ok {
			issues = append(issues, issue(path, field+"."+name, "stix.report_contract", name+" must be a number when present"))
		}
	}

	kevStatus, ok := object["x_craftedsignal_kev_status"].(string)
	if !ok || (kevStatus != "true" && kevStatus != "false" && kevStatus != "unknown") {
		issues = append(issues, issue(path, field+".x_craftedsignal_kev_status", "stix.report_contract", "x_craftedsignal_kev_status must be true, false, or unknown"))
	}
	return issues
}

func validSTIXExploitationEvidence(evidence map[string]interface{}) bool {
	allowed := map[string]bool{"status": true, "source_url": true, "observed_at": true, "confidence": true}
	for key := range evidence {
		if !allowed[key] {
			return false
		}
	}
	status, ok := evidence["status"].(string)
	if !ok || (status != "confirmed_active" && status != "not_observed" && status != "unknown") {
		return false
	}
	sourceURL, hasSource := evidence["source_url"].(string)
	if status == "confirmed_active" && (!hasSource || !validURL(sourceURL)) {
		return false
	}
	if hasSource && !validURL(sourceURL) {
		return false
	}
	if observedAt, exists := evidence["observed_at"]; exists {
		value, ok := observedAt.(string)
		if !ok || !validRFC3339(value) {
			return false
		}
	}
	if confidence, exists := evidence["confidence"]; exists {
		value, ok := confidence.(string)
		if !ok || (value != "low" && value != "medium" && value != "high") {
			return false
		}
	}
	return true
}

func stringSlice(value interface{}) []string {
	raw, ok := value.([]interface{})
	if !ok {
		return nil
	}
	result := make([]string, 0, len(raw))
	for _, item := range raw {
		if value, ok := item.(string); ok {
			result = append(result, value)
		}
	}
	return result
}

func hasCanonicalExternalReference(value interface{}, briefID, canonicalURL string) bool {
	references, ok := value.([]interface{})
	if !ok {
		return false
	}
	for _, raw := range references {
		reference, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		if reference["source_name"] == "craftedsignal" && reference["external_id"] == briefID && reference["url"] == canonicalURL {
			return true
		}
	}
	return false
}

const (
	MaxSitemapURLs  = 50_000
	MaxSitemapBytes = 50 * 1024 * 1024
	sitemapNS       = "http://www.sitemaps.org/schemas/sitemap/0.9"
	sitemapHost     = "feed.craftedsignal.io"
)

type sitemapDocument struct {
	XMLName  xml.Name
	URLs     []sitemapURL     `xml:"url"`
	Sitemaps []sitemapPointer `xml:"sitemap"`
}

type sitemapURL struct {
	Location string `xml:"loc"`
}

type sitemapPointer struct {
	Location string `xml:"loc"`
}

// CheckSitemap validates the byte and entry limits and shape of one sitemap
// document. Use CheckSitemapSite to validate an index and all referenced files.
func CheckSitemap(data []byte) []Issue {
	issues, urls, _ := checkSitemapDocument("sitemap.xml", data)
	seen := make(map[string]struct{}, len(urls))
	for i, entry := range urls {
		location := strings.TrimSpace(entry.Location)
		if err := validateSitemapLocation(location); err != nil {
			issues = append(issues, issue("sitemap.xml", fmt.Sprintf("url[%d].loc", i), "sitemap.location", err.Error()))
			continue
		}
		if _, ok := seen[location]; ok {
			issues = append(issues, issue("sitemap.xml", fmt.Sprintf("url[%d].loc", i), "sitemap.duplicate", "duplicate sitemap location: "+location))
		}
		seen[location] = struct{}{}
	}
	return sorted(issues)
}

// CheckSitemapSite validates sitemap.xml and follows every local sitemap
// reference while enforcing path confinement and whole-site URL uniqueness.
func CheckSitemapSite(root string) []Issue {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return []Issue{issue(root, "path", "sitemap.root", err.Error())}
	}
	rootReal, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return []Issue{issue(root, "path", "sitemap.root", err.Error())}
	}
	rootPath := filepath.Join(rootReal, "sitemap.xml")
	visited := make(map[string]bool)
	active := make(map[string]bool)
	seenURLs := make(map[string]struct{})
	var issues []Issue

	var visit func(string) bool
	visit = func(filePath string) bool {
		realPath, err := filepath.EvalSymlinks(filePath)
		if err != nil {
			issues = append(issues, issue(filePath, "path", "sitemap.read", err.Error()))
			return false
		}
		rel, err := filepath.Rel(rootReal, realPath)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			issues = append(issues, issue(filePath, "path", "sitemap.location", "referenced sitemap resolves outside the generated site"))
			return false
		}
		if active[realPath] {
			issues = append(issues, issue(filePath, "index", "sitemap.index_cycle", "sitemap index contains a cycle"))
			return false
		}
		if visited[realPath] {
			issues = append(issues, issue(filePath, "index", "sitemap.index_duplicate", "sitemap index references the same file more than once"))
			return false
		}
		info, err := os.Stat(realPath)
		if err != nil {
			issues = append(issues, issue(filePath, "path", "sitemap.read", err.Error()))
			return false
		}
		if info.Size() > MaxSitemapBytes {
			issues = append(issues, issue(filePath, "document", "sitemap.bytes_limit", fmt.Sprintf("sitemap has %d uncompressed bytes; protocol limit is %d", info.Size(), MaxSitemapBytes)))
			return false
		}
		data, err := os.ReadFile(realPath)
		if err != nil {
			issues = append(issues, issue(filePath, "path", "sitemap.read", err.Error()))
			return false
		}
		active[realPath] = true
		defer delete(active, realPath)
		visited[realPath] = true

		docIssues, urls, children := checkSitemapDocument(filePath, data)
		issues = append(issues, docIssues...)
		for i, entry := range urls {
			location := strings.TrimSpace(entry.Location)
			if err := validateSitemapLocation(location); err != nil {
				issues = append(issues, issue(filePath, fmt.Sprintf("url[%d].loc", i), "sitemap.location", err.Error()))
				continue
			}
			if _, ok := seenURLs[location]; ok {
				issues = append(issues, issue(filePath, fmt.Sprintf("url[%d].loc", i), "sitemap.duplicate", "duplicate sitemap location: "+location))
			}
			seenURLs[location] = struct{}{}
		}
		for i, child := range children {
			childPath, err := sitemapReferencePath(rootReal, child.Location)
			if err != nil {
				issues = append(issues, issue(filePath, fmt.Sprintf("sitemap[%d].loc", i), "sitemap.location", err.Error()))
				continue
			}
			visit(childPath)
		}
		return true
	}

	visit(rootPath)
	return sorted(issues)
}

func checkSitemapDocument(filePath string, data []byte) ([]Issue, []sitemapURL, []sitemapPointer) {
	if len(data) > MaxSitemapBytes {
		return []Issue{issue(filePath, "document", "sitemap.bytes_limit", fmt.Sprintf("sitemap has %d uncompressed bytes; protocol limit is %d", len(data), MaxSitemapBytes))}, nil, nil
	}
	var document sitemapDocument
	if err := xml.Unmarshal(data, &document); err != nil {
		return []Issue{issue(filePath, "xml", "sitemap.xml", err.Error())}, nil, nil
	}
	var issues []Issue
	if document.XMLName.Space != sitemapNS {
		issues = append(issues, issue(filePath, "root", "sitemap.namespace", "sitemap document uses an invalid or missing protocol namespace"))
	}
	switch document.XMLName.Local {
	case "urlset":
		if len(document.URLs) > MaxSitemapURLs {
			issues = append(issues, issue(filePath, "urlset", "sitemap.limit", fmt.Sprintf("sitemap has %d URLs; protocol limit is %d", len(document.URLs), MaxSitemapURLs)))
		}
		return issues, document.URLs, nil
	case "sitemapindex":
		if len(document.Sitemaps) > MaxSitemapURLs {
			issues = append(issues, issue(filePath, "sitemapindex", "sitemap.limit", fmt.Sprintf("sitemap index has %d entries; protocol limit is %d", len(document.Sitemaps), MaxSitemapURLs)))
		}
		return issues, nil, document.Sitemaps
	default:
		return append(issues, issue(filePath, "root", "sitemap.root", "expected a sitemap urlset or sitemapindex")), nil, nil
	}
}

func validateSitemapLocation(location string) error {
	parsed, err := url.Parse(location)
	if err != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Host, sitemapHost) || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !strings.HasPrefix(parsed.Path, "/") {
		return fmt.Errorf("location must be an absolute canonical HTTPS URL on %s", sitemapHost)
	}
	decodedPath, err := url.PathUnescape(parsed.EscapedPath())
	if err != nil {
		return fmt.Errorf("location path has invalid escaping")
	}
	for _, segment := range strings.Split(decodedPath, "/") {
		if segment == "." || segment == ".." {
			return fmt.Errorf("location path must not contain dot segments")
		}
	}
	return nil
}

func sitemapReferencePath(root string, location string) (string, error) {
	if err := validateSitemapLocation(strings.TrimSpace(location)); err != nil {
		return "", err
	}
	parsed, _ := url.Parse(strings.TrimSpace(location))
	cleanPath := path.Clean(parsed.Path)
	if cleanPath == "/" || !strings.HasSuffix(strings.ToLower(cleanPath), ".xml") {
		return "", fmt.Errorf("sitemap reference must point to an XML file")
	}
	candidate := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(cleanPath, "/")))
	rel, err := filepath.Rel(root, candidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("sitemap reference resolves outside the generated site")
	}
	return candidate, nil
}

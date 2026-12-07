package pipeline

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// certBundRating is the risk marker CERT-Bund puts in every WID advisory title
// ("[UPDATE] [hoch] util-linux: ..."), next to markers such as [NEU] and
// [UNGEPATCHT]. It is the source's own rating of the advisory.
var certBundRating = regexp.MustCompile(`(?i)\[(niedrig|mittel|hoch|kritisch)\]`)

var certBundSeverity = map[string]string{"niedrig": "low", "mittel": "medium", "hoch": "high", "kritisch": "critical"}

// certBundRatingRule names the severity basis of a label taken from that
// title rating.
const certBundRatingRule = "cert-bund-rating/v1"

// soleCertBundRating returns the severity of the one CERT-Bund rating a text
// states, or "" when it states none or more than one.
func soleCertBundRating(text string) string {
	matches := certBundRating.FindAllStringSubmatch(text, -1)
	if len(matches) != 1 {
		return ""
	}
	return certBundSeverity[strings.ToLower(matches[0][1])]
}

// certBundTitleSeverity returns the severity a BSI advisory states in its
// title, or "" for any other source or a title without a rating.
func certBundTitleSeverity(item scraper.RawItem) string {
	if item.Source != "bsi" {
		return ""
	}
	if m := certBundRating.FindStringSubmatch(item.Title); m != nil {
		return certBundSeverity[strings.ToLower(m[1])]
	}
	return ""
}

// cvssBand is the qualitative rating of a CVSS base score: 9.0 and above
// critical, 7.0-8.9 high, 4.0-6.9 medium, below that low. A score outside
// (0, 10] has no band.
func cvssBand(score float64) string {
	switch {
	case score <= 0 || score > 10:
		return ""
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	}
	return "low"
}

// cvssBandSource reports whether a source's severity is taken from the CVSS
// band of the CVE records it reports. Exploit trackers and mailing-list
// disclosures state no rating of their own, so the grounding checker compares
// a model-picked label with the record's score. Vendor advisories (MSRC
// "Important", PSIRT "High", ...) rate on their own scale, and KEV items are
// exploited, where urgency is an operational judgement rather than the base
// score, so those keep their current handling.
func cvssBandSource(source string) bool {
	return isExploitTracker(source) || source == "oss-security"
}

// normalizeSeverity sets the severity a source states for itself, once CVE
// verification has loaded the brief's primary records. In order:
//   - nvd/ghsa advisory data and detection-rule caps keep their existing
//     handling in normalizeDetectionSeverity, as does the pipeline's "rumour";
//   - a BSI advisory takes its CERT-Bund title rating;
//   - an exploit-tracker or oss-security brief without confirmed exploitation
//     takes the CVSS band all of its primary CVE records agree on;
//   - a brief from a known news, research or social source takes the band of
//     the CVSS score that source states for each subject CVE its title or
//     feed metadata declares (sourceStatedCVSSBand). Authoritative advisories,
//     KEV entries, detection rules and unlisted sources keep the model's
//     label, as before.
//
// The model's label stands only where the source states no rating. The
// checker compares severity with exactly these stated ratings, and the repair
// step could not reconcile them (1 of 34 severity findings repaired), so the
// mismatch cost a full repair cycle before quarantine. Running again after a
// repair keeps the repaired brief from reintroducing a model label.
func (p *Pipeline) normalizeSeverity(briefYAML string, item scraper.RawItem, extraction *ExtractionResult) string {
	current, _ := parseBriefFrontmatter(briefYAML)["severity"].(string)
	if structuredAdvisorySeverity(item) != "" || detectionSeverityCap(item) != "" || strings.EqualFold(strings.TrimSpace(current), "rumour") {
		return normalizeDetectionSeverity(briefYAML, item)
	}
	if rating := certBundTitleSeverity(item); rating != "" {
		return setSeverityBasis(setBriefSeverity(briefYAML, rating), SeverityBasis{Kind: SeveritySourceRating, Source: item.Source, SourceURL: item.URL, Rule: certBundRatingRule})
	}
	if cvssBandSource(item.Source) && !confirmedExploitationEvidence(briefYAML) {
		if band, id, recordSource := p.primaryCVSSBand(item, extraction, briefYAML); band != "" {
			return setSeverityBasis(setBriefSeverity(briefYAML, band), SeverityBasis{Kind: SeveritySourceCVSS, Source: recordSource, SourceURL: "https://nvd.nist.gov/vuln/detail/" + id, Rule: "primary-cve-cvss-band/v1"})
		}
	}
	if band := sourceStatedCVSSBand(item, extraction, briefYAML); band != "" {
		return setSeverityBasis(setBriefSeverity(briefYAML, band), SeverityBasis{Kind: SeveritySourceCVSS, Source: item.Source, SourceURL: item.URL, Rule: "source-stated-cvss-band/v1"})
	}
	return normalizeDetectionSeverity(briefYAML, item)
}

// statedCVSSParenthesis finds a parenthesis or bracket that directly follows a
// CVE ID on the same line: "CVE-2026-145693 (CVSS score: 9.3)". A score on the
// next line belongs to whatever that line describes.
var statedCVSSParenthesis = regexp.MustCompile(`(?i)\b(CVE-\d{4}-\d{4,})[ \t]*[(\[]([^()\[\]\n]{1,60})[)\]]`)

// statedCVSSScore reads the whole content of such a parenthesis as one CVSS
// score: an optional CVSS version, "base", "score" and a separator, the score,
// and an optional qualitative word. Anything else in the parenthesis (a second
// score, a list of scores, a vector) leaves it unread, because the score could
// then belong to another version or another CVE.
var statedCVSSScore = regexp.MustCompile(`(?i)^\s*CVSS(?:\s*v?\s*(?:2(?:\.0)?|3(?:\.[01])?|4(?:\.0)?)\b)?(?:\s+base)?(\s+score)?\s*(?::|=|\bof\b|\bis\b)?\s*(\d{1,2}(?:\.\d)?)(?:\s*(?:/|out\s+of)\s*10(?:\.0)?)?(?:\s*[,;]?\s*(?:critical|high|medium|low)(?:\s+severity)?)?\s*$`)

// cvssVersionNumbers are the numbers that name a CVSS version. Without the
// word "score" ("CVSS 4.0", "CVSS4", "CVSS:3.1"), such a number is taken as
// the version, not a score.
var cvssVersionNumbers = map[string]bool{"2": true, "2.0": true, "3": true, "3.0": true, "3.1": true, "4": true, "4.0": true}

// statedCVSSBandOf returns the band of the single CVSS score a parenthesis
// states, or "" when it states none that can be read without doubt.
func statedCVSSBandOf(parenthesis string) string {
	m := statedCVSSScore.FindStringSubmatch(parenthesis)
	if m == nil {
		return ""
	}
	if m[1] == "" && cvssVersionNumbers[m[2]] {
		return ""
	}
	score, err := strconv.ParseFloat(m[2], 64)
	if err != nil {
		return ""
	}
	return cvssBand(score)
}

// statedCVSSReport reports whether a CVSS score quoted in the item's text can
// set the label: the item is a report from a source known as news, research or
// social (authority 1 to 3). Authoritative advisories (vendors, CERTs, KEV)
// rate on their own scale or by operational judgement, exploit trackers and
// oss-security take the band of their primary records (cvssBandSource), and a
// detection rule carries its own level. A source the authority table does not
// list is of unknown kind, for example a vendor advisory feed, and keeps the
// model's label.
func statedCVSSReport(item scraper.RawItem) bool {
	authority := getSourceAuthority(item.Source)
	return authority >= 1 && authority < 4 && !cvssBandSource(item.Source) && !isDetectionContent(item)
}

// sourceStatedCVSSBand returns the CVSS band of the scores a report states
// for the brief's subject CVEs (groundingPrimaryCVEs). News reports write the
// score next to the CVE they cover ("tracked as CVE-2026-145693 (CVSS score:
// 9.3)"); the writer is told to use that band and the checker holds a brief
// whose label differs from it, but the repair step rewrites the label with the
// rest of the brief. A brief about an exploited flaw rated 9.3 left its repair
// labelled "medium" and was held on exactly that finding.
//
// Only a score attached to a subject CVE counts, and only for a subject the
// item itself declares in its title or feed metadata: the score of a CVE the
// source merely cross-references says nothing about the brief, and a subject
// the extraction model picked from the body can be such a cross-reference. A
// subject without a readable score, a score outside the scale, or scores in
// different bands yield "", which leaves the label to the model as before.
// The label set here is hidden from the checker, so a doubtful reading is
// never used.
func sourceStatedCVSSBand(item scraper.RawItem, extraction *ExtractionResult, briefYAML string) string {
	if !statedCVSSReport(item) {
		return ""
	}
	subjects := groundingPrimaryCVEs(item, extraction, briefYAML)
	if len(subjects) == 0 {
		return ""
	}
	declared := map[string]bool{}
	for _, id := range ExtractCVEsFromText(item.Title, item.Metadata["cve"]+" "+item.Metadata["cves"]) {
		declared[id] = true
	}
	for _, id := range subjects {
		if !declared[id] {
			return ""
		}
	}
	stated := map[string]string{}
	disputed := map[string]bool{}
	// Fetched article text keeps the page's non-breaking spaces.
	text := strings.NewReplacer("\u00a0", " ", "\u202f", " ").Replace(item.Title + "\n" + groundingSource(item))
	for _, m := range statedCVSSParenthesis.FindAllStringSubmatch(text, -1) {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(m[2])), "cvss") {
			continue
		}
		id, band := strings.ToUpper(m[1]), statedCVSSBandOf(m[2])
		if prior, seen := stated[id]; seen && prior != band {
			disputed[id] = true
		}
		stated[id] = band
	}
	band := ""
	for _, id := range subjects {
		b := stated[id]
		if b == "" || disputed[id] || (band != "" && b != band) {
			return ""
		}
		band = b
	}
	return band
}

// primaryCVSSBand returns the CVSS band shared by every primary CVE record of
// the brief (the subject CVEs it names, groundingPrimaryCVEs), with the first record's
// ID and verification source. Any record that is unverified, lacks a score or
// falls in another band yields "": a disagreement needs editorial judgement.
func (p *Pipeline) primaryCVSSBand(item scraper.RawItem, extraction *ExtractionResult, briefYAML string) (band, id, recordSource string) {
	if p.cveVerifier == nil {
		return "", "", ""
	}
	for _, cve := range groundingPrimaryCVEs(item, extraction, briefYAML) {
		meta := p.cveVerifier.GetMeta(cve)
		if meta == nil || !meta.Exists || meta.Verification.Status != "verified" {
			return "", "", ""
		}
		b := cvssBand(meta.CVSS)
		if b == "" || (band != "" && b != band) {
			return "", "", ""
		}
		if band == "" {
			band, id, recordSource = b, cve, meta.Verification.Source
		}
	}
	return band, id, recordSource
}

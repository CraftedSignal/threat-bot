package pipeline

import (
	"encoding/json"
	"slices"
	"strings"
)

// omissionScope is what checking a material omission needs from the source and
// the brief. It is read once for all quotes and subjects: a vendor's bulletin
// has hundreds of sentences, the brief on it can name a hundred CVEs, and
// reading both texts again for every pair took minutes.
type omissionScope struct {
	source   string          // see materialOmissionSource
	cves     map[string]bool // the CVEs the brief is about
	products map[string]bool // the scopeProductKey of its affected products
	prose    []string        // see prosePassages
	records  []omissionRecord
}

// omissionRecord is a structured record of the source about one of the brief's
// CVEs and products.
type omissionRecord struct {
	cve, product string // product as its scopeProductKey
	text, line   string // normalized: its decoded text, and the whole record
}

func newOmissionScope(source, brief string) *omissionScope {
	source = materialOmissionSource(source)
	doc := parseBriefFrontmatter(brief)
	products := yamlStringList(doc["affected_products"])
	scope := &omissionScope{source: source, cves: groundingTargetCVEs(doc), products: map[string]bool{}, prose: prosePassages(source)}
	names := make([]productNamePattern, len(products))
	for i, product := range products {
		scope.products[scopeProductKey(product)] = true
		names[i] = newProductNamePattern(product)
	}
	for _, line := range strings.Split(source, "\n") {
		var fact cnaSourceFact
		if json.Unmarshal([]byte(line), &fact) != nil || !scope.cves[fact.CVEID] {
			continue
		}
		switch fact.Kind {
		case "affected", "solution", "workaround", "metric", "description":
		default:
			continue
		}
		key := scopeProductKey(fact.Product)
		about := len(products) == 0 || fact.Product != "" && scope.products[key] ||
			fact.Product == "" && slices.ContainsFunc(names, func(name productNamePattern) bool { return name.find(fact.Text) != nil })
		if about {
			scope.records = append(scope.records, omissionRecord{cve: fact.CVEID, product: key, text: normalizeForQuote(fact.Text), line: normalizeForQuote(line)})
		}
	}
	return scope
}

// omissionQuote is a passage offered as evidence of a material omission.
type omissionQuote struct {
	text       string // normalized
	overlong   bool
	structured bool   // it is a complete structured record
	unlinked   string // without its addresses
	prose      string // unlinked, normalized
	inProse    bool
	otherCVE   bool // it names a CVE the brief is not about
	records    []omissionRecord
}

func (s *omissionScope) quote(quote string) omissionQuote {
	q := omissionQuote{text: normalizeForQuote(quote), overlong: len(quote) > maxOmissionQuote}
	if q.text == "" {
		return q
	}
	var record cnaSourceFact
	q.structured = json.Unmarshal([]byte(quote), &record) == nil && record.CVEID != ""
	// A URL identifies provenance, not a factual passage about the product.
	// Do not let a product or CVE appearing only in a URL satisfy the subject
	// check for prose (structured facts use their explicit scope instead).
	q.unlinked = groundingURLPattern.ReplaceAllString(quote, "")
	q.prose = normalizeForQuote(q.unlinked)
	q.inProse = slices.ContainsFunc(s.prose, func(passage string) bool { return strings.Contains(passage, q.text) })
	q.otherCVE = slices.ContainsFunc(sourceCVEPattern.FindAllString(quote, -1), func(id string) bool { return !s.cves[strings.ToUpper(id)] })
	for _, record := range s.records {
		if record.text == q.text || record.line == q.text {
			q.records = append(q.records, record)
		}
	}
	return q
}

// recordedFor reports whether the quote is a record about the subject.
// Structured primary evidence carries identity/product outside its text value.
// Bind a complete verbatim field to that explicit scope rather than requiring
// the CVE identifier to be repeated inside an ordinary sentence.
func (q omissionQuote) recordedFor(subject omissionSubject) bool {
	return slices.ContainsFunc(q.records, func(record omissionRecord) bool {
		if subject.cve != "" {
			return record.cve == subject.cve
		}
		return record.product == subject.product
	})
}

func (q omissionQuote) mentions(subject omissionSubject) bool {
	return strings.Contains(q.prose, subject.text) || subject.name.find(q.unlinked) != nil
}

// omissionSubject is the CVE or product that an omission is about.
type omissionSubject struct {
	text    string // normalized
	cve     string // its ID; empty for a product
	product string // its scopeProductKey
	name    productNamePattern
}

func newOmissionSubject(subject string) omissionSubject {
	return omissionSubject{text: normalizeForQuote(subject), cve: normalizeCVEID(subject), product: scopeProductKey(subject), name: newProductNamePattern(subject)}
}

func (s *omissionScope) check(quote omissionQuote, subject omissionSubject) error {
	if quote.text == "" || subject.text == "" || quote.overlong {
		return omissionEvidenceValidationError{"missing_or_overlong_quote_or_subject", "material omission requires a verbatim source quote with its target subject"}
	}
	if subject.cve != "" && !s.cves[subject.cve] || subject.cve == "" && !s.products[subject.product] {
		return omissionEvidenceValidationError{"subject_not_target", "material omission subject does not match the brief target"}
	}
	// A complete structured record carries a CVE even when its product is a
	// neighbor. Its metadata must not bypass the explicit product binding.
	if !quote.recordedFor(subject) && (quote.structured || !quote.inProse || !quote.mentions(subject)) {
		return omissionEvidenceValidationError{"quote_not_scoped_or_verbatim", "material omission requires a verbatim source quote with its target subject"}
	}
	if quote.otherCVE {
		return omissionEvidenceValidationError{"quote_other_cve", "material omission quote belongs to another CVE"}
	}
	return nil
}

// prosePassages returns the normalized text between the structured records of a
// source. Structured record bodies cannot serve as ordinary prose: that would
// bypass their CVE/product binding or accept a partial decoded field. Keep
// records as attribution boundaries so excluding them cannot splice
// disconnected prose.
func prosePassages(source string) []string {
	var passages []string
	var prose strings.Builder
	for _, line := range strings.Split(source, "\n") {
		var fact cnaSourceFact
		if json.Unmarshal([]byte(line), &fact) == nil && fact.CVEID != "" {
			passages = append(passages, normalizeForQuote(prose.String()))
			prose.Reset()
			continue
		}
		prose.WriteString(line)
		prose.WriteByte('\n')
	}
	return append(passages, normalizeForQuote(prose.String()))
}

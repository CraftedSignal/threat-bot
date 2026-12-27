package pipeline

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
)

const goPackageURLPrefix = "pkg:golang/"

var bareGoPackagePath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~+/-]*$`)

type primaryPackage struct {
	fact   cnaSourceFact
	entry  cnaAffectedEntry
	ranges []string
}

// completePrimaryPackages proves a bounded alternative to the singleton-CVE
// rule: every entry is a distinct, explicit bare Go package, and every entry's
// whole version set is interpretable. Keep qualifiers, aliases, unidentified
// packages, duplicate identities and partial records under editorial review.
func completePrimaryPackages(cve string, primary primaryRecordFacts) ([]primaryPackage, bool) {
	if cve == "" || primary.Truncated || hasIncompleteAffectedForCVE(primary.Incomplete, cve) {
		return nil, false
	}
	var packages []primaryPackage
	seen := map[string]bool{}
	for _, fact := range primary.Included {
		if fact.CVEID != cve || fact.Kind != "affected" {
			continue
		}
		var entry cnaAffectedEntry
		if json.Unmarshal([]byte(fact.Text), &entry) != nil || primaryFactProduct(fact, entry) == "" {
			return nil, false
		}
		module, ok := strings.CutPrefix(entry.PackageURL, goPackageURLPrefix)
		if !ok || !bareGoPackagePath.MatchString(module) || path.Clean(module) != module || strings.HasPrefix(module, "../") || seen[entry.PackageURL] {
			return nil, false
		}
		ranges, ok := entry.ranges()
		if !ok {
			return nil, false
		}
		seen[entry.PackageURL] = true
		packages = append(packages, primaryPackage{fact, entry, ranges})
	}
	return packages, len(packages) > 1
}

func (p primaryPackage) scope() string {
	return fmt.Sprintf("%s (packageURL %q)", primaryFactProduct(p.fact, p.entry), p.entry.PackageURL)
}

func primaryFactProduct(fact cnaSourceFact, entry cnaAffectedEntry) string {
	name := fact.Product
	if strings.TrimSpace(name) == "" {
		name = entry.Product
	}
	return strings.Join(strings.Fields(name), " ")
}

// Preserve old evidence spelling unless the new whole-record proof applies.
func primaryFactScope(fact cnaSourceFact, entry cnaAffectedEntry, primary primaryRecordFacts) string {
	if packages, ok := completePrimaryPackages(fact.CVEID, primary); ok {
		for _, p := range packages {
			if p.fact.Text == fact.Text {
				return p.scope()
			}
		}
	}
	return strings.TrimSpace(firstNonEmpty(fact.Product, entry.Product))
}

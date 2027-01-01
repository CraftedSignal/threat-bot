package pipeline

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

var linuxBranchRelease = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.([0-9]+)$`)

// listedAsUnaffected ends every line of the list, so a finding that quotes one
// of them can be told.
const listedAsUnaffected = "is listed as unaffected"

// injectReleaseList adds the list of unaffected kernel releases to a brief,
// unless a check of this candidate disputed one of its lines. The record of
// repaired issues keeps the quote of an unsupported claim.
func (p *Pipeline) injectReleaseList(briefYAML string, state *processingCandidate) string {
	if slices.ContainsFunc(state.GroundingRepairedIssues, func(issue string) bool { return strings.Contains(issue, listedAsUnaffected) }) {
		return briefYAML
	}
	return injectUnaffectedBranchReleases(briefYAML, p.groundingPrimaryFacts(state.Item, state.Extraction, briefYAML))
}

// injectUnaffectedBranchReleases carries only explicit Linux CNA branch ranges
// into a brief before it is checked. Each line stays within its source branch;
// it does not assert that every later kernel or another distribution is fixed.
func injectUnaffectedBranchReleases(brief string, primary primaryRecordFacts) string {
	if primary.Truncated {
		return brief
	}
	var doc map[string]any
	if yaml.Unmarshal([]byte(brief), &doc) != nil || doc == nil {
		return brief
	}
	targets := groundingTargetCVEs(doc)
	products := nonEmptyTrimmed(yamlStringList(doc["affected_products"]))
	hasLinux := false
	for _, p := range products {
		if productMatchesRangeName(p, "Linux") {
			hasLinux = true
			break
		}
	}
	if !hasLinux {
		return brief
	}
	content, ok := doc["content"].(string)
	if !ok {
		return brief
	}
	var lines []string
	for _, f := range primary.Included {
		if f.Kind != "affected" || f.Product != "Linux" || !targets[strings.ToUpper(f.CVEID)] {
			continue
		}
		blocked := false
		for _, incomplete := range primary.Incomplete {
			if incomplete.Kind == "affected" && strings.EqualFold(incomplete.CVEID, f.CVEID) && strings.EqualFold(incomplete.Product, f.Product) {
				blocked = true
				break
			}
		}
		if blocked {
			continue
		}
		var entry cnaAffectedEntry
		if json.Unmarshal([]byte(f.Text), &entry) != nil || entry.Product != "Linux" || !strings.EqualFold(entry.DefaultStatus, "affected") {
			continue
		}
		for _, v := range entry.Versions {
			m := linuxBranchRelease.FindStringSubmatch(v.Version)
			if len(m) != 4 || !strings.EqualFold(v.Status, "unaffected") || !strings.EqualFold(v.VersionType, "semver") || v.LessThan != "" || v.LessThanOrEqual != m[1]+"."+m[2]+".*" || len(v.Changes) != 0 && string(v.Changes) != "null" {
				continue
			}
			line := fmt.Sprintf("- %s: Linux %s through %s %s.", strings.ToUpper(f.CVEID), v.Version, v.LessThanOrEqual, listedAsUnaffected)
			if !strings.Contains(content, line) && !slices.Contains(lines, line) {
				lines = append(lines, line)
			}
		}
	}
	if len(lines) == 0 {
		return brief
	}
	slices.Sort(lines)
	doc["content"] = strings.TrimRight(content, "\n") + "\n\n## Source-listed unaffected kernel releases\n\n" + strings.Join(lines, "\n") + "\n"
	out, err := yaml.Marshal(doc)
	if err != nil {
		return brief
	}
	return string(out)
}

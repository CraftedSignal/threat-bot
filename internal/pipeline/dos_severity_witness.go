package pipeline

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

const dosSeverityRule = "pure-dos-cap/v1"

// A witness is written by the validator path, never accepted from model YAML.
// The full brief and evidence are bound so a checkpoint cannot silently reuse
// an earlier policy decision for a changed candidate.
type dosSeverityWitness struct {
	Rule         string
	Origin       string
	SourceID     string
	PolicyKey    string
	EvidenceKey  string
	BriefDigest  string
	InputsDigest string
}

func doSSHA(raw string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(raw))) }

func dosPolicyInputs(raw string) (string, bool) {
	var b briefYAML
	if yaml.Unmarshal([]byte(raw), &b) != nil || !strings.EqualFold(b.Severity, "medium") || !isPureDoS(b.Title, b.Summary, b.Content, b.Tags) {
		return "", false
	}
	encoded, err := json.Marshal([]any{b.Title, b.Summary, b.Content, b.Tags})
	if err != nil {
		return "", false
	}
	return doSSHA(string(encoded)), true
}

func (p *Pipeline) currentDoSEvidence(s processingCandidate) bool {
	if s.PolicyKey == "" || s.PolicyKey != p.processingPolicyKey() || s.EvidenceKey == "" || s.Item.SourceID == "" {
		return false
	}
	if p.processingKey(s.Item) == s.EvidenceKey {
		return true
	}
	item := s.Item
	// nilEmptyCollections traverses pointers. Copy them so the comparison does
	// not mutate the source item shared by the candidate and caller.
	if item.Discovery != nil {
		discovery := *item.Discovery
		item.Discovery = &discovery
	}
	if item.SigmaRule != nil {
		rule := *item.SigmaRule
		item.SigmaRule = &rule
	}
	nilEmptyCollections(reflect.ValueOf(&item).Elem())
	return p.processingKey(item) == s.EvidenceKey
}

func (p *Pipeline) validDoSSeverityWitness(s processingCandidate) bool {
	w := s.DoSSeverityWitness
	if w == nil || w.Rule != dosSeverityRule || w.SourceID != s.Item.SourceID || w.PolicyKey != s.PolicyKey || w.EvidenceKey != s.EvidenceKey || !p.currentDoSEvidence(s) || w.BriefDigest != doSSHA(s.BriefYAML) {
		return false
	}
	input, ok := dosPolicyInputs(s.BriefYAML)
	if !ok || input != w.InputsDigest {
		return false
	}
	doc := parseBriefFrontmatter(s.BriefYAML)
	basis, ok := asStringMap(doc["severity_basis"])
	if !ok {
		return false
	}
	return (w.Origin == "current_cap" || w.Origin == "prior_cap") && stringFromAny(basis["kind"]) == string(SeverityModelInference)
}

// Only a cap actually performed on this validation or an unchanged previously
// witnessed candidate may establish provenance. Source severity overrides win.
func (p *Pipeline) recordDoSSeverityWitness(s *processingCandidate, capped bool, prior *processingCandidate, modelAuthored bool) {
	s.DoSSeverityWitness = nil
	if !p.currentDoSEvidence(*s) {
		return
	}
	input, ok := dosPolicyInputs(s.BriefYAML)
	if !ok {
		return
	}
	doc := parseBriefFrontmatter(s.BriefYAML)
	basis, ok := asStringMap(doc["severity_basis"])
	if !ok || stringFromAny(basis["kind"]) != string(SeverityModelInference) {
		return
	}
	origin := "current_cap"
	if !capped {
		if prior == nil || !p.validDoSSeverityWitness(*prior) || prior.DoSSeverityWitness.InputsDigest != input || prior.Item.SourceID != s.Item.SourceID || prior.EvidenceKey != s.EvidenceKey || prior.PolicyKey != s.PolicyKey {
			return
		}
		origin = prior.DoSSeverityWitness.Origin
		if modelAuthored {
			origin = "prior_cap"
		}
	}
	s.DoSSeverityWitness = &dosSeverityWitness{Rule: dosSeverityRule, Origin: origin, SourceID: s.Item.SourceID, PolicyKey: s.PolicyKey, EvidenceKey: s.EvidenceKey, BriefDigest: doSSHA(s.BriefYAML), InputsDigest: input}
}

// Keep severity and every existing fact visible to the checker. The additional
// trusted context distinguishes operational urgency from the CVSS source band.
func (p *Pipeline) groundingViewWithDoSSeverity(brief string, s processingCandidate) string {
	if brief != s.BriefYAML || !p.validDoSSeverityWitness(s) {
		// A stale or forged witness cannot cause the generic view to hide the
		// label as a trusted policy decision. Expose it as model-authored.
		var untrusted map[string]any
		if yaml.Unmarshal([]byte(brief), &untrusted) == nil {
			if basis, ok := asStringMap(untrusted["severity_basis"]); ok && (stringFromAny(basis["rule"]) == dosSeverityRule || s.DoSSeverityWitness != nil) {
				delete(untrusted, "severity_basis")
				if encoded, err := yaml.Marshal(untrusted); err == nil {
					return groundingViewForItem(string(encoded), s.Item)
				}
			}
		}
		return groundingViewForItem(brief, s.Item)
	}
	// The general grounding view hides deterministic operational labels. This
	// policy must stay visible: remove its metadata only from a checker copy,
	// then attach a non-authoritative explanation below.
	var raw map[string]any
	if yaml.Unmarshal([]byte(brief), &raw) != nil || raw == nil {
		return groundingViewForItem(brief, s.Item)
	}
	delete(raw, "severity_basis")
	visible, err := yaml.Marshal(raw)
	if err != nil {
		return groundingViewForItem(brief, s.Item)
	}
	view := groundingViewForItem(string(visible), s.Item)
	var doc map[string]any
	if yaml.Unmarshal([]byte(view), &doc) != nil || doc == nil {
		return view
	}
	if stringFromAny(doc["severity"]) != "medium" {
		return view
	}
	origin := "The pipeline capped this draft's severity under its DoS operational urgency policy."
	kind := "model_inference"
	if s.DoSSeverityWitness.Origin == "prior_cap" {
		origin = "An earlier version with the same title, summary, content and tags was capped by the DoS urgency policy; the current severity was written by the repair model."
	}
	doc["severity_basis"] = map[string]string{
		"kind": kind, "rule": dosSeverityRule,
		"explanation": origin + " This is provisional and based on generated draft text, not proof of source facts. Operational urgency may differ from the source CVSS rating; that difference alone is not a factual contradiction. Independently check the source CVSS, all claims and omissions. The source may describe stronger impact or active exploitation missing from the draft; report those as blockers when supported, even if they conflict with the provisional rating.",
	}
	encoded, err := yaml.Marshal(doc)
	if err != nil {
		return view
	}
	return string(encoded)
}

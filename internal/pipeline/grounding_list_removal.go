package pipeline

import "gopkg.in/yaml.v3"

const groundingFieldAffectedOS = "affected_os"

// removeGroundingListEntries owns the YAML edit shared by evidence-bound list
// repairs. Selection is all-or-nothing and finishes before any node is removed.
// The selector owns the field's matching rules; TTP identifiers and literal OS
// values deliberately do not share an attribution heuristic.
func removeGroundingListEntries(briefYAML, field string, selectEntries func(root, list *yaml.Node) (map[int]bool, bool)) (string, []*yaml.Node, bool) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(briefYAML), &doc); err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return "", nil, false
	}
	root := doc.Content[0]
	at := -1
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == field {
			at = i
			break
		}
	}
	if at < 0 || root.Content[at+1].Kind != yaml.SequenceNode {
		return "", nil, false
	}
	list := root.Content[at+1]
	flagged, ok := selectEntries(root, list)
	if !ok || len(flagged) == 0 {
		return "", nil, false
	}
	for i := range flagged {
		if i < 0 || i >= len(list.Content) {
			return "", nil, false
		}
	}
	var removed, kept []*yaml.Node
	for i, node := range list.Content {
		if flagged[i] {
			removed = append(removed, node)
		} else {
			kept = append(kept, node)
		}
	}
	if len(kept) == 0 {
		root.Content = append(root.Content[:at:at], root.Content[at+2:]...)
	} else {
		list.Content = kept
	}
	trimmed, err := yaml.Marshal(&doc)
	if err != nil {
		return "", nil, false
	}
	return string(trimmed), removed, true
}

// removeUnsupportedOperatingSystems removes only complete scalar entries a
// completed check explicitly rejected. It does not classify names or infer an
// OS from a language, runtime, product or source. Unknown OS metadata is valid.
// Every blocker must be accounted for; ambiguous or mixed reports keep the
// existing model repair/hold path.
func removeUnsupportedOperatingSystems(briefYAML string, result *GroundingResult) (string, []string, bool) {
	if result == nil || result.Grounded || len(result.Findings) == 0 || len(result.Findings) != len(result.Issues) {
		return "", nil, false
	}
	trimmed, removed, ok := removeGroundingListEntries(briefYAML, groundingFieldAffectedOS, func(root, list *yaml.Node) (map[int]bool, bool) {
		keys := map[string]bool{}
		for i := 0; i+1 < len(root.Content); i += 2 {
			key := root.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || keys[key.Value] {
				return nil, false
			}
			keys[key.Value] = true
		}
		if list.Tag != "!!seq" || list.Anchor != "" {
			return nil, false
		}
		entries := map[string]int{}
		for i, node := range list.Content {
			if node.Kind != yaml.ScalarNode || node.Tag != "!!str" || node.Anchor != "" {
				return nil, false
			}
			value := normalizeForQuote(node.Value)
			if _, duplicate := entries[value]; value == "" || duplicate {
				return nil, false
			}
			entries[value] = i
		}
		flagged := map[int]bool{}
		for i, finding := range result.Findings {
			if finding.Kind != groundingKindUnsupported || finding.Field != groundingFieldAffectedOS || finding.Issue == "" || finding.Issue != result.Issues[i] {
				return nil, false
			}
			index, exists := entries[normalizeForQuote(finding.BriefQuote)]
			if !exists {
				return nil, false
			}
			flagged[index] = true
		}
		return flagged, true
	})
	if !ok {
		return "", nil, false
	}
	names := make([]string, len(removed))
	for i, node := range removed {
		names[i] = node.Value
	}
	return trimmed, names, true
}

func (p *Pipeline) settleUnsupportedList(state *processingCandidate, result *GroundingResult, remove func(string, *GroundingResult) (string, []string, bool)) ([]string, bool) {
	trimmed, removed, ok := remove(state.BriefYAML, result)
	if !ok {
		return nil, false
	}
	checked := *state
	state.BriefYAML = trimmed
	p.recordDoSSeverityWitness(state, false, &checked, false)
	return removed, true
}

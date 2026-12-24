package pipeline

import (
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// ATT&CK identifiers as the checker quotes them from a ttps entry.
var (
	attackTechniqueIDPattern = regexp.MustCompile(`(?i)\bT\d{4}(?:\.\d{3})?\b`)
	attackTacticIDPattern    = regexp.MustCompile(`(?i)\bTA\d{4}\b`)
)

// removeUnsupportedTTPs settles a check whose only blockers are unsupported
// technique mappings. It deletes exactly the ttps entries those findings name
// and returns the brief, the removed mappings in brief order, and true.
//
// The repair model was asked to do the same thing, remove the unsupported
// claim, by rewriting the whole brief, and a recheck then had to read the
// rewrite. Deleting a list entry adds no claim, and the checker read the rest
// of the brief and reported nothing else, so the result needs neither. A
// mapping the repair model might have corrected is dropped instead: the
// writer's own rule is to leave a mapping out rather than guess.
//
// It reports false, and the caller keeps the model repair, unless every
// blocker is a structured unsupported_claim on ttps that names its entries.
// Nothing but the named entries changes; an emptied list drops its key, as
// the writer omits ttps when the source describes no attacker behavior.
func removeUnsupportedTTPs(briefYAML string, result *GroundingResult) (string, []string, bool) {
	if result == nil || len(result.Findings) == 0 || len(result.Findings) != len(result.Issues) {
		return "", nil, false
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(briefYAML), &doc); err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return "", nil, false
	}
	root := doc.Content[0]
	at := -1
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "ttps" {
			at = i
			break
		}
	}
	if at < 0 || root.Content[at+1].Kind != yaml.SequenceNode {
		return "", nil, false
	}
	list := root.Content[at+1]
	entries := make([]any, len(list.Content))
	for i, node := range list.Content {
		if err := node.Decode(&entries[i]); err != nil {
			return "", nil, false
		}
	}
	flagged := map[int]bool{}
	for _, finding := range result.Findings {
		if finding.Kind != groundingKindUnsupported || groundingFieldHead(finding.Field) != "ttps" {
			return "", nil, false
		}
		named := flaggedTTPEntries(entries, finding.BriefQuote)
		if len(named) == 0 {
			return "", nil, false
		}
		for _, i := range named {
			flagged[i] = true
		}
	}
	var removed []string
	var kept []*yaml.Node
	for i, node := range list.Content {
		if flagged[i] {
			removed = append(removed, ttpMapping(entries[i]))
			continue
		}
		kept = append(kept, node)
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

// removeKeptUnsupportedTTPs deletes from a repaired brief the technique
// mappings its repair kept although the check disputed them, when those are
// all the repair kept. The findings were made on the checked brief, so they
// have to single out their entries there: a sentence two entries shared names
// neither, also once the repair has dropped one of the two. The repaired
// brief then loses only mappings the check named. It reports false, and the
// caller treats the kept claims like any other, when a finding is not an
// unsupported mapping, names no entry of either brief, or would take a
// mapping from the repaired brief that it did not name in the checked one.
func removeKeptUnsupportedTTPs(checkedYAML, repairedYAML string, kept *GroundingResult) (string, []string, bool) {
	_, named, ok := removeUnsupportedTTPs(checkedYAML, kept)
	if !ok {
		return "", nil, false
	}
	trimmed, removed, ok := removeUnsupportedTTPs(repairedYAML, kept)
	if !ok || slices.ContainsFunc(removed, func(mapping string) bool { return !slices.Contains(named, mapping) }) {
		return "", nil, false
	}
	return trimmed, removed, true
}

// settleUnsupportedTTPs applies removeUnsupportedTTPs to the candidate a check
// just read and reports the removed mappings. The DoS severity decision is
// bound to the exact brief text; its inputs (title, summary, content, tags)
// are untouched, so it moves to the trimmed brief with its origin unchanged.
func (p *Pipeline) settleUnsupportedTTPs(state *processingCandidate, result *GroundingResult) ([]string, bool) {
	trimmed, mappings, ok := removeUnsupportedTTPs(state.BriefYAML, result)
	if !ok {
		return nil, false
	}
	checked := *state
	state.BriefYAML = trimmed
	p.recordDoSSeverityWitness(state, false, &checked, false)
	return mappings, true
}

// flaggedTTPEntries returns the ttps entries a quoted finding names, or none
// when the quote does not single them out. An entry is its mapping: entries
// that repeat one mapping are named together.
//
// ATT&CK identifiers in the quote decide first, among the quoted tactics when
// the quote names any. A quoted technique or subtechnique names the one
// mapping that carries it. One that several mappings carry names none of
// them: it is accepted only as the technique above a subtechnique that the
// quote names itself, because the checker quotes a whole entry with its
// technique next to its subtechnique, and that must not take the sibling
// under the same technique. When the list also maps that technique on its
// own, the quote reads as one entry or as two, so it names nothing. A quoted
// tactic on its own names the one mapping under it; next to techniques it has
// to be the tactic of a named mapping. An identifier no mapping carries
// names nothing.
//
// Without identifiers the finding is about the only entry, or about the one
// entry whose text holds the quote. A sentence two entries share names neither.
func flaggedTTPEntries(entries []any, quote string) []int {
	techniques := upperSet(attackTechniqueIDPattern.FindAllString(quote, -1))
	tactics := upperSet(attackTacticIDPattern.FindAllString(quote, -1))
	if len(techniques)+len(tactics) == 0 {
		return ttpEntriesHoldingQuote(entries, quote)
	}
	ids := make([]ttpIDs, len(entries))
	for i, entry := range entries {
		parts := strings.SplitN(ttpMapping(entry), "/", 3)
		ids[i] = ttpIDs{tactic: parts[0], technique: parts[1], subtechnique: parts[2]}
	}
	mappings := func(match func(ttpIDs) bool) []ttpIDs {
		var found []ttpIDs
		for _, id := range ids {
			if match(id) && !slices.Contains(found, id) {
				found = append(found, id)
			}
		}
		return found
	}
	var named []ttpIDs
	if len(techniques) == 0 {
		for tactic := range tactics {
			under := mappings(func(id ttpIDs) bool { return id.tactic == tactic })
			if len(under) != 1 {
				return nil
			}
			named = append(named, under[0])
		}
	} else {
		quotedTactic := func(id ttpIDs) bool { return len(tactics) == 0 || tactics[id.tactic] }
		var shared []string
		for technique := range techniques {
			carrying := mappings(func(id ttpIDs) bool { return quotedTactic(id) && id.carries(technique) })
			switch len(carrying) {
			case 0:
				return nil
			case 1:
				named = append(named, carrying[0])
			default:
				shared = append(shared, technique)
			}
		}
		for _, technique := range shared {
			aboveNamed := slices.ContainsFunc(named, func(id ttpIDs) bool { return id.carries(technique) && id.specific() != technique })
			onItsOwn := len(mappings(func(id ttpIDs) bool { return quotedTactic(id) && id.specific() == technique })) > 0
			if !aboveNamed || onItsOwn {
				return nil
			}
		}
		for tactic := range tactics {
			if !slices.ContainsFunc(named, func(id ttpIDs) bool { return id.tactic == tactic }) {
				return nil
			}
		}
	}
	var flagged []int
	for i, id := range ids {
		if slices.Contains(named, id) {
			flagged = append(flagged, i)
		}
	}
	return flagged
}

// ttpIDs are the ATT&CK identifiers of one ttps entry, upper case.
type ttpIDs struct{ tactic, technique, subtechnique string }

// specific is the identifier that tells an entry from its siblings.
func (id ttpIDs) specific() string {
	if id.subtechnique != "" {
		return id.subtechnique
	}
	return id.technique
}

func (id ttpIDs) carries(technique string) bool {
	return technique != "" && (id.technique == technique || id.subtechnique == technique)
}

// ttpEntriesHoldingQuote names entries for a quote without ATT&CK identifiers.
func ttpEntriesHoldingQuote(entries []any, quote string) []int {
	if len(entries) == 1 {
		return []int{0}
	}
	normalized := normalizeForQuote(quote)
	if len([]rune(normalized)) < minKeptClaimQuote {
		return nil
	}
	var holding []int
	for i, entry := range entries {
		if textValuesContain(entry, normalized) {
			holding = append(holding, i)
		}
	}
	if len(holding) != 1 {
		return nil
	}
	return holding
}

func upperSet(values []string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[strings.ToUpper(value)] = true
	}
	return set
}

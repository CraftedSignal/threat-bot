package pipeline

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/mitre"
	"gopkg.in/yaml.v3"
)

// Keep catalog identity distinct from article evidence. A valid identifier
// does not establish that the source documents the corresponding behavior.
func groundingAttackIdentityPrompt(brief string) string {
	var doc struct {
		TTPs []struct {
			Technique    string `yaml:"technique_id"`
			Subtechnique string `yaml:"subtechnique_id"`
		} `yaml:"ttps"`
	}
	if yaml.Unmarshal([]byte(brief), &doc) != nil {
		return ""
	}
	var ids []string
	for _, ttp := range doc.TTPs {
		for _, id := range []string{ttp.Technique, ttp.Subtechnique} {
			if mitre.ValidTechnique(id) && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		return ""
	}
	slices.Sort(ids)
	// Bound supplementary prompt size even for a malformed oversized brief.
	ids = ids[:min(len(ids), 32)]
	type tacticIdentity struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	type identity struct {
		ID      string           `json:"id"`
		Name    string           `json:"name"`
		Parent  string           `json:"parent_id,omitempty"`
		Tactics []tacticIdentity `json:"tactics,omitempty"`
	}
	identities := make([]identity, 0, len(ids))
	for _, id := range ids {
		entry := identity{ID: id, Name: mitre.TechniqueName(id)}
		if parent, _, subtechnique := strings.Cut(id, "."); subtechnique && mitre.ValidTechnique(parent) {
			entry.Parent = parent
		}
		for _, tacticID := range mitre.TechniqueTacticIDs(id) {
			entry.Tactics = append(entry.Tactics, tacticIdentity{ID: tacticID, Name: mitre.TacticName(tacticID)})
		}
		identities = append(identities, entry)
	}
	raw, err := json.Marshal(identities)
	if err != nil {
		return ""
	}
	return "\n\n## ATT&CK catalog identity reference\n" + string(raw) +
		"\nThis is identity metadata only, not behavioral evidence. It establishes identifier existence, canonical names, parent relationships and canonical technique-to-tactic relationships, not that any technique occurred. The source need not print ATT&CK identifiers or canonical names when it supports the mapped behavior. Do not reject a listed canonical tactic relationship solely because its identifier or name is absent from the source. Continue to reject mappings whose behavior is unsupported by the original source. A canonical tactic association does not establish an actor objective, observed outcome or impact; those claims still require source evidence. Never use these catalog entries as source quotes or material-omission evidence."
}

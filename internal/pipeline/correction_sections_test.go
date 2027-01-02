package pipeline

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A correction returns the whole brief. Failure cases: a section that nobody
// disputed is lost because the model left it out; a section, or an entry, that
// the check disputed comes back, also in other words or under another name of
// its field; so does a fact that stands for a disputed claim, such as the name of
// the actor.
func TestCorrectionKeepsUndisputedSections(t *testing.T) {
	const before = `title: Loader on Harbor servers
threat_actor: Silent Harbor
content: Silent Harbor ran a loader and sold the access to other groups.
tags: [loader, harbor]
iocs: [{type: domain, value: evil.example}]
ttps: [{technique_id: T1218.011, evidence: The attackers ran rundll32.}]
action_plan:
  owner_roles: [SOC]
  immediate_actions: [{action: Look for DLL files in ProgramData from the last 21 days.}]
  preventive_actions: [{action: Block evil.example.}, {action: Update Harbor to 2.4.}]
  hunt_leads: [{lead: Hunt for rundll32 with a path in ProgramData.}, {lead: Look for the groups that bought the access sold to other groups.}]
`
	const corrected = "title: Loader on Harbor servers\ncontent: The attackers ran a loader.\n"
	all := []string{"action_plan.hunt_leads", "action_plan.immediate_actions", "action_plan.owner_roles", "action_plan.preventive_actions", "iocs", "tags", "ttps"}
	without := func(names ...string) []string {
		return slices.DeleteFunc(slices.Clone(all), func(s string) bool { return slices.Contains(names, s) })
	}
	for name, tc := range map[string]struct {
		corrected, field, quote string
		restored                []string
		leads                   int
	}{
		"another part was disputed":  {corrected, "content", "sold the access to unknown persons", all, 2},
		"an entry repeats the claim": {corrected, "content", "sold to other groups", all, 1},
		"the section was disputed":   {corrected, "iocs[0].value", "evil.example", without("iocs"), 2},
		"the whole plan was":         {corrected, "action_plan", "", without("action_plan.hunt_leads", "action_plan.immediate_actions", "action_plan.owner_roles", "action_plan.preventive_actions"), 0},
		"one list of the plan was":   {corrected, "action_plan.hunt_leads[0].lead", "", without("action_plan.hunt_leads"), 0},
		"the list without its plan":  {corrected, "hunt_leads[0].lead", "", without("action_plan.hunt_leads"), 0},
		"an indicator of the claim":  {corrected, "summary", "The loader beacons to evil.example.", without("iocs"), 2},
		"one that the brief keeps":   {corrected + "summary: The loader comes from evil.example.\n", "content", "The loader beacons to evil.example.", all, 2},
		"a count is no name":         {corrected, "content", "It hit 21 hosts.", all, 2},
		"a name inside another word": {corrected, "content", "It steals Data.", all, 2},
		"the start of a sentence":    {corrected, "content", "It was seen. Look closer.", all, 2},
		"the model kept one list":    {corrected + "action_plan: {hunt_leads: [{lead: Hunt for rundll32.}]}\n", "content", "", without("action_plan.hunt_leads"), 1},
	} {
		t.Run(name, func(t *testing.T) {
			issue := tc.field + ": The source does not say so."
			finding := GroundingFinding{Kind: groundingKindUnsupported, Field: tc.field, BriefQuote: tc.quote, Issue: issue}
			got, restored := restoreUndisputedSections(before, tc.corrected, &GroundingResult{Issues: []string{issue}, Findings: []GroundingFinding{finding}})
			if !slices.Equal(restored, tc.restored) {
				t.Errorf("restored = %v, want %v", restored, tc.restored)
			}
			// A quote that the brief writes with escapes is in the list of quotes only.
			finding.BriefQuote = ""
			if same, _ := restoreUndisputedSections(before, tc.corrected, &GroundingResult{Issues: []string{issue}, Findings: []GroundingFinding{finding}, Quotes: []string{tc.quote}}); same != got {
				t.Errorf("with the quote beside the finding:\n%s", same)
			}
			var doc struct {
				ThreatActor string `yaml:"threat_actor"`
				Content     string
				ActionPlan  struct {
					HuntLeads []any `yaml:"hunt_leads"`
				} `yaml:"action_plan"`
			}
			if err := yaml.Unmarshal([]byte(got), &doc); err != nil {
				t.Fatal(err)
			}
			if tc.field == "summary" && strings.Contains(got, "evil.example") {
				t.Errorf("the indicator of the claim is back:\n%s", got)
			}
			if doc.ThreatActor != "" || !strings.HasPrefix(doc.Content, "The attackers") || len(doc.ActionPlan.HuntLeads) != tc.leads {
				t.Errorf("corrected brief:\n%s", got)
			}
		})
	}
}

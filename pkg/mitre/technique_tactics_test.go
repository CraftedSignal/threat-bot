package mitre

import (
	"slices"
	"testing"
)

func TestCanonicalTechniqueTacticRelationships(t *testing.T) {
	for id, want := range map[string][]string{
		"T1489":     {"TA0040"},
		"T1176.001": {"TA0003"},
		"T1059.003": {"TA0002"},
		"T1078":     {"TA0001", "TA0003", "TA0004", "TA0005"},
	} {
		if got := TechniqueTacticIDs(id); !slices.Equal(got, want) {
			t.Errorf("TechniqueTacticIDs(%q) = %v; want %v", id, got, want)
		}
	}
	for _, unknown := range []string{"", "T9999", "T1176.999", "t1489", "TA0040"} {
		if got := TechniqueTacticIDs(unknown); got != nil {
			t.Errorf("unknown technique %q returned relationships: %v", unknown, got)
		}
	}
}

func TestCanonicalRelationshipsOnlyCoverExistingCatalog(t *testing.T) {
	if len(techniqueTacticIDs) != len(Techniques) {
		t.Fatalf("relationship coverage differs from the existing catalog: %d != %d", len(techniqueTacticIDs), len(Techniques))
	}
	for id, tactics := range techniqueTacticIDs {
		if !ValidTechnique(id) || len(tactics) == 0 || !slices.IsSorted(tactics) {
			t.Errorf("invalid relationship row %q: %v", id, tactics)
		}
		for i, tactic := range tactics {
			if !ValidTactic(tactic) || (i > 0 && tactics[i-1] == tactic) {
				t.Errorf("invalid or duplicate tactic for %q: %v", id, tactics)
			}
		}
	}
}

func TestCanonicalRelationshipsCannotBeMutatedThroughLookup(t *testing.T) {
	first := TechniqueTacticIDs("T1489")
	first[0] = "TA9999"
	if got := TechniqueTacticIDs("T1489"); !slices.Equal(got, []string{"TA0040"}) {
		t.Fatalf("lookup exposed shared relationship data: %v", got)
	}
}

package mitre

import "slices"

// TechniqueTacticIDs returns a copy of the canonical tactic IDs associated with
// an existing catalog technique or subtechnique in the pinned MITRE STIX data.
// This relationship is taxonomy identity, not evidence that behavior occurred.
// Unknown identifiers return nil; the existing ID/name catalog is unchanged.
func TechniqueTacticIDs(id string) []string {
	if !ValidTechnique(id) {
		return nil
	}
	return slices.Clone(techniqueTacticIDs[id])
}

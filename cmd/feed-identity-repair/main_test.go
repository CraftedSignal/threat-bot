package main

import "testing"

func TestIsMonthlySegmentIncludesPhysicalParts(t *testing.T) {
	for _, path := range []string{"briefs/2026-12.json", "briefs/2026-12.part-000001.json"} {
		if !isMonthlySegment(path) {
			t.Errorf("valid physical monthly segment excluded: %s", path)
		}
	}
	for _, path := range []string{"briefs/2026.json", "briefs/2026-00.json", "briefs/2026-12.part-000000.json", "briefs/2026-12.part-1.json", "briefs/../2026-12.json"} {
		if isMonthlySegment(path) {
			t.Errorf("invalid monthly path accepted: %s", path)
		}
	}
}

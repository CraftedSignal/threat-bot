package feedsegment

import "testing"

func TestParse(t *testing.T) {
	for _, s := range []string{"briefs/2025.json", "briefs/2026-12.json", "briefs/2026-12.part-000001.json", "briefs/2026-12.part-999999.json"} {
		p, e := Parse(s)
		if e != nil || p.Key == "" {
			t.Fatalf("%s: %+v %v", s, p, e)
		}
	}
	for _, s := range []string{"briefs/0000.json", "briefs/2026-00.json", "briefs/2026-13.json", "briefs/2026-12.part-000000.json", "briefs/2026-12.part-1.json", "briefs/2026-12.part-0000001.json", "output/briefs/2026-12.json", "briefs/../2026-12.json", "briefs/2026-12.JSON"} {
		if _, e := Parse(s); e == nil {
			t.Fatalf("accepted %s", s)
		}
	}
}

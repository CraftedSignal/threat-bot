package scraper

import (
	"encoding/json"
	"testing"
	"time"
)

// A kept copy is too old when its replay would be lost at the cutoff: published
// before it, or skipped by the runner, which goes by the later of the
// publication and the update date.
func TestReadKeptItemTooOld(t *testing.T) {
	cutoff := time.Date(2099, 1, 10, 0, 0, 0, 0, time.UTC)
	before, after := cutoff.Add(-time.Hour), cutoff.Add(time.Hour)
	for name, tc := range map[string]struct {
		published, updated time.Time
		tooOld             bool
	}{
		"no date":                         {},
		"published after the cutoff":      {published: after},
		"published before the cutoff":     {published: before, tooOld: true},
		"published before, updated after": {published: before, updated: after, tooOld: true},
		"only updated, after the cutoff":  {updated: after},
		"only updated, before the cutoff": {updated: before, tooOld: true},
		"published after, updated before": {published: after, updated: before},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(RawItem{SourceID: "feed:x", PublishedAt: tc.published, UpdatedAt: tc.updated})
			if err != nil {
				t.Fatal(err)
			}
			_, tooOld, err := ReadKeptItem(string(raw), "feed:x", cutoff)
			if err != nil || tooOld != tc.tooOld {
				t.Fatalf("tooOld=%v err=%v, want %v", tooOld, err, tc.tooOld)
			}
		})
	}
}

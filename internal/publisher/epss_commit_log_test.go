package publisher

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// The incident reported completion before the Git ref rejected the release.
// Drive the real refresh and atomic publisher through the local Git HTTP API.
func TestEPSSCompletionLogWaitsForCommittedPublication(t *testing.T) {
	for _, tc := range []struct {
		name          string
		conflict      bool
		projectionErr bool
		unchanged     bool
		nested        bool
		abortOuter    bool
	}{
		{name: "committed"},
		{name: "commit-conflict", conflict: true},
		{name: "projection-error", projectionErr: true},
		{name: "unchanged", unchanged: true},
		{name: "nested-commit", nested: true},
		{name: "outer-abort", nested: true, abortOuter: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, p := newFakeFeedRepo(t)
			p.UseSegmented = true
			recent := time.Now().UTC().Add(-24 * time.Hour)
			brief := epssIncidentBrief("commit-log", recent.Format(time.RFC3339), "CVE-2026-1000")
			month := recent.Format("2006-01")
			repo.putSegment(t, month, brief)
			repo.putJSON(t, manifestPath, &SegmentManifest{Version: "v1", Segments: []SegmentEntry{{Path: segmentPath(month), BriefCount: 1}}})
			page, err := briefToMarkdown(brief)
			if err != nil {
				t.Fatal(err)
			}
			repo.files[publicMarkdownPath(brief)] = page
			if tc.conflict {
				repo.racePut[publicMarkdownPath(brief)] = []byte("concurrent editorial correction")
			}
			if tc.projectionErr {
				repo.failPut = publicMarkdownPath(brief)
			}
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			interceptPublicationAPI(t, repo, p, func(_ http.ResponseWriter, req *http.Request) bool {
				if req.Method == http.MethodPatch && strings.Contains(logs.String(), `"msg":"EPSS refresh complete"`) {
					t.Error("EPSS completion was logged before the branch update")
				}
				return false
			})
			score := "0.9,0.99"
			if tc.unchanged {
				score = "0.105,0.51"
			}
			cache := epssCacheServing(t, "cve,epss,percentile\nCVE-2026-1000,"+score+"\n")
			refresh := func() error {
				return p.RefreshEPSS(cache, scraper.NewKEVCatalog(), EPSSRefreshConfig{MinScoreDelta: 0.01}, logger)
			}
			if tc.nested {
				err = p.withAtomicPublication("test: outer EPSS publication", func() error {
					if err := refresh(); err != nil {
						return err
					}
					if strings.Contains(logs.String(), `"msg":"EPSS refresh complete"`) {
						t.Error("nested EPSS refresh claimed completion before its outer commit")
					}
					if tc.abortOuter {
						return errors.New("outer release refused")
					}
					return nil
				})
			} else {
				err = refresh()
			}
			wantError := tc.conflict || tc.projectionErr || tc.abortOuter
			if (err != nil) != wantError {
				t.Fatalf("refresh error = %v, want error %v", err, wantError)
			}
			wantCompletions := 1
			if wantError || tc.unchanged {
				wantCompletions = 0
			}
			if got := strings.Count(logs.String(), `"msg":"EPSS refresh complete"`); got != wantCompletions {
				t.Fatalf("completion logs = %d, want %d: %s", got, wantCompletions, logs.String())
			}
			if repo.refUpdates != wantCompletions {
				t.Fatalf("branch updates = %d, want %d", repo.refUpdates, wantCompletions)
			}
			if wantCompletions == 1 {
				if !strings.Contains(logs.String(), `"modified_segments":1`) || !strings.Contains(string(repo.files[publicMarkdownPath(brief)]), "epss: 0.9") {
					t.Fatal("committed risk update or segment-count diagnostic missing")
				}
			} else if !tc.conflict && !bytes.Equal(repo.files[publicMarkdownPath(brief)], page) {
				t.Fatal("uncommitted EPSS refresh changed the accepted public page")
			}
		})
	}
}

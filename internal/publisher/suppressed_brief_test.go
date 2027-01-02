package publisher

import (
	"io"
	"log/slog"
	"strings"
	"testing"
)

// The website leaves out a CVE brief that names no vendor and no product, or
// says that nothing is known yet. Such a brief passed the checks before
// publication, counted as published and appeared nowhere, without a word. The
// brief about CVE-2026-161269 (CVSS 9.8) had lost its vendor in a correction.
func TestBriefTheWebsiteLeavesOutFailsTheChecksBeforePublication(t *testing.T) {
	p := New("example/feed", "", func() string { return "" }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := p.ValidatePublication(notificationDraftYAML); err != nil {
		t.Fatalf("a complete brief was refused: %v", err)
	}
	for name, tc := range map[string]struct{ old, new, want string }{
		"no vendor or product": {
			"affected_vendors: [Acme]\naffected_products: [\"WidgetServer (>= 4.0.0, < 4.2.1)\"]\n",
			"affected_vendors: []\naffected_products: []\n",
			"names no affected vendor or product",
		},
		"no details": {
			"content: |\n",
			"content: |\n  Details are currently unavailable.\n\n",
			"says that the details are unavailable",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if strings.Count(notificationDraftYAML, tc.old) != 1 {
				t.Fatal("the sample brief has changed")
			}
			err := p.ValidatePublication(strings.Replace(notificationDraftYAML, tc.old, tc.new, 1))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

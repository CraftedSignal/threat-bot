package feedrenderer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPreparedCatalog checks a separately prepared complete native discovery.
// The optional after-discovery must come from the same clock/content and the
// generated exact permalink configuration, never from an edited old HTML tree.
func TestPreparedCatalog(t *testing.T) {
	input := os.Getenv("TEST_RENDERER_DISCOVERY")
	if input == "" {
		t.Skip("set TEST_RENDERER_DISCOVERY for complete-catalog validation")
	}
	read := func(name string) []DiscoveryPage {
		t.Helper()
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		pages, err := ReadDiscovery(f)
		if err != nil {
			t.Fatal(err)
		}
		return pages
	}
	var static []string
	err := filepath.WalkDir("../../site/static", func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		name, err := filepath.Rel("../../site/static", p)
		if err != nil {
			return err
		}
		static = append(static, filepath.ToSlash(name))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	pages := read(input)
	plan, err := PlanRoutes(pages, static)
	if err != nil {
		t.Fatal(err)
	}
	if after := os.Getenv("TEST_RENDERER_DISCOVERY_AFTER"); after != "" {
		if err := plan.Verify(read(after)); err != nil {
			t.Fatal(err)
		}
	}
	if out := os.Getenv("TEST_RENDERER_PLAN_DIR"); out != "" {
		if err := os.Mkdir(out, 0700); err != nil {
			t.Fatal(err)
		}
		b, err := plan.Config()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(out, "routes.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		b, err = json.MarshalIndent(plan.State, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(out, "routing-state.json"), append(b, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	unsafe := 0
	for _, p := range pages {
		for _, o := range p.Outputs {
			name, err := outputPath(o.URL, true)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(name, "\\") {
				unsafe++
			}
		}
	}
	t.Logf("verified native pages=%d unsafe_outputs=%d mapped_terms=%d permanent_native_owners=%d", len(pages), unsafe, len(plan.Mappings), len(plan.State.Owners))
}

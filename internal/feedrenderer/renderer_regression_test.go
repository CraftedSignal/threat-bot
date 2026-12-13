package feedrenderer

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRegressionHashTombstoneCannotBeReclaimed(t *testing.T) {
	old := termPage(`/cpes/p\x`, `/cpes/p%5Cx/`)
	first, err := PlanRoutes([]DiscoveryPage{old}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hashURL := first.State.Mappings[0].URL
	intruder := termPage(strings.TrimSuffix(hashURL, "/"), hashURL)
	if _, err := PlanRoutesWithState([]DiscoveryPage{intruder}, nil, first.State); err == nil {
		t.Errorf("withdrawn hash route %s accepted for unrelated native term %s", hashURL, intruder.Path)
	}
	if _, err := PlanRoutesWithState([]DiscoveryPage{termPage("/cpes/other", "/cpes/other/")}, []string{strings.TrimPrefix(hashURL, "/") + "index.html"}, first.State); err == nil {
		t.Errorf("withdrawn hash route accepted for static file")
	}
}

func TestRegressionOwnerTombstoneCannotBeReclaimedByStatic(t *testing.T) {
	a, b := termPage("/cpes/a:*", "/cpes/a/"), termPage("/cpes/a:*:*", "/cpes/a/")
	first, err := PlanRoutes([]DiscoveryPage{a, b}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PlanRoutesWithState([]DiscoveryPage{termPage("/cpes/other", "/cpes/other/")}, []string{"cpes/a/index.html"}, first.State); err == nil {
		t.Errorf("withdrawn owner bookmark accepted for static file")
	}
}

func TestRegressionHistoricalRawHTMLFenceContext(t *testing.T) {
	body := "<div>\n```\n<form>REVIEW_FORM</form>\n```\n</div>\n"
	data := []byte("---\ntitle: Accepted historic input\nslug: fixture\ndate: 2026-01-01\n---\n" + body)
	if err := briefSafety("content/briefs/fixture.md", data); err == nil {
		t.Fatal("raw HTML block hid an active form behind fence-looking text")
	}
	root := t.TempDir()
	writeNative(t, root, "hugo.toml", []byte("baseURL = 'https://example.test/'\n[markup.goldmark.renderer]\nunsafe = true\n"))
	writeNative(t, root, "content/briefs/fixture.md", data)
	writeNative(t, root, "layouts/_default/single.html", []byte("{{ .Content }}"))
	if os.Getenv("TEST_HUGO") == "" {
		t.Log("source boundary checked; native proof requires TEST_HUGO")
		return
	}
	cmd := exec.CommandContext(context.Background(), nativeHugo(t), "--source", root, "--clock", "2026-12-12T18:00:00Z")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("native render: %v %s", err, output)
	}
	b, err := os.ReadFile(filepath.Join(root, "public/briefs/fixture/index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "<form>") {
		t.Fatal("native fixture no longer proves raw HTML block semantics")
	}
}

func TestRegressionEveryHugoBriefSourceIsChecked(t *testing.T) {
	for _, name := range []string{"unchecked.markdown", "_index.md"} {
		t.Run(name, func(t *testing.T) {
			o := buildOptions(t)
			writeNative(t, o.ProjectDir, "content/briefs/"+name, []byte("---\ntitle: Unchecked input\nslug: unchecked\ndate: 2026-01-01\n---\n<form>REVIEW_FORM</form>\n"))
			count, err := checkBriefs(context.Background(), o.ProjectDir, nil, os.Stderr)
			if err == nil {
				t.Errorf("unchecked Hugo source %s passed checkBriefs with %d checked briefs", name, count)
			}
			writeNative(t, o.ProjectDir, "hugo.toml", []byte("baseURL = 'https://example.test/'\n[markup.goldmark.renderer]\nunsafe = true\n"))
			writeNative(t, o.ProjectDir, "layouts/_default/single.html", []byte("{{ .Content }}"))
			writeNative(t, o.ProjectDir, "layouts/_default/list.html", []byte("{{ .Content }}"))
			if os.Getenv("TEST_HUGO") == "" {
				t.Log("source boundary checked; native proof requires TEST_HUGO")
				return
			}
			cmd := exec.CommandContext(context.Background(), nativeHugo(t), "--source", o.ProjectDir, "--clock", "2026-12-12T18:00:00Z")
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("native source render: %v %s", err, output)
			}
			found := false
			err = filepath.WalkDir(filepath.Join(o.ProjectDir, "public"), func(path string, d os.DirEntry, e error) error {
				if e != nil {
					return e
				}
				if d.IsDir() || filepath.Ext(path) != ".html" {
					return nil
				}
				b, e := os.ReadFile(path)
				if e != nil {
					return e
				}
				if strings.Contains(string(b), "<form>") {
					found = true
					t.Logf("native Hugo emitted skipped source %s as %s", name, path)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if !found {
				t.Fatalf("source did not produce the suspected active HTML")
			}
		})
	}
}

func TestRegressionCopiedSymlinkStaysInIsolatedProject(t *testing.T) {
	o := buildOptions(t)
	target := strings.Repeat("../", 64) + strings.TrimPrefix(filepath.Join(o.ProjectDir, "hugo.toml"), "/")
	if err := os.Symlink(target, filepath.Join(o.ProjectDir, "link-to-local-config")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(o.WorkDir, 0700); err != nil {
		t.Fatal(err)
	}
	isolated := filepath.Join(o.WorkDir, "project")
	if _, err := copyProject(context.Background(), o.ProjectDir, isolated); err != nil {
		t.Logf("correctly rejected link: %v", err)
		return
	}
	resolved, err := filepath.EvalSymlinks(filepath.Join(isolated, "link-to-local-config"))
	if err != nil {
		t.Fatal(err)
	}
	if !within(isolated, resolved) {
		t.Errorf("copied accepted relative symlink resolves outside isolated project: %s", resolved)
	}
}

func TestRegressionTombstoneOwnerReappearsAndRejectsAncestorClaims(t *testing.T) {
	old := termPage(`/cpes/p\x`, `/cpes/p%5Cx/`)
	first, err := PlanRoutes([]DiscoveryPage{old}, nil)
	if err != nil {
		t.Fatal(err)
	}
	absent, err := PlanRoutesWithState([]DiscoveryPage{termPage("/cpes/other", "/cpes/other/")}, nil, first.State)
	if err != nil {
		t.Fatal(err)
	}
	back, err := PlanRoutesWithState([]DiscoveryPage{old}, nil, absent.State)
	if err != nil || len(back.Mappings) != 1 || back.Mappings[0] != first.Mappings[0] {
		t.Fatalf("exact recorded owner could not reappear: %+v %v", back.Mappings, err)
	}
	base := strings.TrimPrefix(strings.TrimSuffix(first.Mappings[0].URL, "/"), "/")
	for _, claim := range []string{base, base + "/index.html/child", base + "/feed.xml/child"} {
		if _, err := PlanRoutesWithState([]DiscoveryPage{termPage("/cpes/other", "/cpes/other/")}, []string{claim}, absent.State); err == nil {
			t.Fatalf("ancestor/descendant claim stole reserved output: %s", claim)
		}
	}
}

func TestRegressionLiteralHTMLCodeRemainsInert(t *testing.T) {
	for _, body := range []string{"```html\n<form>literal</form>\n```\n", "~~~~html\n<form>literal</form>\n~~~~\n", "    <form>literal</form>\n", "A literal `<form>` token.\n", "<div><strong>safe block</strong></div>\n"} {
		if err := briefSafety("content/briefs/example.md", []byte("---\ntitle: Examples\n---\n"+body)); err != nil {
			t.Fatalf("literal/safe example rejected: %q: %v", body, err)
		}
	}
}

func TestRegressionSectionSafetyAllowsOrdinaryMetadata(t *testing.T) {
	o := buildOptions(t)
	writeNative(t, o.ProjectDir, "content/briefs/_index.md", []byte("---\ntitle: Briefs\n---\nPublic briefs.\n"))
	if count, err := checkBriefs(context.Background(), o.ProjectDir, nil, os.Stderr); err != nil || count != 1 {
		t.Fatalf("section metadata treated as strict brief: %d %v", count, err)
	}
}

func TestRegressionCopiedDependencyLinkRemainsInternal(t *testing.T) {
	o := buildOptions(t)
	writeNative(t, o.ProjectDir, "node_modules/tool/index.js", []byte("prepared tool"))
	if err := os.MkdirAll(filepath.Join(o.ProjectDir, "node_modules/.bin"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../tool/index.js", filepath.Join(o.ProjectDir, "node_modules/.bin/tool")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(o.WorkDir, 0700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(o.WorkDir, "project")
	if _, err := copyProject(context.Background(), o.ProjectDir, dest); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dest, "node_modules/.bin/tool")
	resolved, err := filepath.EvalSymlinks(link)
	if err != nil || resolved != filepath.Join(dest, "node_modules/tool/index.js") {
		t.Fatalf("safe npm dependency link not isolated: %s %v", resolved, err)
	}
	if err := os.WriteFile(link, []byte("isolated mutation"), 0600); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(filepath.Join(o.ProjectDir, "node_modules/tool/index.js"))
	if err != nil || string(original) != "prepared tool" {
		t.Fatalf("write reached original prepared source: %s %v", original, err)
	}
}

func TestRegressionToolDoesNotRunWhenStageLogFails(t *testing.T) {
	err := runBuildToolOutput(context.Background(), closedStageWriter{}, io.Discard, t.TempDir(), nil, "blocked stage", "/nonexistent/must-not-execute")
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("stage logging error was discarded before tool launch: %v", err)
	}
}

type closedStageWriter struct{}

func (closedStageWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

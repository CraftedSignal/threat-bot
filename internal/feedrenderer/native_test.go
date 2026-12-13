package feedrenderer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func nativeHugo(t *testing.T) string {
	t.Helper()
	h := os.Getenv("TEST_HUGO")
	if h == "" {
		t.Skip("set TEST_HUGO to the verified patched Hugo executable")
	}
	if !filepath.IsAbs(h) {
		t.Fatal("TEST_HUGO must be an absolute verified executable path")
	}
	return h
}

func writeNative(t *testing.T, root, name string, b []byte) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func runNative(t *testing.T, hugo, root string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, hugo, append([]string{"--source", root, "--clock", "2026-12-12T18:00:00Z"}, args...)...)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Hugo: %v\n%s", err, b)
	}
}

func TestNativeTermLinksUseNativePermalinks(t *testing.T) {
	hugo := nativeHugo(t)
	root := t.TempDir()
	cpe := `cpe:2.3:a:v:p\(x\):*:[?]:{a,b}:*:*:*:*:*`
	product := `Tanstack\/Arktype-Adapter`
	paths := []string{"/cpes/" + cpe, "/products/tanstack\\/arktype-adapter"}
	var rules []permalinkRule
	wantURLs := []string{}
	for i, p := range paths {
		h := sha256.Sum256([]byte("taxonomy-url-v1\x00" + p))
		plural := []string{"cpes", "products"}[i]
		base := "/" + plural + "/term-" + hex.EncodeToString(h[:]) + "/"
		wantURLs = append(wantURLs, base)
		r := permalinkRule{Pattern: base}
		r.Target.Kind = "term"
		r.Target.Path = quoteGlob(p)
		rules = append(rules, r)
	}
	config := map[string]any{"baseURL": "https://feed.craftedsignal.io/", "taxonomies": map[string]string{"cpe": "cpes", "product": "products"}, "outputs": map[string]any{"home": []string{"HTML"}, "term": []string{"HTML", "RSS", "JSONFeed"}}, "outputFormats": map[string]any{"RSS": map[string]any{"baseName": "feed"}, "JSONFeed": map[string]any{"mediaType": "application/json", "baseName": "feed", "isPlainText": true}}, "permalinks": rules}
	b, _ := json.Marshal(config)
	writeNative(t, root, "hugo.json", b)
	front := map[string]any{"title": "A", "date": "2026-01-01", "cpes": []string{cpe, strings.ReplaceAll(cpe, "\\", "")}, "products": []string{product, "Tanstack/Arktype-Adapter", "München 50% & X"}}
	b, _ = json.Marshal(front)
	writeNative(t, root, "content/briefs/a.md", []byte("---\n"+string(b)+"\n---\nBODY_SENTINEL\n"))
	for _, name := range []string{"brief-cpes.html", "taxonomy-term-link.html"} {
		b, err := os.ReadFile(filepath.Join("../../site/layouts/partials", name))
		if err != nil {
			t.Fatal(err)
		}
		writeNative(t, root, "layouts/partials/"+name, b)
	}
	writeNative(t, root, "layouts/_default/single.html", []byte(`{{ range .Params.products }}{{ partial "taxonomy-term-link.html" (dict "taxonomy" "products" "term" . "label" .) }}{{ end }}{{ partial "taxonomy-term-link.html" (dict "taxonomy" "products" "term" "Not registered" "label" "Intentional label") }}{{ partial "brief-cpes.html" . }}`))
	writeNative(t, root, "layouts/_default/list.html", []byte(`{{ .Data.Term }}{{ range .Pages }}{{ .Path }}{{ end }}`))
	writeNative(t, root, "layouts/_default/list.jsonfeed.json", []byte(`{"term":{{ .Data.Term | default "" | jsonify }},"url":{{ .RelPermalink | jsonify }},"members":[{{ range $i,$p := .Pages }}{{ if $i }},{{ end }}{{ $p.Path | jsonify }}{{ end }}]}`))
	runNative(t, hugo, root)
	page, err := os.ReadFile(filepath.Join(root, "public/briefs/a/index.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, base := range wantURLs {
		if !strings.Contains(string(page), `href="`+base+`"`) {
			t.Errorf("native mapped link absent: %s\n%s", base, page)
		}
		for _, file := range []string{"index.html", "feed.xml", "feed.json"} {
			if _, err := os.Stat(filepath.Join(root, "public", strings.TrimPrefix(base, "/"), file)); err != nil {
				t.Errorf("native format missing: %s%s", base, file)
			}
		}
	}
	if strings.Contains(string(page), "%5C") || strings.Contains(string(page), "%5c") {
		t.Errorf("unservable escaped-backslash link retained: %s", page)
	}
	if !strings.Contains(string(page), ">Intentional label</span>") {
		t.Errorf("intentional non-taxonomy label changed: %s", page)
	}
	if !strings.Contains(string(page), `href="/products/tanstack/arktype-adapter/"`) {
		t.Error("previously valid product URL changed")
	}
	var cpeFeed struct {
		Term, URL string
		Members   []string
	}
	b, err = os.ReadFile(filepath.Join(root, "public", strings.TrimPrefix(wantURLs[0], "/"), "feed.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &cpeFeed); err != nil {
		t.Fatal(err)
	}
	if cpeFeed.Term != cpe || len(cpeFeed.Members) != 1 || cpeFeed.Members[0] != "/briefs/a" {
		t.Fatalf("term semantics/membership changed: %+v", cpeFeed)
	}
}

func TestNativeMissingExpectedCPEFails(t *testing.T) {
	hugo := nativeHugo(t)
	root := t.TempDir()
	writeNative(t, root, "hugo.json", []byte(`{"baseURL":"https://feed.craftedsignal.io/"}`))
	b, err := os.ReadFile("../../site/layouts/partials/brief-cpes.html")
	if err != nil {
		t.Fatal(err)
	}
	writeNative(t, root, "layouts/partials/brief-cpes.html", b)
	writeNative(t, root, "layouts/index.html", []byte(`{{ partial "brief-cpes.html" (dict "Params" (dict "cpes" (slice "missing"))) }}`))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, hugo, "--source", root)
	if b, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(b), "missing native CPE taxonomy page") {
		t.Fatalf("expected missing-native-CPE error, got %v: %s", err, b)
	}
}

func TestNativeDiscoveryPlansAndVerifiesCompleteSite(t *testing.T) {
	hugo := nativeHugo(t)
	root := t.TempDir()
	for _, name := range []string{"hugo.toml", "layouts/index.rendererdiscovery.jsonl"} {
		b, err := os.ReadFile(filepath.Join("../../site", name))
		if err != nil {
			t.Fatal(err)
		}
		writeNative(t, root, name, b)
	}
	front := map[string]any{"title": "A", "date": "2026-01-01", "cpes": []string{`cpe:2.3:a:v:p\(x\):*:*:*:*:*:*:*:*`}, "products": []string{`Tanstack\/Arktype-Adapter`, "Tanstack/Arktype-Adapter", "München 50% & X", "Alpha x", "Alpha (x)", "/api/datastorage/data", "Microsoft 365 Apps for Enterprise (< https://aka.ms/OfficeSecurityReleases)"}}
	b, _ := json.Marshal(front)
	writeNative(t, root, "content/briefs/a.md", []byte("---\n"+string(b)+"\n---\nBODY\n"))
	for _, name := range []string{"index.html", "_default/list.html", "_default/single.html"} {
		writeNative(t, root, "layouts/"+name, []byte(`{{ .Path }}`))
	}
	read := func(dir string) []DiscoveryPage {
		t.Helper()
		f, err := os.Open(filepath.Join(root, dir, "renderer-discovery.jsonl"))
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
	runNative(t, hugo, root, "--renderSegments", "render-discovery", "--destination", filepath.Join(root, "before"))
	before := read("before")
	plan, err := PlanRoutes(before, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Mappings) != 5 || len(plan.State.Owners) != 1 {
		t.Fatalf("expected2 unsafe terms,1 collision and2 exact URL corrections: %+v", plan)
	}
	b, err = plan.Config()
	if err != nil {
		t.Fatal(err)
	}
	writeNative(t, root, "routes.json", b)
	runNative(t, hugo, root, "--config", "hugo.toml,routes.json", "--renderSegments", "render-discovery", "--destination", filepath.Join(root, "after"))
	if err := plan.Verify(read("after")); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(filepath.Join(root, "after"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Name() != "renderer-discovery.jsonl" {
		t.Fatalf("discovery unexpectedly rendered public content: %+v", files)
	}
	writeNative(t, root, "layouts/_default/list.jsonfeed.json", []byte(`{"term":{{ .Data.Term | default "" | jsonify }}}`))
	runNative(t, hugo, root, "--config", "hugo.toml,routes.json", "--destination", filepath.Join(root, "public"))
	for _, base := range []string{"products/api/datastorage/data", "products/microsoft-365-apps-for-enterprise--https/aka.ms/officesecurityreleases"} {
		for _, name := range []string{"index.html", "feed.xml", "feed.json"} {
			if _, err := os.Stat(filepath.Join(root, "public", base, name)); err != nil {
				t.Errorf("corrected native output absent: %s/%s: %v", base, name, err)
			}
		}
	}
}

func TestNativeLegacySharpAndLiteralPercentRoutesKeepPhysicalFiles(t *testing.T) {
	hugo := nativeHugo(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"hugo.toml", "layouts/index.rendererdiscovery.jsonl", "layouts/_default/taxonomy.json", "layouts/index.buildinfojson.json", "layouts/index.buildinfohtml.html"} {
		b, err := os.ReadFile(filepath.Join("../../site", name))
		if err != nil {
			t.Fatal(err)
		}
		writeNative(t, root, name, b)
	}
	front := map[string]any{"title": "A", "date": "2026-01-01", "products": []string{"C# Driver", "C Driver"}, "cpes": []string{"cpe:2.3:a:v:p+more:*:*:*:*:*:*:*:*"}}
	b, _ := json.Marshal(front)
	writeNative(t, root, "content/briefs/a.md", []byte("---\n"+string(b)+"\n---\nBODY\n"))
	front = map[string]any{"title": "B", "date": "2026-01-02", "cpes": []string{"cpe:2.3:a:v:p%2Bmore:*:*:*:*:*:*:*:*"}}
	b, _ = json.Marshal(front)
	writeNative(t, root, "content/briefs/b.md", []byte("---\n"+string(b)+"\n---\nBODY B\n"))
	for _, name := range []string{"index.html", "_default/list.html", "_default/single.html"} {
		writeNative(t, root, "layouts/"+name, []byte(`{{ .Path }} {{ .RelPermalink }}`))
	}
	writeNative(t, root, "layouts/_default/list.jsonfeed.json", []byte(`{"term":{{ .Data.Term | default "" | jsonify }},"url":{{ .RelPermalink | jsonify }}}`))
	read := func(dir string) []DiscoveryPage {
		t.Helper()
		f, err := os.Open(filepath.Join(root, dir, "renderer-discovery.jsonl"))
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
	runNative(t, hugo, root, "--renderSegments", "render-discovery", "--destination", filepath.Join(root, "before"))
	before := read("before")
	plusPath := "/cpes/cpe:2.3:a:v:p+more:*:*:*:*:*:*:*:*"
	percentPath := "/cpes/cpe:2.3:a:v:p%2bmore:*:*:*:*:*:*:*:*"
	var plus, percent DiscoveryPage
	for _, p := range before {
		switch p.Path {
		case plusPath:
			plus = p
		case percentPath:
			percent = p
		}
	}
	if plus.Count != 1 || percent.Count != 1 || plus.MembersSHA256 == percent.MembersSHA256 {
		t.Fatalf("distinct native inputs must retain distinct membership: plus=%+v percent=%+v", plus, percent)
	}
	prior := RouteState{LegacyMappings: []RouteMapping{
		{Path: "/products/c#-driver", URL: "/products/c%23-driver/"},
		{Path: percentPath, URL: "/cpes/cpe2.3avp%252bmore/"},
		{Path: plusPath, URL: "/cpes/cpe2.3avp+more/"},
	}}
	plan, err := PlanRoutesWithState(before, nil, prior)
	if err != nil {
		t.Fatal(err)
	}
	b, err = plan.Config()
	if err != nil {
		t.Fatal(err)
	}
	writeNative(t, root, "routes.json", b)
	runNative(t, hugo, root, "--config", "hugo.toml,routes.json", "--destination", filepath.Join(root, "public"))
	after := read("public")
	if err := plan.Verify(after); err != nil {
		for _, p := range after {
			if p.Kind == "term" {
				t.Logf("actual %s: %+v", p.Path, p.Outputs)
			}
		}
		t.Fatal(err)
	}
	materialized, err := materializeLegacyOutputs(context.Background(), filepath.Join(root, "public"), plan.Relocations)
	if err != nil {
		t.Fatal(err)
	}
	if len(materialized) != 6 {
		t.Fatalf("expected three sharp and three literal-percent physical relocations: %+v", materialized)
	}
	if err := verifyNativeFiles(filepath.Join(root, "public"), after); err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{"products/c#-driver", "products/c-driver", "cpes/cpe2.3avp+more", "cpes/cpe2.3avp%2bmore"} {
		for _, name := range []string{"index.html", "feed.xml", "feed.json"} {
			if _, err := os.Stat(filepath.Join(root, "public", base, name)); err != nil {
				t.Fatalf("legacy native physical file missing: %s/%s: %v", base, name, err)
			}
		}
	}
}

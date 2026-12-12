package webpublication

import (
	"fmt"
	"mime"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/craftedsignal/threat-bot/internal/feedrenderer"
	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

var sourceRevision = regexp.MustCompile(`^[0-9a-f]{40}$`)

// validateCompleteReport checks the sealed evidence's complete structural
// contract. It never reruns renderer semantics or reconstructs an UNKNOWN build.
func validateCompleteReport(r feedrenderer.Report) error {
	if !sourceRevision.MatchString(r.Revision) || r.Pages < 1 || r.Pages > 500000 || r.Terms < 0 || r.Terms > r.Pages || r.NativeOutputs < r.Pages || r.NativeOutputs > 16*r.Pages || !feedrelease.ValidHash(r.DiscoverySHA256) || !feedrelease.ValidHash(r.MembershipSHA256) {
		return fmt.Errorf("invalid complete renderer counts, revision or discovery digests")
	}
	inputs := map[string]feedrenderer.File{}
	briefs := 0
	for _, f := range r.Inputs {
		if f.MediaType != "" {
			return fmt.Errorf("unexpected input MIME")
		}
		if f.LinkTarget != "" && (filepath.IsAbs(f.LinkTarget) || !feedrelease.ValidPath(path.Clean(path.Join(path.Dir(f.Path), f.LinkTarget))) || f.Size != int64(len(f.LinkTarget)) || f.SHA256 != hashBytes([]byte(f.LinkTarget))) {
			return fmt.Errorf("invalid input symlink evidence")
		}
		inputs[f.Path] = f
		if strings.HasPrefix(f.Path, "content/briefs/") && strings.HasSuffix(f.Path, ".md") && filepath.Base(f.Path) != "_index.md" && f.LinkTarget == "" {
			briefs++
		}
	}
	if len(r.Mappings) > r.Terms || r.NativeOutputs > len(r.Files) {
		return fmt.Errorf("renderer counts exceed their complete inventories")
	}
	if r.Briefs < 1 || r.Briefs != briefs {
		return fmt.Errorf("brief count differs from complete input inventory")
	}
	tools := []string{"hugo", "node", "python3", "pagefind"}
	if len(r.Tools) != len(tools) {
		return fmt.Errorf("incomplete renderer tools")
	}
	for i, f := range r.Tools {
		if f.Path != tools[i] || f.MediaType != "" || f.LinkTarget != "" || !feedrelease.ValidHash(f.SHA256) || f.Size <= 0 || f.Size > 1<<30 {
			return fmt.Errorf("invalid renderer tool evidence")
		}
	}
	if b := r.Baseline; b != nil {
		if !feedrelease.ValidHash(b.SHA256) || !sourceRevision.MatchString(b.Revision) || b.Files < 1 || b.Files > 500000 {
			return fmt.Errorf("invalid accepted baseline evidence")
		}
	}
	if l := r.LegacySource; l != nil {
		if r.Baseline == nil || !feedrelease.ValidHash(l.SHA256) || !feedrelease.ValidHash(l.InventorySHA256) || l.Revision != r.Baseline.Revision {
			return fmt.Errorf("invalid legacy source evidence")
		}
	}
	if len(r.Mappings) > 500000 || len(r.Relocations) > maxEntries || len(r.STIXInputs) > maxEntries {
		return fmt.Errorf("renderer report list cap")
	}
	files := map[string]feedrenderer.File{}
	for _, f := range r.Files {
		if _, _, e := mime.ParseMediaType(f.MediaType); e != nil {
			return fmt.Errorf("invalid output MIME")
		}
		files[f.Path] = f
	}
	allowed := map[string]string{}
	for _, m := range r.RouteState.Mappings {
		allowed[m.Path] = m.URL
	}
	for _, m := range r.RouteState.LegacyMappings {
		allowed[m.Path] = m.URL
	}
	for _, o := range r.RouteState.Owners {
		if allowed[o.Path] == "" {
			allowed[o.Path] = (&url.URL{Path: "/" + strings.TrimSuffix(o.BasePath, "index.html")}).EscapedPath()
		}
	}
	mappings := map[string]string{}
	previous := ""
	for _, m := range r.Mappings {
		if m.Path <= previous || !validTerm(m.Path) || !validMappingURL(m.Path, m.URL) || (allowed[m.Path] != "" && allowed[m.Path] != m.URL) {
			return fmt.Errorf("invalid active route mapping %q: term=%t URL=%t retained=%q candidate=%q", m.Path, validTerm(m.Path), validMappingURL(m.Path, m.URL), allowed[m.Path], m.URL)
		}
		if _, exists := files[mappingBase(m.URL)+"index.html"]; !exists {
			return fmt.Errorf("active mapping %q lacks final HTML", m.Path)
		}
		previous = m.Path
		mappings[m.Path] = m.URL
	}
	previous = ""
	for _, m := range r.Relocations {
		ending := map[string]string{"html": ".html", "rss": ".xml", "jsonfeed": ".json"}[m.Format]
		to, ok := files[m.To]
		if m.From <= previous || !validTerm(m.Page) || ending == "" || !feedrelease.ValidPath(m.From) || !feedrelease.ValidPath(m.To) || m.From == m.To || m.Size < 0 || m.Size > feedstore.MaxArtifact || !feedrelease.ValidHash(m.SHA256) || !ok || to.SHA256 != m.SHA256 || to.Size != m.Size || mappings[m.Page] == "" || (!strings.HasPrefix(m.To, mappingBase(mappings[m.Page])) || !strings.HasSuffix(m.To, ending)) {
			return fmt.Errorf("invalid physical relocation evidence")
		}
		if _, exists := files[m.From]; exists {
			return fmt.Errorf("relocated source remains in final output")
		}
		previous = m.From
	}
	seenSTIX := map[string]bool{}
	for _, s := range r.STIXInputs {
		f := s.File
		source, ok := inputs["static/"+f.Path]
		if !validFile(f, false) || f.MediaType != "" || f.LinkTarget != "" || seenSTIX[f.Path] || s.Reports < 0 || int64(s.Reports) > f.Size || !ok || source.SHA256 != f.SHA256 || source.Size != f.Size || source.LinkTarget != "" {
			return fmt.Errorf("invalid STIX input evidence")
		}
		p := "site/static/" + f.Path
		if p != "site/static/stix.json" && !release.MatchString(p) && !month.MatchString(p) {
			return fmt.Errorf("unclassified STIX input")
		}
		if s.Current && (!release.MatchString(p) || !strings.HasSuffix(p, "sha256-"+f.SHA256+".json")) {
			return fmt.Errorf("invalid current STIX release")
		}
		seenSTIX[f.Path] = true
	}
	for p := range inputs {
		if (p == "static/stix.json" || strings.HasPrefix(p, "static/stix/") && strings.HasSuffix(p, ".json") && p != "static/stix/index.json") && !seenSTIX[strings.TrimPrefix(p, "static/")] {
			return fmt.Errorf("missing complete STIX input evidence")
		}
	}
	return validateEnvironment(r)
}

func validTerm(p string) bool {
	parts := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2)
	if !strings.HasPrefix(p, "/") || len(parts) != 2 || parts[1] == "" || len(p) > 4096 || !utf8.ValidString(p) {
		return false
	}
	switch parts[0] {
	case "tags", "severities", "types", "actors", "vendors", "products", "cpes":
	default:
		return false
	}
	for _, r := range p {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}
func validMappingURL(p, value string) bool {
	u, e := url.ParseRequestURI(value)
	if e != nil || u.Host != "" || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "" || !strings.HasSuffix(value, "/") || len(value) > 8192 {
		return false
	}
	taxonomy := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2)[0]
	return strings.HasPrefix(value, "/"+taxonomy+"/") && (&url.URL{Path: u.Path}).EscapedPath() == value && feedrelease.ValidPath(strings.TrimPrefix(u.Path, "/")+"index.html")
}
func validateEnvironment(r feedrenderer.Report) error {
	clock, e := time.Parse(time.RFC3339Nano, r.Clock)
	if e != nil {
		return e
	}
	expected := map[string]string{"TZ": "UTC", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "CI": "true", "GITHUB_SHA": r.Revision, "SOURCE_DATE_EPOCH": strconv.FormatInt(clock.Unix(), 10), "HUGO_MODULE_PROXY": "off", "GOPROXY": "off", "GOSUMDB": "off", "GOTOOLCHAIN": "local", "GOWORK": "off", "npm_config_offline": "true", "PYTHONDONTWRITEBYTECODE": "1", "GOMAXPROCS": "2", "HUGO_NUMWORKERMULTIPLIER": "2", "RAYON_NUM_THREADS": "2"}
	paths := map[string]string{}
	seen := map[string]bool{}
	for _, v := range r.Environment {
		k, value, ok := strings.Cut(v, "=")
		if !ok || seen[k] || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("invalid build environment")
		}
		seen[k] = true
		if want, ok := expected[k]; ok {
			if want != value {
				return fmt.Errorf("unexpected offline build environment")
			}
			delete(expected, k)
			continue
		}
		switch k {
		case "PATH", "HOME", "TMPDIR", "SITE_OUTPUT", "HUGO_CACHEDIR":
			paths[k] = value
		default:
			return fmt.Errorf("unreported build environment key")
		}
	}
	if len(expected) != 0 || len(paths) != 5 {
		return fmt.Errorf("incomplete build environment")
	}
	for k, p := range paths {
		if k != "PATH" && (!filepath.IsAbs(p) || filepath.Clean(p) != p) {
			return fmt.Errorf("invalid owned build path")
		}
	}
	work := filepath.Dir(paths["HOME"])
	project := filepath.Dir(paths["SITE_OUTPUT"])
	if paths["HOME"] != filepath.Join(work, "home") || paths["TMPDIR"] != filepath.Join(work, "tmp") || paths["HUGO_CACHEDIR"] != filepath.Join(work, "cache") || filepath.Base(paths["SITE_OUTPUT"]) != "public" || paths["PATH"] != filepath.Join(work, "bin")+string(filepath.ListSeparator)+filepath.Join(project, "node_modules", ".bin") {
		return fmt.Errorf("inconsistent isolated build environment")
	}
	return nil
}

func mappingBase(value string) string {
	u, e := url.ParseRequestURI(value)
	if e != nil {
		return ""
	}
	return strings.TrimPrefix(u.Path, "/")
}

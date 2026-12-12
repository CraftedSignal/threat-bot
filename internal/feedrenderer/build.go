package feedrenderer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"github.com/craftedsignal/threat-bot/pkg/publicfeed"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	goldmarkhtml "github.com/yuin/goldmark/renderer/html"
	"golang.org/x/net/html"
	"gopkg.in/yaml.v3"
)

// Options names a reviewed project with its complete content, static inputs and
// already installed local npm dependencies. WorkDir and Destination must not
// exist. Build never installs dependencies or modifies ProjectDir.
type Options struct {
	ProjectDir, Destination, WorkDir                     string
	Hugo, Pagefind, Node, Python                         string
	Clock, Revision                                      string
	PreviousRouteState                                   RouteState
	BaselineManifest, BaselineSHA256, BaselineProjectDir string
	LegacyRoutesManifest, LegacyRoutesSHA256             string
}

type LegacyBinding struct {
	SHA256          string `json:"sha256"`
	Revision        string `json:"revision"`
	InventorySHA256 string `json:"inventory_sha256"`
}

type STIXInput struct {
	File
	Reports int  `json:"reports"`
	Current bool `json:"current_release,omitempty"`
}

type BaselineBinding struct {
	SHA256   string `json:"sha256"`
	Revision string `json:"revision"`
	Files    int    `json:"files"`
}

type acceptedBaseline struct {
	binding BaselineBinding
	files   map[string]File
	project string
}

// ReadRouteState rejects ambiguous or truncated serialized prior ownership.
// The caller remains responsible for obtaining it from a verified prior root.
func ReadRouteState(r io.Reader) (RouteState, error) {
	var state RouteState
	b, err := io.ReadAll(io.LimitReader(r, maxDiscoveryBytes+1))
	if err != nil || len(b) > maxDiscoveryBytes {
		return state, fmt.Errorf("unreadable or oversized route state")
	}
	unique := json.NewDecoder(bytes.NewReader(b))
	if err := uniqueJSON(unique, 0); err != nil {
		return state, err
	}
	if _, err := unique.Token(); err != io.EOF {
		return state, fmt.Errorf("trailing route state JSON")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil || (len(fields) != 2 && len(fields) != 3) || fields["mappings"] == nil || fields["owners"] == nil || bytes.Equal(fields["mappings"], []byte("null")) || bytes.Equal(fields["owners"], []byte("null")) {
		return state, fmt.Errorf("route state requires mappings and owners arrays")
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return state, err
	}
	if _, _, err := prepareRouting(nil, state); err != nil {
		return state, err
	}
	return state, nil
}

type File struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	MediaType  string `json:"media_type,omitempty"`
	LinkTarget string `json:"link_target,omitempty"`
}

// Report describes the exact offline build. It makes no statement about cloud
// lineage, runtime persistence, resource capacity or deployment readiness.
type Report struct {
	Schema           string               `json:"schema"`
	Clock            string               `json:"clock"`
	Revision         string               `json:"revision"`
	InputSHA256      string               `json:"input_sha256"`
	Inputs           []File               `json:"inputs"`
	Tools            []File               `json:"tools"`
	PreviousState    RouteState           `json:"previous_route_state"`
	RouteState       RouteState           `json:"route_state"`
	Mappings         []RouteMapping       `json:"mappings"`
	Pages            int                  `json:"pages"`
	Terms            int                  `json:"terms"`
	Briefs           int                  `json:"briefs"`
	NativeOutputs    int                  `json:"native_outputs"`
	DiscoverySHA256  string               `json:"discovery_sha256"`
	MembershipSHA256 string               `json:"membership_sha256"`
	Files            []File               `json:"files"`
	OutputBytes      int64                `json:"output_bytes"`
	Baseline         *BaselineBinding     `json:"accepted_baseline,omitempty"`
	Environment      []string             `json:"environment"`
	Relocations      []PhysicalRelocation `json:"physical_relocations,omitempty"`
	LegacySource     *LegacyBinding       `json:"legacy_source,omitempty"`
	STIXInputs       []STIXInput          `json:"stix_inputs,omitempty"`
}

// Build performs discovery, routing, genuine full Hugo rendering, same-build
// identity/membership verification, all local stages and contracts, and only
// then copies a validated tree to a newly owned Destination.
func Build(ctx context.Context, o Options, log io.Writer) (Report, error) {
	var report Report
	if log == nil {
		log = io.Discard
	}
	if err := ctx.Err(); err != nil {
		return report, err
	}
	clock, err := validateOptions(o)
	if err != nil {
		return report, err
	}
	baseline, err := loadBaseline(o)
	if err != nil {
		return report, err
	}
	legacySource, prior, err := loadLegacyRoutes(o, baseline)
	if err != nil {
		return report, err
	}
	o.PreviousRouteState = prior
	if err := os.Mkdir(o.WorkDir, 0700); err != nil {
		return report, fmt.Errorf("create owned work directory: %w", err)
	}
	project := filepath.Join(o.WorkDir, "project")
	inputs, err := copyProject(ctx, o.ProjectDir, project)
	if err != nil {
		return report, fmt.Errorf("prepare isolated project: %w", err)
	}
	if err := validateConfig(project); err != nil {
		return report, err
	}
	briefs, err := checkBriefs(ctx, project, baseline, log)
	if err != nil {
		return report, err
	}
	stixInputs, err := validatePreparedSTIX(ctx, project, inputs)
	if err != nil {
		return report, err
	}
	bin := filepath.Join(o.WorkDir, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		return report, err
	}
	var tools []File
	for _, tool := range []struct{ name, path string }{{"hugo", o.Hugo}, {"node", o.Node}, {"python3", o.Python}, {"pagefind", o.Pagefind}} {
		resolved, err := filepath.EvalSymlinks(tool.path)
		if err != nil {
			return report, err
		}
		if err := os.Symlink(resolved, filepath.Join(bin, tool.name)); err != nil {
			return report, err
		}
		entry, err := hashFile(ctx, resolved, tool.name, "")
		if err != nil {
			return report, err
		}
		tools = append(tools, entry)
	}
	for _, name := range []string{"tmp", "cache", "home"} {
		if err := os.Mkdir(filepath.Join(o.WorkDir, name), 0700); err != nil {
			return report, err
		}
	}
	public := filepath.Join(project, "public")
	env := []string{
		"PATH=" + bin + string(os.PathListSeparator) + filepath.Join(project, "node_modules", ".bin"),
		"HOME=" + filepath.Join(o.WorkDir, "home"), "TMPDIR=" + filepath.Join(o.WorkDir, "tmp"),
		"TZ=UTC", "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "CI=true", "GITHUB_SHA=" + o.Revision,
		"SITE_OUTPUT=" + public, "SOURCE_DATE_EPOCH=" + fmt.Sprint(clock.Unix()),
		"HUGO_CACHEDIR=" + filepath.Join(o.WorkDir, "cache"), "HUGO_MODULE_PROXY=off",
		"GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local", "GOWORK=off", "npm_config_offline=true",
		"PYTHONDONTWRITEBYTECODE=1",
		"GOMAXPROCS=2", "HUGO_NUMWORKERMULTIPLIER=2", "RAYON_NUM_THREADS=2",
	}
	run := func(stage, executable string, args ...string) error {
		return runBuildTool(ctx, log, project, env, stage, executable, args...)
	}
	// The isolation overlay forbids network resources and module/dependency
	// execution. Only prepared local Node and PostCSS executables are permitted.
	isolation := filepath.Join(o.WorkDir, "isolation.json")
	if err := os.WriteFile(isolation, []byte(`{"security":{"http":{"urls":["^$"],"methods":["^$"]},"exec":{"allow":["^postcss$","^node$"],"osEnv":["^(PATH|HOME|TMPDIR|TEMP|TMP|NODE_PATH|TZ|LANG|LC_ALL|CI|GITHUB_SHA|SOURCE_DATE_EPOCH)$"]}}}`), 0600); err != nil {
		return report, err
	}
	beforeDir := filepath.Join(o.WorkDir, "discovery")
	baseArgs := []string{"--source", project, "--clock", o.Clock, "--noBuildLock"}
	args := append(append([]string{}, baseArgs...), "--config", "hugo.toml,"+isolation, "--renderSegments", "render-discovery", "--destination", beforeDir)
	if err := validateResolvedConfig(ctx, log, project, env, o.Hugo, isolation); err != nil {
		return report, err
	}
	if err := run("native discovery", o.Hugo, args...); err != nil {
		return report, err
	}
	before, _, err := readBuildDiscovery(filepath.Join(beforeDir, "renderer-discovery.jsonl"))
	if err != nil {
		return report, fmt.Errorf("native discovery: %w", err)
	}
	static, err := staticFiles(project)
	if err != nil {
		return report, err
	}
	plan, err := PlanRoutesWithState(before, static, o.PreviousRouteState)
	if err != nil {
		return report, fmt.Errorf("plan native routes: %w", err)
	}
	config, err := plan.Config()
	if err != nil {
		return report, err
	}
	routes := filepath.Join(o.WorkDir, "routes.json")
	if err := os.WriteFile(routes, config, 0600); err != nil {
		return report, err
	}
	args = append(append([]string{}, baseArgs...), "--config", "hugo.toml,"+isolation+","+routes, "--destination", public, "--minify")
	if err := run("full Hugo render", o.Hugo, args...); err != nil {
		return report, err
	}
	// This metadata comes from the actual full render, not another discovery
	// invocation that could conceal format omissions or template-side effects.
	after, discoveryHash, err := readBuildDiscovery(filepath.Join(public, "renderer-discovery.jsonl"))
	if err != nil {
		return report, fmt.Errorf("full-build discovery: %w", err)
	}
	if err := plan.Verify(after); err != nil {
		return report, fmt.Errorf("verify full-build discovery: %w", err)
	}
	relocations, err := materializeLegacyOutputs(ctx, public, plan.Relocations)
	if err != nil {
		return report, err
	}
	if err := verifyNativeFiles(public, after); err != nil {
		return report, err
	}
	if err := os.Rename(filepath.Join(public, "renderer-discovery.jsonl"), filepath.Join(o.WorkDir, "full-build-discovery.jsonl")); err != nil {
		return report, err
	}
	if err := run("sitemap sharding", o.Python, "scripts/shard_sitemap.py", public); err != nil {
		return report, err
	}
	if err := run("current STIX staging", o.Node, "scripts/stage-current-stix-releases.mjs", public); err != nil {
		return report, err
	}
	if err := run("local Pagefind", o.Pagefind, "--site", public); err != nil {
		return report, err
	}
	tests, err := filepath.Glob(filepath.Join(project, "tests", "*.test.mjs"))
	if err != nil {
		return report, err
	}
	jsTests, err := filepath.Glob(filepath.Join(project, "assets", "js", "*.test.js"))
	if err != nil {
		return report, err
	}
	tests = append(tests, jsTests...)
	if len(tests) == 0 {
		return report, fmt.Errorf("site test gates are absent")
	}
	sort.Strings(tests)
	if err := run("Node site tests", o.Node, append([]string{"--test"}, tests...)...); err != nil {
		return report, err
	}
	if err := run("Python site tests", o.Python, "-m", "unittest", "scripts.test_shard_sitemap"); err != nil {
		return report, err
	}
	if err := run("detail contract", o.Node, "scripts/assert-detail-contract.mjs"); err != nil {
		return report, err
	}
	if err := run("public contract", o.Node, "scripts/assert-public-contract.mjs"); err != nil {
		return report, err
	}
	// Check again after all tools and gates: none may silently remove a native
	// format, introduce a link or leave an internal build artifact in the tree.
	if err := verifyNativeFiles(public, after); err != nil {
		return report, err
	}
	if err := verifySTIXOutputs(ctx, public, stixInputs); err != nil {
		return report, err
	}
	files, err := outputInventory(ctx, public)
	if err != nil {
		return report, err
	}
	report = Report{Schema: "feed-renderer-offline-v1", Clock: o.Clock, Revision: o.Revision, Inputs: inputs, Tools: tools, PreviousState: o.PreviousRouteState, RouteState: plan.State, Mappings: plan.Mappings, Pages: len(after), Briefs: briefs, Files: files, DiscoverySHA256: discoveryHash}
	report.Environment = append([]string{}, env...)
	report.Relocations = relocations
	report.LegacySource = legacySource
	report.STIXInputs = stixInputs
	if baseline != nil {
		report.Baseline = &baseline.binding
	}
	b, err := json.Marshal(inputs)
	if err != nil {
		return Report{}, err
	}
	report.InputSHA256 = digest(b)
	var members []DiscoveryPage
	for _, p := range after {
		report.NativeOutputs += len(p.Outputs)
		if p.Kind == "term" {
			report.Terms++
			p.Outputs = nil
			members = append(members, p)
		}
	}
	sort.Slice(members, func(i, j int) bool { return members[i].Path < members[j].Path })
	b, err = json.Marshal(members)
	if err != nil {
		return Report{}, err
	}
	report.MembershipSHA256 = digest(b)
	for _, f := range files {
		report.OutputBytes += f.Size
	}
	if err := publishOutput(ctx, public, o.Destination, files); err != nil {
		return Report{}, err
	}
	return report, nil
}

func validateOptions(o Options) (time.Time, error) {
	clock, err := time.Parse(time.RFC3339, o.Clock)
	if err != nil {
		return clock, fmt.Errorf("clock must be explicit RFC3339: %w", err)
	}
	if len(o.Revision) != 40 || strings.ToLower(o.Revision) != o.Revision {
		return clock, fmt.Errorf("revision must be full lowercase 40-hex")
	}
	if _, err := hex.DecodeString(o.Revision); err != nil {
		return clock, fmt.Errorf("revision must be full lowercase 40-hex")
	}
	for _, item := range []struct{ name, path string }{{"hugo", o.Hugo}, {"pagefind", o.Pagefind}, {"node", o.Node}, {"python", o.Python}} {
		if !filepath.IsAbs(item.path) {
			return clock, fmt.Errorf("%s must be an absolute executable path", item.name)
		}
		info, err := os.Stat(item.path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			return clock, fmt.Errorf("%s must name a local executable", item.name)
		}
	}
	paths := []struct{ name, path string }{{"project", o.ProjectDir}, {"destination", o.Destination}, {"work", o.WorkDir}}
	for _, p := range paths {
		if !filepath.IsAbs(p.path) || filepath.Clean(p.path) != p.path || p.path == string(filepath.Separator) {
			return clock, fmt.Errorf("%s must be a clean absolute directory", p.name)
		}
		if err := noSymlinkParents(p.path); err != nil {
			return clock, fmt.Errorf("%s: %w", p.name, err)
		}
	}
	for i, a := range paths {
		for _, b := range paths[i+1:] {
			if within(a.path, b.path) || within(b.path, a.path) {
				return clock, fmt.Errorf("project, destination and work directories must not overlap")
			}
		}
	}
	info, err := os.Stat(o.ProjectDir)
	if err != nil || !info.IsDir() {
		return clock, fmt.Errorf("project directory is absent")
	}
	for _, p := range paths[1:] {
		if _, err := os.Lstat(p.path); !os.IsNotExist(err) {
			return clock, fmt.Errorf("%s directory must not exist", p.name)
		}
		if parent, err := os.Stat(filepath.Dir(p.path)); err != nil || !parent.IsDir() {
			return clock, fmt.Errorf("%s parent must exist", p.name)
		}
	}
	return clock, nil
}

func within(root, name string) bool {
	return name == root || strings.HasPrefix(name, root+string(filepath.Separator))
}

// Existing filesystem components, including the final component, cannot be
// links. The caller must choose canonical paths (e.g. /private/tmp on macOS).
func noSymlinkParents(name string) error {
	for p := name; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink directory component %s", p)
		}
		if filepath.Dir(p) == p {
			return nil
		}
	}
}

func copyProject(ctx context.Context, source, destination string) ([]File, error) {
	if err := os.Mkdir(destination, 0700); err != nil {
		return nil, err
	}
	var inputs []File
	var links []struct{ path, expected string }
	err := filepath.WalkDir(source, func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(source, name)
		if err != nil || rel == "." {
			return err
		}
		top := strings.SplitN(filepath.ToSlash(rel), "/", 2)[0]
		switch top {
		case "public", "resources", "hugo_stats.json", ".hugo_build.lock", ".git", "config":
			return fmt.Errorf("prepared project contains unsupported/generated input %s", top)
		}
		to := filepath.Join(destination, rel)
		if d.IsDir() {
			return os.Mkdir(to, 0700)
		}
		if d.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(name)
			if err != nil {
				return err
			}
			resolved, err := filepath.EvalSymlinks(name)
			if err != nil || filepath.IsAbs(target) || !within(source, resolved) {
				return fmt.Errorf("prepared symlink escapes project: %s", rel)
			}
			// The same raw relative target must remain internal after copying;
			// resolving into the old source is not an isolated dependency.
			if !within(destination, filepath.Clean(filepath.Join(filepath.Dir(to), target))) {
				return fmt.Errorf("copied symlink escapes isolated project: %s", rel)
			}
			targetRel, err := filepath.Rel(source, resolved)
			if err != nil {
				return err
			}
			links = append(links, struct{ path, expected string }{to, filepath.Join(destination, targetRel)})
			if err := os.Symlink(target, to); err != nil {
				return err
			}
			inputs = append(inputs, File{Path: filepath.ToSlash(rel), SHA256: digest([]byte(target)), Size: int64(len(target)), LinkTarget: target})
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("non-regular prepared input: %s", rel)
		}
		entry, err := copyRegular(ctx, name, to, filepath.ToSlash(rel), "")
		if err != nil {
			return err
		}
		inputs = append(inputs, entry)
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Resolve only after the complete copy exists, including npm link chains.
	for _, link := range links {
		resolved, err := filepath.EvalSymlinks(link.path)
		if err != nil || !within(destination, resolved) || resolved != link.expected {
			return nil, fmt.Errorf("copied symlink target changed or escaped isolated project: %s", link.path)
		}
	}
	return inputs, nil
}

func validateConfig(project string) error {
	entries, err := os.ReadDir(project)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := strings.ToLower(e.Name())
		if (strings.HasPrefix(name, "hugo.") || strings.HasPrefix(name, "config.")) && name != "hugo.toml" {
			return fmt.Errorf("unsupported existing Hugo config %s", e.Name())
		}
	}
	b, err := os.ReadFile(filepath.Join(project, "hugo.toml"))
	if err != nil {
		return fmt.Errorf("prepared hugo.toml: %w", err)
	}
	// Conservative identifier rejection also handles quoted/dotted TOML keys.
	// No existing permalink/module configuration is silently merged or replaced.
	if regexp.MustCompile(`(?i)\bpermalinks\b`).Match(b) {
		return fmt.Errorf("unsupported existing permalink configuration")
	}
	if regexp.MustCompile(`(?im)^\s*(?:\[|["']?)module\b`).Match(b) {
		return fmt.Errorf("hugo module configuration is unsupported; prepare all dependencies locally")
	}
	return nil
}

// Accepted baseline hashes are trust inputs. The caller must obtain the
// expected manifest digest from reviewed bootstrap configuration or a verified
// previous web/feed root, never by hashing the current candidate tree.
func loadBaseline(o Options) (*acceptedBaseline, error) {
	if o.BaselineManifest == "" && o.BaselineSHA256 == "" && o.BaselineProjectDir == "" {
		return nil, nil
	}
	if !filepath.IsAbs(o.BaselineManifest) || !feedrelease.ValidHash(o.BaselineSHA256) || !filepath.IsAbs(o.BaselineProjectDir) {
		return nil, fmt.Errorf("accepted baseline requires absolute manifest/previous project paths and expected SHA-256")
	}
	if err := noSymlinkParents(o.BaselineManifest); err != nil {
		return nil, fmt.Errorf("accepted baseline: %w", err)
	}
	if err := noSymlinkParents(o.BaselineProjectDir); err != nil {
		return nil, fmt.Errorf("accepted baseline: %w", err)
	}
	f, err := os.Open(o.BaselineManifest)
	if err != nil {
		return nil, fmt.Errorf("accepted baseline: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxDiscoveryBytes+1))
	if err != nil || len(b) > maxDiscoveryBytes {
		return nil, fmt.Errorf("accepted baseline unreadable or oversized")
	}
	if digest(b) != o.BaselineSHA256 {
		return nil, fmt.Errorf("accepted baseline manifest SHA-256 mismatch")
	}
	unique := json.NewDecoder(bytes.NewReader(b))
	if err := uniqueJSON(unique, 0); err != nil {
		return nil, fmt.Errorf("accepted baseline: %w", err)
	}
	if _, err := unique.Token(); err != io.EOF {
		return nil, fmt.Errorf("accepted baseline trailing JSON")
	}
	var manifest struct {
		Schema   string `json:"schema"`
		Revision string `json:"revision"`
		Files    []File `json:"files"`
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("accepted baseline: %w", err)
	}
	if manifest.Schema != "feed-renderer-accepted-baseline-v1" || len(manifest.Revision) != 40 || strings.ToLower(manifest.Revision) != manifest.Revision {
		return nil, fmt.Errorf("invalid accepted baseline identity")
	}
	if _, err := hex.DecodeString(manifest.Revision); err != nil {
		return nil, fmt.Errorf("invalid accepted baseline revision")
	}
	if len(manifest.Files) == 0 || len(manifest.Files) > maxDiscoveryPages {
		return nil, fmt.Errorf("accepted baseline file count")
	}
	baseline := &acceptedBaseline{binding: BaselineBinding{SHA256: o.BaselineSHA256, Revision: manifest.Revision, Files: len(manifest.Files)}, files: map[string]File{}, project: o.BaselineProjectDir}
	previous := ""
	for _, entry := range manifest.Files {
		if !feedrelease.ValidPath(entry.Path) || !strings.HasPrefix(entry.Path, "content/briefs/") || filepath.Ext(entry.Path) != ".md" || filepath.Base(entry.Path) == "_index.md" || entry.Path <= previous || !feedrelease.ValidHash(entry.SHA256) || entry.Size < 0 || entry.Size > feedstore.MaxArtifact || entry.MediaType != "" || entry.LinkTarget != "" {
			return nil, fmt.Errorf("invalid accepted baseline entry %s", entry.Path)
		}
		baseline.files[entry.Path] = entry
		previous = entry.Path
	}
	return baseline, nil
}

func loadLegacyRoutes(o Options, baseline *acceptedBaseline) (*LegacyBinding, RouteState, error) {
	state := o.PreviousRouteState
	if o.LegacyRoutesManifest == "" && o.LegacyRoutesSHA256 == "" {
		return nil, state, nil
	}
	if baseline == nil || !filepath.IsAbs(o.LegacyRoutesManifest) || !feedrelease.ValidHash(o.LegacyRoutesSHA256) {
		return nil, state, fmt.Errorf("legacy bootstrap requires accepted baseline, absolute manifest and trusted expected SHA-256")
	}
	if err := noSymlinkParents(o.LegacyRoutesManifest); err != nil {
		return nil, state, err
	}
	f, err := os.Open(o.LegacyRoutesManifest)
	if err != nil {
		return nil, state, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxDiscoveryBytes+1))
	if err != nil || len(b) > maxDiscoveryBytes || digest(b) != o.LegacyRoutesSHA256 {
		return nil, state, fmt.Errorf("legacy manifest SHA-256 mismatch or unreadable/oversized input")
	}
	unique := json.NewDecoder(bytes.NewReader(b))
	if err := uniqueJSON(unique, 0); err != nil {
		return nil, state, err
	}
	if _, err := unique.Token(); err != io.EOF {
		return nil, state, fmt.Errorf("trailing legacy manifest data")
	}
	var manifest struct {
		Schema          string         `json:"schema"`
		Revision        string         `json:"revision"`
		InventorySHA256 string         `json:"inventory_sha256"`
		Routes          []RouteMapping `json:"routes"`
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return nil, state, fmt.Errorf("legacy manifest: %w", err)
	}
	if manifest.Schema != "feed-renderer-legacy-routes-v1" || manifest.Revision != baseline.binding.Revision || !feedrelease.ValidHash(manifest.InventorySHA256) || len(manifest.Routes) == 0 || len(manifest.Routes) > maxDiscoveryPages {
		return nil, state, fmt.Errorf("legacy manifest source identity/count does not bind accepted baseline")
	}
	if _, _, err := prepareRouting(nil, state); err != nil {
		return nil, state, fmt.Errorf("legacy prior state: %w", err)
	}
	mappings := map[string]RouteMapping{}
	for _, m := range state.LegacyMappings {
		mappings[m.Path] = m
	}
	seen := map[string]bool{}
	for _, m := range manifest.Routes {
		if _, err := legacyBase(m); err != nil || seen[m.Path] {
			return nil, state, fmt.Errorf("invalid/duplicate legacy manifest route")
		}
		seen[m.Path] = true
		if old, ok := mappings[m.Path]; ok && old.URL != m.URL {
			return nil, state, fmt.Errorf("legacy bootstrap conflicts with verified prior state")
		}
		mappings[m.Path] = m
	}
	state.LegacyMappings = []RouteMapping{}
	for _, m := range mappings {
		state.LegacyMappings = append(state.LegacyMappings, m)
	}
	sort.Slice(state.LegacyMappings, func(i, j int) bool { return state.LegacyMappings[i].Path < state.LegacyMappings[j].Path })
	if _, _, err := prepareRouting(nil, state); err != nil {
		return nil, state, fmt.Errorf("legacy bootstrap conflicts with prior routing state: %w", err)
	}
	return &LegacyBinding{SHA256: o.LegacyRoutesSHA256, Revision: manifest.Revision, InventorySHA256: manifest.InventorySHA256}, state, nil
}

func checkBriefs(ctx context.Context, project string, baseline *acceptedBaseline, log io.Writer) (int, error) {
	count, failures := 0, 0
	firstIssue := ""
	seen := map[string]bool{}
	record := func(path, code, field, message string) {
		failures++
		if firstIssue == "" {
			firstIssue = path + ": " + code + ": " + message
		}
		_, _ = fmt.Fprintf(log, "%s: %s %s: %s\n", path, code, field, message)
	}
	err := filepath.WalkDir(filepath.Join(project, "content", "briefs"), func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		// This contract admits public Markdown brief sources only. A different
		// Hugo source extension must never avoid the strict brief checks.
		if filepath.Ext(name) != ".md" {
			return fmt.Errorf("unsupported brief source format: %s", name)
		}

		if !d.Type().IsRegular() {
			return fmt.Errorf("non-regular brief source: %s", name)
		}
		rel, err := filepath.Rel(project, name)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > feedstore.MaxArtifact {
			return fmt.Errorf("oversized brief source: %s", rel)
		}
		b, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		section := filepath.Base(name) == "_index.md"
		if !section {
			seen[rel] = true
			count++
		}
		if err := briefSafety(rel, b); err != nil {
			record(rel, "brief.safety", "body/frontmatter", err.Error())
			return nil
		}
		// Section metadata is distinct from a brief identity, but its body and
		// front matter receive the same path/UTF-8/active-HTML safety checks.
		if section {
			return nil
		}
		var old File
		exists := false
		if baseline != nil {
			old, exists = baseline.files[rel]
		}
		if exists && old.Size == int64(len(b)) && old.SHA256 == digest(b) {
			return nil
		}
		// New/changed inputs obey the current strict publication contract, including
		// quality, source, scoring metadata, revisions and canonical ATT&CK names.
		for _, issue := range publicfeed.CheckBrief(rel, b) {
			if issue.Severity == publicfeed.SeverityError {
				record(issue.Path, issue.Code, issue.Field, issue.Message)
			}
		}
		if exists {
			previousName := filepath.Join(baseline.project, filepath.FromSlash(rel))
			if err := noSymlinkParents(previousName); err != nil {
				return fmt.Errorf("accepted baseline previous bytes: %w", err)
			}
			f, err := os.Open(previousName)
			if err != nil {
				return fmt.Errorf("accepted baseline previous bytes: %w", err)
			}
			previous, readErr := io.ReadAll(io.LimitReader(f, old.Size+1))
			closeErr := f.Close()
			if readErr != nil || closeErr != nil || int64(len(previous)) != old.Size || digest(previous) != old.SHA256 {
				return fmt.Errorf("accepted baseline previous bytes mismatch: %s", rel)
			}
			for _, issue := range publicfeed.CheckBriefAppendOnly(rel, previous, b) {
				if issue.Severity == publicfeed.SeverityError {
					record(issue.Path, issue.Code, issue.Field, issue.Message)
				}
			}
		}
		return nil
	})
	if err != nil {
		return count, fmt.Errorf("brief source contract: %w", err)
	}
	if baseline != nil {
		for name := range baseline.files {
			if !seen[name] {
				return count, fmt.Errorf("accepted baseline history is missing: %s", name)
			}
		}
	}
	if failures > 0 {
		return count, fmt.Errorf("brief source contract: %d errors; first: %s (see log)", failures, firstIssue)
	}
	if count == 0 {
		return count, fmt.Errorf("brief source contract: no briefs")
	}
	return count, nil
}

// Safety checks apply even to byte-identical accepted historical inputs. This
// does not reinterpret their previously accepted quality/identity metadata.
func briefSafety(path string, data []byte) error {
	if !feedrelease.ValidPath(path) {
		return fmt.Errorf("unsafe brief path")
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return fmt.Errorf("brief must be valid UTF-8 without NUL")
	}
	normalized := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	if !bytes.HasPrefix(normalized, []byte("---\n")) {
		return fmt.Errorf("brief.frontmatter: missing YAML front matter")
	}
	end := bytes.Index(normalized[4:], []byte("\n---\n"))
	if end < 0 {
		return fmt.Errorf("brief.frontmatter: missing YAML front matter delimiter")
	}
	end += 4
	var front map[string]any
	if err := yaml.Unmarshal(normalized[4:end], &front); err != nil || len(front) == 0 {
		return fmt.Errorf("brief.frontmatter: invalid YAML object: %v", err)
	}
	// Use the same Goldmark version as the pinned Hugo. Rendering an isolated
	// fragment preserves real HTML-block/code-fence context and escaped literal
	// examples, unlike removing fence-looking or inline-code text heuristically.
	var rendered bytes.Buffer
	markdown := goldmark.New(goldmark.WithExtensions(extension.GFM, extension.DefinitionList, extension.Footnote), goldmark.WithRendererOptions(goldmarkhtml.WithUnsafe()))
	if err := markdown.Convert(normalized[end+5:], &rendered); err != nil {
		return fmt.Errorf("brief.active_html: Markdown fragment: %w", err)
	}
	tokenizer := html.NewTokenizer(bytes.NewReader(rendered.Bytes()))
	for {
		switch tokenizer.Next() {
		case html.ErrorToken:
			if err := tokenizer.Err(); err != io.EOF {
				return fmt.Errorf("brief.active_html: malformed HTML: %w", err)
			}
			return nil
		case html.StartTagToken, html.SelfClosingTagToken:
			token := tokenizer.Token()
			switch strings.ToLower(token.Data) {
			case "script", "iframe", "object", "embed", "form", "meta", "base", "link":
				return fmt.Errorf("brief.active_html: active raw HTML is not allowed")
			}
			for _, attr := range token.Attr {
				if strings.HasPrefix(strings.ToLower(attr.Key), "on") && len(attr.Key) > 2 {
					return fmt.Errorf("brief.active_html: event handler attributes are not allowed")
				}
			}
		}
	}
}

// A prepared project contains materialized public bytes, never storage-pointer
// placeholders. The index checksum/size/report count binds each current release.
func validatePreparedSTIX(ctx context.Context, project string, inputs []File) ([]STIXInput, error) {
	var artifacts []STIXInput
	byPath := map[string]int{}
	hasSTIX := false
	for _, entry := range inputs {
		if !strings.HasPrefix(entry.Path, "static/") || filepath.Ext(entry.Path) != ".json" {
			continue
		}
		rel := strings.TrimPrefix(entry.Path, "static/")
		isSTIX := rel == "stix.json" || strings.HasPrefix(rel, "stix/")
		if isSTIX {
			hasSTIX = true
		}
		if rel == "stix/index.json" {
			continue
		}
		if !isSTIX && entry.Size > 64<<10 {
			continue
		}
		if entry.Size > feedstore.MaxArtifact {
			return nil, fmt.Errorf("STIX/public JSON exceeds artifact size limit: %s", rel)
		}
		f, err := os.Open(filepath.Join(project, filepath.FromSlash(entry.Path)))
		if err != nil {
			return nil, err
		}
		var bundle struct {
			Type    string `json:"type"`
			Objects []struct {
				Type        string `json:"type"`
				ID          string `json:"id"`
				SpecVersion string `json:"spec_version"`
			} `json:"objects"`
		}
		decoder := json.NewDecoder(contextReader{ctx, io.LimitReader(f, feedstore.MaxArtifact+1)})
		decodeErr := decoder.Decode(&bundle)
		trailing := decoder.Decode(new(any))
		closeErr := f.Close()
		if decodeErr == nil && bundle.Type == publicfeed.FeedObjectType {
			return nil, fmt.Errorf("unresolved public feed-object reference: %s; prepare verified object bytes before rendering", rel)
		}
		if !isSTIX {
			continue
		}
		if decodeErr != nil || closeErr != nil || trailing != io.EOF || bundle.Type != "bundle" {
			return nil, fmt.Errorf("STIX input is not a complete materialized bundle: %s", rel)
		}
		reports := 0
		for _, object := range bundle.Objects {
			if object.Type == "" || !strings.HasPrefix(object.ID, object.Type+"--") || (object.SpecVersion != "" && object.SpecVersion != "2.1") {
				return nil, fmt.Errorf("STIX input contains invalid object identity/version: %s", rel)
			}
			if object.Type == "report" {
				reports++
			}
		}
		entry.Path = rel
		byPath[rel] = len(artifacts)
		artifacts = append(artifacts, STIXInput{File: entry, Reports: reports})
	}
	if !hasSTIX {
		return nil, nil
	}
	var index struct {
		Version     string          `json:"version"`
		SpecVersion string          `json:"spec_version"`
		Rolling     stixReference   `json:"rolling"`
		Months      []stixReference `json:"months"`
	}
	name := filepath.Join(project, "static", "stix", "index.json")
	b, err := os.ReadFile(name)
	if err != nil || len(b) > feedstore.MaxMetadata {
		return nil, fmt.Errorf("STIX index missing or oversized")
	}
	if err := json.Unmarshal(b, &index); err != nil || index.Version != "2.0" || index.SpecVersion != "2.1" {
		return nil, fmt.Errorf("invalid STIX index")
	}
	refs := append([]stixReference{index.Rolling}, index.Months...)
	seen := map[string]bool{}
	for i, ref := range refs {
		rel := strings.TrimPrefix(ref.Path, "/")
		match := regexp.MustCompile(`^(?:[0-9]{4}-[0-9]{2}-)?sha256-([0-9a-f]{64})\.json$`).FindStringSubmatch(filepath.Base(rel))
		if !strings.HasPrefix(ref.Path, "/stix/releases/") || !feedrelease.ValidPath(rel) || len(match) != 2 || ref.Checksum != "sha256:"+match[1] || ref.Size == nil || *ref.Size < 0 || *ref.Size > feedstore.MaxArtifact || ref.Count == nil || *ref.Count < 0 || seen[rel] {
			return nil, fmt.Errorf("invalid STIX release reference: %s", ref.Path)
		}
		seen[rel] = true
		number, ok := byPath[rel]
		if !ok {
			return nil, fmt.Errorf("STIX release missing: %s", rel)
		}
		artifact := artifacts[number]
		if artifact.SHA256 != match[1] || artifact.Size != *ref.Size || artifact.Reports != *ref.Count {
			return nil, fmt.Errorf("STIX release hash/size/report count mismatch: %s", rel)
		}
		artifacts[number].Current = true
		alias := "stix.json"
		if i > 0 {
			if !regexp.MustCompile(`^[0-9]{4}-(0[1-9]|1[0-2])$`).MatchString(ref.Month) {
				return nil, fmt.Errorf("invalid STIX month")
			}
			alias = "stix/" + ref.Month + ".json"
		}
		aliasNumber, ok := byPath[alias]
		if !ok || artifacts[aliasNumber].SHA256 != artifact.SHA256 || artifacts[aliasNumber].Size != artifact.Size || artifacts[aliasNumber].Reports != artifact.Reports {
			return nil, fmt.Errorf("STIX alias differs from release: %s", alias)
		}
	}
	return artifacts, nil
}

type stixReference struct {
	Path     string `json:"path"`
	Checksum string `json:"checksum"`
	Size     *int64 `json:"size_bytes"`
	Count    *int   `json:"report_count"`
	Month    string `json:"month"`
}

func verifySTIXOutputs(ctx context.Context, public string, inputs []STIXInput) error {
	for _, artifact := range inputs {
		name := filepath.Join(public, filepath.FromSlash(artifact.Path))
		info, err := os.Lstat(name)
		if os.IsNotExist(err) && strings.HasPrefix(artifact.Path, "stix/releases/") && !artifact.Current {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("STIX public output absent or unsafe: %s", artifact.Path)
		}
		entry, err := hashFile(ctx, name, artifact.Path, "")
		if err != nil {
			return err
		}
		if entry.SHA256 != artifact.SHA256 || entry.Size != artifact.Size {
			return fmt.Errorf("STIX public bytes changed during render: %s", artifact.Path)
		}
	}
	return nil
}

func runBuildTool(ctx context.Context, log io.Writer, cwd string, env []string, stage, executable string, args ...string) error {
	return runBuildToolOutput(ctx, log, log, cwd, env, stage, executable, args...)
}

func runBuildToolOutput(ctx context.Context, log, output io.Writer, cwd string, env []string, stage, executable string, args ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(log, "stage: %s\n", stage); err != nil {
		return fmt.Errorf("stage diagnostic: %w", err)
	}
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = cwd, env, output, log
	// Kill the process group, including Hugo children launched by Node gates.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s: %w", stage, ctx.Err())
		}
		return fmt.Errorf("%s: %w", stage, err)
	}
	return nil
}

// Resolve configuration with the actual tool, so TOML quoting/escapes cannot
// bypass checks or silently replace an existing native permalink policy.
func validateResolvedConfig(ctx context.Context, log io.Writer, project string, env []string, hugo, isolation string) error {
	var output boundedBuffer
	if err := runBuildToolOutput(ctx, log, &output, project, env, "native discovery configuration", hugo, "config", "--source", project, "--config", "hugo.toml,"+isolation, "--format", "json"); err != nil {
		return err
	}
	var config map[string]any
	if err := json.Unmarshal(output.b, &config); err != nil {
		return fmt.Errorf("resolved Hugo configuration: %w", err)
	}
	var checkPermalinks func(any) error
	checkPermalinks = func(value any) error {
		switch value := value.(type) {
		case map[string]any:
			for k, v := range value {
				if strings.EqualFold(k, "permalinks") && v != nil {
					return fmt.Errorf("unsupported existing permalink configuration")
				}
				if err := checkPermalinks(v); err != nil {
					return err
				}
			}
		case []any:
			for _, v := range value {
				if err := checkPermalinks(v); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := checkPermalinks(config); err != nil {
		return err
	}
	for key, expected := range map[string]string{"contentdir": "content", "assetdir": "assets", "datadir": "data", "layoutdir": "layouts", "i18ndir": "i18n", "archetypedir": "archetypes", "resourcedir": "resources", "themesdir": "themes"} {
		if value, exists := config[key]; exists && value != expected {
			return fmt.Errorf("unsupported input directory %s: %v", key, value)
		}
	}
	if value, ok := config["staticdir"].([]any); !ok || len(value) != 1 || value[0] != "static" {
		return fmt.Errorf("unsupported input directory staticdir")
	}
	if value, ok := config["theme"].([]any); ok && len(value) != 0 {
		return fmt.Errorf("hugo themes are unsupported; prepare source locally")
	}
	if module, ok := config["module"].(map[string]any); ok {
		if imports, ok := module["imports"].([]any); ok && len(imports) > 0 {
			return fmt.Errorf("hugo module imports are unsupported")
		}
		defaults := map[string]string{"tailwind.config.js": "assets/_jsconfig/tailwind.config.js", "postcss.config.cjs": "assets/_jsconfig/postcss.config.cjs", "package.json": "assets/_jsconfig/package.json", "content": "content", "data": "data", "layouts": "layouts", "i18n": "i18n", "archetypes": "archetypes", "assets": "assets", "static": "static"}
		if mounts, ok := module["mounts"].([]any); ok {
			for _, entry := range mounts {
				mount, ok := entry.(map[string]any)
				if !ok {
					return fmt.Errorf("unsupported Hugo module mount")
				}
				source, _ := mount["source"].(string)
				target, _ := mount["target"].(string)
				if defaults[source] == "" || defaults[source] != target {
					return fmt.Errorf("unsupported input directory mount: %s to %s", source, target)
				}
			}
		}
	}
	return nil
}

type boundedBuffer struct{ b []byte }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(b.b)+len(p) > 4<<20 {
		return 0, fmt.Errorf("resolved Hugo configuration exceeds 4MiB")
	}
	b.b = append(b.b, p...)
	return len(p), nil
}

func readBuildDiscovery(name string) ([]DiscoveryPage, string, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	pages, err := ReadDiscovery(io.TeeReader(f, h))
	return pages, hex.EncodeToString(h.Sum(nil)), err
}

func staticFiles(project string) ([]string, error) {
	var files []string
	root := filepath.Join(project, "static")
	err := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if os.IsNotExist(err) && name == root {
			return nil
		}
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("non-regular static input: %s", name)
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		if internalOutput(filepath.ToSlash(rel)) {
			return fmt.Errorf("internal static output: %s", rel)
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	return files, err
}

func verifyNativeFiles(public string, pages []DiscoveryPage) error {
	for _, p := range pages {
		for _, o := range p.Outputs {
			name, err := outputPath(o.URL, false)
			if err != nil {
				return err
			}
			info, err := os.Lstat(filepath.Join(public, filepath.FromSlash(name)))
			if err != nil || !info.Mode().IsRegular() {
				return fmt.Errorf("native %s output absent or non-regular for %s: %s", o.Name, p.Path, name)
			}
		}
	}
	return nil
}

// Move only preplanned genuine legacy bytes whose native URL has already been
// verified. There is no HTML/XML/JSON rewrite and no historical output copy.
func materializeLegacyOutputs(ctx context.Context, public string, moves []PhysicalRelocation) ([]PhysicalRelocation, error) {
	actual := append([]PhysicalRelocation{}, moves...)
	for i, move := range actual {
		if !feedrelease.ValidPath(move.From) || !feedrelease.ValidPath(move.To) || move.From == move.To || reserved(move.From) || reserved(move.To) {
			return nil, fmt.Errorf("unsafe legacy physical relocation")
		}
		from, to := filepath.Join(public, filepath.FromSlash(move.From)), filepath.Join(public, filepath.FromSlash(move.To))
		if err := noSymlinkParents(from); err != nil {
			return nil, err
		}
		if err := noSymlinkParents(to); err != nil {
			return nil, err
		}
		info, err := os.Lstat(from)
		if err != nil || !info.Mode().IsRegular() || info.Size() > feedstore.MaxArtifact {
			return nil, fmt.Errorf("legacy physical source absent, unsafe or oversized: %s", move.From)
		}
		if _, err := os.Lstat(to); !os.IsNotExist(err) {
			return nil, fmt.Errorf("legacy physical destination must not exist: %s", move.To)
		}
		file, err := hashFile(ctx, from, move.From, "")
		if err != nil {
			return nil, err
		}
		if file.Size != info.Size() {
			return nil, fmt.Errorf("legacy physical source changed: %s", move.From)
		}
		actual[i].SHA256, actual[i].Size = file.SHA256, file.Size
	}
	for _, move := range actual {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		from, to := filepath.Join(public, filepath.FromSlash(move.From)), filepath.Join(public, filepath.FromSlash(move.To))
		if err := os.MkdirAll(filepath.Dir(to), 0700); err != nil {
			return nil, err
		}
		// Exclusive hard-link then unlink supplies rename semantics without
		// os.Rename's possibility of replacing an existing destination file.
		if err := os.Link(from, to); err != nil {
			return nil, fmt.Errorf("materialize legacy physical file: %w", err)
		}
		if err := os.Remove(from); err != nil {
			return nil, err
		}
	}
	return actual, nil
}

func internalOutput(name string) bool {
	// Dotted native term names and semantic labels such as "resources" are
	// valid opaque paths. Internal source/build trees are root-level artifacts.
	first := strings.SplitN(name, "/", 2)[0]
	switch first {
	case ".git", ".hg", ".svn", ".DS_Store", ".hugo_build.lock", "node_modules", "resources":
		return true
	}
	switch name {
	case "renderer-discovery.jsonl", "hugo_stats.json", "routes.json", "isolation.json", "routing-state.json":
		return true
	}
	return false
}

func outputInventory(ctx context.Context, root string) ([]File, error) {
	var files []File
	err := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !d.Type().IsRegular() || !feedrelease.ValidPath(rel) || reserved(rel) || internalOutput(rel) {
			return fmt.Errorf("unsafe or internal rendered output: %s", rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > feedstore.MaxArtifact {
			return fmt.Errorf("rendered output exceeds %d bytes: %s", feedstore.MaxArtifact, rel)
		}
		mediaType, err := fileMediaType(name)
		if err != nil {
			return err
		}
		entry, err := hashFile(ctx, name, rel, mediaType)
		if err != nil {
			return err
		}
		files = append(files, entry)
		return nil
	})
	if err == nil && len(files) == 0 {
		return nil, fmt.Errorf("empty rendered output")
	}
	return files, err
}

func fileMediaType(name string) (string, error) {
	types := map[string]string{".html": "text/html; charset=utf-8", ".json": "application/json", ".xml": "application/xml", ".txt": "text/plain; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".woff2": "font/woff2", ".wasm": "application/wasm", ".pf_index": "application/octet-stream", ".pf_meta": "application/octet-stream", ".pf_fragment": "application/octet-stream"}
	mediaType := types[strings.ToLower(filepath.Ext(name))]
	if mediaType == "" {
		f, err := os.Open(name)
		if err != nil {
			return "", err
		}
		var b [512]byte
		n, readErr := f.Read(b[:])
		closeErr := f.Close()
		if readErr != nil && readErr != io.EOF {
			return "", readErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		mediaType = http.DetectContentType(b[:n])
	}
	if _, _, err := mime.ParseMediaType(mediaType); err != nil {
		return "", fmt.Errorf("invalid rendered MIME at %s: %w", name, err)
	}
	return mediaType, nil
}

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}

func hashFile(ctx context.Context, name, rel, mediaType string) (File, error) {
	f, err := os.Open(name)
	if err != nil {
		return File{}, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, contextReader{ctx, f})
	return File{Path: rel, SHA256: hex.EncodeToString(h.Sum(nil)), Size: n, MediaType: mediaType}, err
}

func copyRegular(ctx context.Context, from, to, rel, mediaType string) (File, error) {
	source, err := os.Open(from)
	if err != nil {
		return File{}, err
	}
	defer func() { _ = source.Close() }()
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return File{}, fmt.Errorf("not a regular input: %s", from)
	}
	mode := fs.FileMode(0600)
	if info.Mode().Perm()&0111 != 0 {
		mode = 0700
	}
	destination, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return File{}, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(destination, h), contextReader{ctx, source})
	closeErr := destination.Close()
	if err == nil {
		err = closeErr
	}
	return File{Path: rel, SHA256: hex.EncodeToString(h.Sum(nil)), Size: n, MediaType: mediaType}, err
}

func publishOutput(ctx context.Context, source, destination string, files []File) (err error) {
	if err := os.Mkdir(destination, 0700); err != nil {
		return fmt.Errorf("create owned destination: %w", err)
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(destination)
		}
	}()
	for _, expected := range files {
		to := filepath.Join(destination, filepath.FromSlash(expected.Path))
		if err := os.MkdirAll(filepath.Dir(to), 0700); err != nil {
			return err
		}
		got, err := copyRegular(ctx, filepath.Join(source, filepath.FromSlash(expected.Path)), to, expected.Path, expected.MediaType)
		if err != nil {
			return err
		}
		if got != expected {
			return fmt.Errorf("rendered output changed while publishing %s", expected.Path)
		}
	}
	return ctx.Err()
}

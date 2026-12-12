package feedrenderer

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"reflect"
	"sort"
	"strings"

	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
)

type RouteMapping struct {
	Path string `json:"path"`
	URL  string `json:"url"`
}

type permalinkRule struct {
	Pattern string `json:"pattern"`
	Target  struct {
		Kind string `json:"kind"`
		Path string `json:"path"`
	} `json:"target"`
}

type RoutePlan struct {
	Mappings    []RouteMapping `json:"mappings"`
	State       RouteState     `json:"state"`
	rules       []permalinkRule
	expected    []DiscoveryPage
	Relocations []PhysicalRelocation `json:"physical_relocations,omitempty"`
}

type PhysicalRelocation struct {
	Page   string `json:"page"`
	Format string `json:"format"`
	From   string `json:"from"`
	To     string `json:"to"`
	SHA256 string `json:"sha256,omitempty"`
	Size   int64  `json:"size,omitempty"`
}

// PlanRoutes bootstraps deterministic native term routing without prior state.
// Static paths are opaque filesystem names, already decoded exactly once.
func PlanRoutes(pages []DiscoveryPage, staticPaths []string) (RoutePlan, error) {
	return PlanRoutesWithState(pages, staticPaths, RouteState{})
}

// PlanRoutesWithState preserves previous route owners and relocations while
// giving each colliding native term its own complete set of output formats.
func PlanRoutesWithState(pages []DiscoveryPage, staticPaths []string, previous RouteState) (RoutePlan, error) {
	plan := RoutePlan{Mappings: []RouteMapping{}, rules: []permalinkRule{}}
	state, moves, err := prepareRouting(pages, previous)
	if err != nil {
		return plan, err
	}
	plan.State = state
	legacyIDs := map[string]bool{}
	for _, m := range state.LegacyMappings {
		legacyIDs[m.Path] = true
	}
	owners := map[string]string{}
	directories := map[string]bool{}
	add := func(name, owner string) error {
		if old, ok := owners[name]; ok {
			if old != "\x00reserved:"+owner {
				return fmt.Errorf("output collision %q (%s,%s)", name, old, owner)
			}
		}
		if directories[name] {
			return fmt.Errorf("output file replaces a directory %q", name)
		}
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if _, ok := owners[parent]; ok {
				return fmt.Errorf("output ancestor is a file %q", parent)
			}
		}
		owners[name] = owner
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			directories[parent] = true
		}
		return nil
	}
	reserve := func(base, owner string) error {
		dir := strings.TrimSuffix(base, "index.html")
		for _, file := range []string{"index.html", "feed.xml", "feed.json"} {
			name := dir + file
			claim := "\x00reserved:" + owner
			if owners[name] == claim {
				continue
			}
			if err := add(name, claim); err != nil {
				return err
			}
		}
		return nil
	}
	// Every retained hash mapping/native owner reserves its formats even while
	// absent. Only its exact native identity can consume these tombstones.
	for _, m := range plan.State.Mappings {
		base, err := outputPath(m.URL, false)
		if err != nil {
			return plan, err
		}
		if err := reserve(base, m.Path); err != nil {
			return plan, err
		}
	}
	for _, owner := range plan.State.Owners {
		if err := reserve(owner.BasePath, owner.Path); err != nil {
			return plan, err
		}
	}
	for _, m := range plan.State.LegacyMappings {
		base, err := legacyBase(m)
		if err != nil {
			return plan, err
		}
		if err := reserve(base, m.Path); err != nil {
			return plan, err
		}
	}
	for _, p := range staticPaths {
		if !feedrelease.ValidPath(p) || reserved(p) {
			return plan, fmt.Errorf("invalid or reserved static path %q", p)
		}
		if err := add(p, "static"); err != nil {
			return plan, err
		}
	}
	for _, p := range pages {
		p.Outputs = append([]DiscoveryOutput(nil), p.Outputs...)
		htmlBase := ""
		for _, o := range p.Outputs {
			if o.Name == "html" {
				htmlBase = o.URL
			}
		}
		if base, relocate := moves[p.Path]; relocate {
			if p.Kind != "term" || !strings.HasPrefix(p.Path, "/"+p.Plural+"/") || !strings.HasSuffix(htmlBase, "/") {
				return plan, fmt.Errorf("unsupported relocated native page %q", p.Path)
			}
			formats := map[string]bool{}
			for i, o := range p.Outputs {
				if !strings.HasPrefix(o.URL, htmlBase) {
					return plan, fmt.Errorf("term output outside native base")
				}
				p.Outputs[i].URL = base + strings.TrimPrefix(o.URL, htmlBase)
				formats[o.Name] = true
				if legacyIDs[p.Path] {
					if len(p.Outputs) != 3 || (o.Name != "html" && o.Name != "rss" && o.Name != "jsonfeed") {
						return plan, fmt.Errorf("unsupported legacy native formats")
					}
					to, err := outputPath(p.Outputs[i].URL, false)
					if err != nil {
						return plan, err
					}
					u, _ := url.ParseRequestURI(base)
					fromBase := legacyPhysicalBase(u.Path)
					from := strings.TrimPrefix(fromBase, "/") + strings.TrimPrefix(to, strings.TrimPrefix(u.Path, "/"))
					if from != to {
						plan.Relocations = append(plan.Relocations, PhysicalRelocation{Page: p.Path, Format: o.Name, From: from, To: to})
					}
				}
			}
			if !formats["html"] || !formats["rss"] || !formats["jsonfeed"] {
				return plan, fmt.Errorf("incomplete term output formats")
			}
			plan.Mappings = append(plan.Mappings, RouteMapping{Path: p.Path, URL: base})
			rule := permalinkRule{Pattern: base}
			if legacyIDs[p.Path] {
				rule.Pattern = legacyPattern(base)
			}
			rule.Target.Kind = "term"
			rule.Target.Path = quoteGlob(p.Path)
			plan.rules = append(plan.rules, rule)
		}
		for _, o := range p.Outputs {
			name, err := outputPath(o.URL, false)
			if err != nil {
				return plan, err
			}
			if reserved(name) {
				return plan, fmt.Errorf("native output uses reserved route %q", name)
			}
			if err := add(name, p.Path); err != nil {
				return plan, err
			}
		}
		plan.expected = append(plan.expected, p)
	}
	if len(pages) == 0 {
		return plan, fmt.Errorf("empty discovery")
	}
	for _, move := range plan.Relocations {
		if !feedrelease.ValidPath(move.From) || reserved(move.From) {
			return plan, fmt.Errorf("unsafe legacy physical source")
		}
		if err := add(move.From, "\x00physical:"+move.Page); err != nil {
			return plan, fmt.Errorf("legacy physical source collision: %w", err)
		}
	}
	sort.Slice(plan.Mappings, func(i, j int) bool { return plan.Mappings[i].Path < plan.Mappings[j].Path })
	sort.Slice(plan.rules, func(i, j int) bool { return plan.rules[i].Target.Path < plan.rules[j].Target.Path })
	sort.Slice(plan.Relocations, func(i, j int) bool { return plan.Relocations[i].From < plan.Relocations[j].From })
	return plan, nil
}

// Hugo query-unescapes permalink patterns and then sanitizes their physical
// path. Keep a literal plus and preserve the encoded hash marker through that
// step; publication materializes only the approved opaque legacy output path.
func legacyPattern(base string) string {
	u, _ := url.ParseRequestURI(base)
	physical := legacyPhysicalBase(u.Path)
	return strings.ReplaceAll(url.QueryEscape(physical), "%2F", "/")
}

func legacyPhysicalBase(decoded string) string {
	physical := strings.ReplaceAll(decoded, "%", "%25")
	physical = strings.ReplaceAll(physical, "#", "%23")
	return strings.ReplaceAll(physical, "?", "%3F")
}

func (p RoutePlan) Config() ([]byte, error) {
	return json.Marshal(struct {
		Permalinks []permalinkRule `json:"permalinks"`
	}{p.rules})
}

func (p RoutePlan) Verify(after []DiscoveryPage) error {
	if len(after) != len(p.expected) {
		return fmt.Errorf("native page count changed")
	}
	byPath := map[string]DiscoveryPage{}
	for _, a := range after {
		if err := validatePage(a); err != nil {
			return err
		}
		if _, ok := byPath[a.Path]; ok {
			return fmt.Errorf("duplicate verification page")
		}
		a.Outputs = append([]DiscoveryOutput(nil), a.Outputs...)
		sort.Slice(a.Outputs, func(i, j int) bool { return a.Outputs[i].Name < a.Outputs[j].Name })
		byPath[a.Path] = a
	}
	for _, want := range p.expected {
		want.Outputs = append([]DiscoveryOutput(nil), want.Outputs...)
		sort.Slice(want.Outputs, func(i, j int) bool { return want.Outputs[i].Name < want.Outputs[j].Name })
		if got, ok := byPath[want.Path]; !ok || !reflect.DeepEqual(got, want) {
			return fmt.Errorf("native identity, membership or URL changed at %q", want.Path)
		}
	}
	return nil
}

func quoteGlob(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`\*?[]{}`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func outputPath(raw string, allowNativeUnsafe bool) (string, error) {
	u, err := url.ParseRequestURI(raw)
	if err != nil || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || u.Host != "" || u.Scheme != "" || u.Opaque != "" || strings.ContainsAny(raw, "?#") || strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") {
		return "", fmt.Errorf("invalid native URL %q", raw)
	}
	p := strings.TrimPrefix(u.Path, "/")
	if strings.HasSuffix(raw, "/") {
		p += "index.html"
	}
	check := p
	if allowNativeUnsafe {
		// Hugo may produce a doubled slash from a semantic term containing a
		// URL or leading slash. Its existing filesystem output cleans that
		// separator; preserve that working path via an exact native override.
		for _, part := range strings.Split(check, "/") {
			if part == "." || part == ".." {
				return "", fmt.Errorf("dot component in native output")
			}
		}
		check = strings.ReplaceAll(check, "\\", "_")
		check = path.Clean(check)
	}
	if !feedrelease.ValidPath(check) {
		return "", fmt.Errorf("invalid native output path %q", p)
	}
	return p, nil
}

func reserved(p string) bool {
	switch p {
	case "api/index.html", "api/feed.xml", "api/feed.json":
		return false
	}
	return p == "api" || strings.HasPrefix(p, "api/") || p == "_feed" || strings.HasPrefix(p, "_feed/") || p == "_health" || strings.HasPrefix(p, "_health/")
}

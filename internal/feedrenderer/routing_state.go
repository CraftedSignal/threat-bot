package feedrenderer

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
)

// RouteOwner binds a previously shared native HTML path to its original term.
type RouteOwner struct {
	BasePath string `json:"base_path"`
	Path     string `json:"path"`
}

// RouteState must be retained with a verified web snapshot. Absent terms remain
// as tombstones so a new term cannot take over an existing term's bookmark.
type RouteState struct {
	Mappings       []RouteMapping `json:"mappings"`
	Owners         []RouteOwner   `json:"owners"`
	LegacyMappings []RouteMapping `json:"legacy_mappings,omitempty"`
}

func legacyBase(m RouteMapping) (string, error) {
	plural, err := termTaxonomy(m.Path)
	if err != nil || strings.Contains(m.Path, `\`) || !strings.HasPrefix(m.URL, "/"+plural+"/") || !strings.HasSuffix(m.URL, "/") {
		return "", fmt.Errorf("invalid legacy route identity/taxonomy")
	}
	u, err := url.ParseRequestURI(m.URL)
	if err != nil || (&url.URL{Path: u.Path}).EscapedPath() != m.URL {
		return "", fmt.Errorf("noncanonical escaped legacy URL")
	}
	base, err := outputPath(m.URL, false)
	if err != nil || reserved(base) {
		return "", fmt.Errorf("unsafe legacy URL")
	}
	return base, nil
}

func termTaxonomy(logical string) (string, error) {
	parts := strings.SplitN(strings.TrimPrefix(logical, "/"), "/", 2)
	if !strings.HasPrefix(logical, "/") || len(parts) != 2 || parts[1] == "" || len(logical) > 4096 || !utf8.ValidString(logical) {
		return "", fmt.Errorf("invalid native term identity")
	}
	switch parts[0] {
	case "tags", "severities", "types", "actors", "vendors", "products", "cpes":
	default:
		return "", fmt.Errorf("unexpected native taxonomy")
	}
	for _, c := range logical {
		if c < 32 || c == 127 {
			return "", fmt.Errorf("control in native identity")
		}
	}
	return parts[0], nil
}

func termHashURL(logical string) (string, error) {
	plural, err := termTaxonomy(logical)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte("taxonomy-url-v1\x00" + logical))
	return "/" + plural + "/term-" + hex.EncodeToString(h[:]) + "/", nil
}

func prepareRouting(pages []DiscoveryPage, previous RouteState) (RouteState, map[string]string, error) {
	state := RouteState{Mappings: []RouteMapping{}, Owners: []RouteOwner{}, LegacyMappings: []RouteMapping{}}
	moves := map[string]string{}
	owners := map[string]string{}
	legacy := map[string]RouteMapping{}
	if len(previous.Mappings) > maxDiscoveryPages || len(previous.Owners) > maxDiscoveryPages || len(previous.LegacyMappings) > maxDiscoveryPages {
		return state, nil, fmt.Errorf("routing state entry limit")
	}
	for _, m := range previous.Mappings {
		want, err := termHashURL(m.Path)
		if err != nil || m.URL != want || moves[m.Path] != "" {
			return state, nil, fmt.Errorf("invalid prior route mapping")
		}
		moves[m.Path] = m.URL
	}
	for _, m := range previous.LegacyMappings {
		base, err := legacyBase(m)
		if err != nil || legacy[m.Path].Path != "" || moves[m.Path] != "" || owners[base] != "" {
			return state, nil, fmt.Errorf("invalid or conflicting prior legacy mapping")
		}
		legacy[m.Path] = m
		owners[base] = m.Path
		state.LegacyMappings = append(state.LegacyMappings, m)
	}
	seenOwners := map[string]bool{}
	for _, o := range previous.Owners {
		plural, err := termTaxonomy(o.Path)
		if err != nil || seenOwners[o.BasePath] || !feedrelease.ValidPath(o.BasePath) || !strings.HasPrefix(o.BasePath, plural+"/") || !strings.HasSuffix(o.BasePath, "/index.html") || moves[o.Path] != "" || (owners[o.BasePath] != "" && owners[o.BasePath] != o.Path) {
			return state, nil, fmt.Errorf("invalid prior route owner")
		}
		seenOwners[o.BasePath] = true
		if m, ok := legacy[o.Path]; ok {
			base, _ := legacyBase(m)
			if base != o.BasePath {
				return state, nil, fmt.Errorf("legacy mapping conflicts with prior owner")
			}
		}
		owners[o.BasePath] = o.Path
	}
	type info struct {
		page          DiscoveryPage
		base          string
		unsafe        bool
		normalizedURL string
	}
	infos := make([]info, 0, len(pages))
	groups := map[string][]DiscoveryPage{}
	seen := map[string]bool{}
	for _, p := range pages {
		if err := validatePage(p); err != nil {
			return state, nil, err
		}
		if seen[p.Path] {
			return state, nil, fmt.Errorf("duplicate native page")
		}
		seen[p.Path] = true
		item := info{page: p}
		for _, o := range p.Outputs {
			name, err := outputPath(o.URL, true)
			if err != nil {
				return state, nil, err
			}
			item.unsafe = item.unsafe || strings.Contains(name, "\\")
			if o.Name == "html" && strings.HasSuffix(o.URL, "/") {
				item.base = path.Clean(name)
				if strings.Contains(name, "//") && !strings.Contains(name, "\\") {
					dir := strings.TrimSuffix(item.base, "/index.html")
					item.normalizedURL = (&url.URL{Path: "/" + dir + "/"}).EscapedPath()
				}
			}
		}
		if m, ok := legacy[p.Path]; ok {
			if p.Kind != "term" || item.unsafe {
				return state, nil, fmt.Errorf("legacy mapping does not identify a safe native term")
			}
			item.base, _ = legacyBase(m)
			item.normalizedURL = ""
		}
		if p.Kind == "term" && item.base != "" && !strings.Contains(item.base, "\\") {
			groups[item.base] = append(groups[item.base], p)
		}
		infos = append(infos, item)
	}
	for base, group := range groups {
		if owners[base] != "" || len(group) < 2 {
			continue
		}
		owner := ""
		for _, p := range group {
			if _, err := termTaxonomy(p.Path); err != nil {
				return state, nil, err
			}
			if moves[p.Path] == "" && (owner == "" || p.Path < owner) {
				owner = p.Path
			}
		}
		if owner != "" {
			owners[base] = owner
		}
	}
	for _, item := range infos {
		p := item.page
		if item.unsafe && (p.Kind != "term" || (p.Plural != "cpes" && p.Plural != "products")) {
			return state, nil, fmt.Errorf("unsupported unsafe native page %q", p.Path)
		}
		if item.unsafe || (owners[item.base] != "" && owners[item.base] != p.Path) {
			if p.Kind != "term" {
				return state, nil, fmt.Errorf("non-term native collision")
			}
			base, err := termHashURL(p.Path)
			if err != nil {
				return state, nil, err
			}
			moves[p.Path] = base
		}
	}
	for p, u := range moves {
		state.Mappings = append(state.Mappings, RouteMapping{Path: p, URL: u})
	}
	for p, m := range legacy {
		moves[p] = m.URL
	}
	for b, p := range owners {
		state.Owners = append(state.Owners, RouteOwner{BasePath: b, Path: p})
	}
	// Clean separator overrides are deterministic native filesystem routes,
	// not hash relocations. They do not consume permanent relocation state.
	for _, item := range infos {
		if item.normalizedURL != "" && moves[item.page.Path] == "" {
			if item.page.Kind != "term" || (item.page.Plural != "cpes" && item.page.Plural != "products") {
				return state, nil, fmt.Errorf("unsupported noncanonical native page")
			}
			moves[item.page.Path] = item.normalizedURL
		}
	}
	sort.Slice(state.Mappings, func(i, j int) bool { return state.Mappings[i].Path < state.Mappings[j].Path })
	sort.Slice(state.Owners, func(i, j int) bool { return state.Owners[i].BasePath < state.Owners[j].BasePath })
	sort.Slice(state.LegacyMappings, func(i, j int) bool { return state.LegacyMappings[i].Path < state.LegacyMappings[j].Path })
	return state, moves, nil
}

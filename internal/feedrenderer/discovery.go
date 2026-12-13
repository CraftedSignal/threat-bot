// Package feedrenderer prepares and verifies native Hugo publication paths.
package feedrenderer

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
)

const (
	maxDiscoveryLine  = 64 * 1024
	maxDiscoveryBytes = 128 * 1024 * 1024
	maxDiscoveryPages = 500000
)

type DiscoveryOutput struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type DiscoveryPage struct {
	Path          string            `json:"path"`
	Kind          string            `json:"kind"`
	Term          string            `json:"term"`
	Plural        string            `json:"plural"`
	MembersSHA256 string            `json:"members_sha256"`
	Count         int               `json:"count"`
	Outputs       []DiscoveryOutput `json:"outputs"`
}

// ReadDiscovery requires the terminal native-page count, so a valid prefix of
// a truncated NDJSON stream cannot masquerade as a complete site discovery.
func ReadDiscovery(r io.Reader) ([]DiscoveryPage, error) {
	limited := &io.LimitedReader{R: r, N: maxDiscoveryBytes + 1}
	s := bufio.NewScanner(limited)
	s.Buffer(make([]byte, 4096), maxDiscoveryLine+2)
	pages := make([]DiscoveryPage, 0)
	seen := map[string]bool{}
	complete := false
	for s.Scan() {
		if complete {
			return nil, fmt.Errorf("discovery data after terminal record")
		}
		b := s.Bytes()
		if len(b) == 0 || len(b) > maxDiscoveryLine || !utf8.Valid(b) {
			return nil, fmt.Errorf("invalid discovery line")
		}
		d := json.NewDecoder(bytes.NewReader(b))
		if err := uniqueJSON(d, 0); err != nil {
			return nil, err
		}
		if _, err := d.Token(); err != io.EOF {
			return nil, fmt.Errorf("trailing discovery JSON")
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(b, &fields); err != nil || len(fields) != 7 {
			return nil, fmt.Errorf("missing discovery fields")
		}
		for _, key := range []string{"path", "kind", "term", "plural", "members_sha256", "count", "outputs"} {
			if v, ok := fields[key]; !ok || bytes.Equal(v, []byte("null")) {
				return nil, fmt.Errorf("missing discovery field %s", key)
			}
		}
		var p DiscoveryPage
		d = json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&p); err != nil {
			return nil, fmt.Errorf("decode discovery: %w", err)
		}
		if p.Kind == "complete" {
			if p.Count != len(pages) || p.Path != "" || p.Term != "" || p.Plural != "" || p.MembersSHA256 != "" || len(p.Outputs) != 0 {
				return nil, fmt.Errorf("invalid discovery terminal record")
			}
			complete = true
			continue
		}
		if err := validatePage(p); err != nil {
			return nil, err
		}
		if seen[p.Path] {
			return nil, fmt.Errorf("duplicate native page %q", p.Path)
		}
		seen[p.Path] = true
		pages = append(pages, p)
		if len(pages) > maxDiscoveryPages {
			return nil, fmt.Errorf("discovery page limit")
		}
	}
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("read discovery: %w", err)
	}
	if limited.N <= 0 || !complete || len(pages) == 0 {
		return nil, fmt.Errorf("incomplete or oversized discovery")
	}
	return pages, nil
}

func validatePage(p DiscoveryPage) error {
	if !strings.HasPrefix(p.Path, "/") || len(p.Path) > 4096 || !utf8.ValidString(p.Path) || p.Count < 0 || p.Count > maxDiscoveryPages {
		return fmt.Errorf("invalid native page")
	}
	for _, c := range p.Path {
		if c < 32 || c == 127 {
			return fmt.Errorf("control in native path")
		}
	}
	switch p.Kind {
	case "home", "page", "section", "taxonomy", "term":
	default:
		return fmt.Errorf("unexpected native kind %q", p.Kind)
	}
	if p.Kind == "term" && (p.Term == "" || p.Plural == "" || !feedrelease.ValidHash(p.MembersSHA256)) {
		return fmt.Errorf("missing native term membership")
	}
	if len(p.Outputs) == 0 || len(p.Outputs) > 16 {
		return fmt.Errorf("invalid native outputs")
	}
	names := map[string]bool{}
	urls := map[string]bool{}
	for _, o := range p.Outputs {
		if o.Name == "" || names[o.Name] || urls[o.URL] {
			return fmt.Errorf("duplicate or empty native output")
		}
		names[o.Name] = true
		urls[o.URL] = true
		if _, err := outputPath(o.URL, true); err != nil {
			return err
		}
	}
	return nil
}

func uniqueJSON(d *json.Decoder, depth int) error {
	if depth > 16 {
		return fmt.Errorf("discovery JSON nesting limit")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return err
			}
			key, ok := k.(string)
			if !ok || seen[key] {
				return fmt.Errorf("duplicate discovery key")
			}
			seen[key] = true
			if err := uniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	case json.Delim('['):
		for d.More() {
			if err := uniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	return nil
}

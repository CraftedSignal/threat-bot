// Package feedrelease validates the public release selection over pinned, verified metadata.
package feedrelease

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

const ManifestPath = "output/manifest.json"
const MaxManifest = 16 << 20
const MaxLatest = 1 << 20

// Resolver is pinned to one immutable feed root. Lookup verifies catalog metadata
// without downloading artifact bodies; Resolve additionally verifies full bytes.
type Resolver interface {
	Lookup(context.Context, string) (feedstore.Entry, error)
	Resolve(context.Context, string) (feedstore.Entry, []byte, error)
}
type Pinned struct {
	Store *feedstore.Store
	Root  feedstore.Ref
}

func (p Pinned) Lookup(ctx context.Context, s string) (feedstore.Entry, error) {
	return p.Store.Lookup(ctx, feedstore.Feed, p.Root, s)
}
func (p Pinned) Resolve(ctx context.Context, s string) (feedstore.Entry, []byte, error) {
	return p.Store.Resolve(ctx, feedstore.Feed, p.Root, s)
}

type Asset struct {
	Path  string
	Entry feedstore.Entry
}
type Selection struct {
	Manifest []byte
	Assets   []Asset
}

// The selection view deliberately omits domain fields. Original bytes, including
// unknown future fields and brief identities/counts, are retained without rewriting.
type wireAsset struct {
	Path     string
	Checksum string
}
type wireSegment struct {
	wireAsset
	Count *int64
}
type wireManifest struct {
	Segments  []wireSegment
	CVE       *wireAsset
	Changelog *wireAsset
}

// Selection keys are exact. Reject their case-fold aliases because the deployed
// consumer struct-decodes the unchanged raw manifest case-insensitively. Other
// unknown fields remain preserved without influencing the selected assets.
func selectionObject(raw json.RawMessage, keys ...string) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, err
	}
	if object == nil {
		return nil, fmt.Errorf("invalid selection object")
	}
	for key := range object {
		for _, canonical := range keys {
			if key != canonical && strings.EqualFold(key, canonical) {
				return nil, fmt.Errorf("ambiguous selection key")
			}
		}
	}
	return object, nil
}
func selectionString(object map[string]json.RawMessage, key string, required bool) (string, error) {
	raw, present := object[key]
	if !present {
		if required {
			return "", fmt.Errorf("missing selection %s", key)
		}
		return "", nil
	}
	var value *string
	if err := json.Unmarshal(raw, &value); err != nil || value == nil {
		return "", fmt.Errorf("invalid selection %s", key)
	}
	return *value, nil
}
func decodeAsset(object map[string]json.RawMessage, checksumRequired bool) (wireAsset, error) {
	var a wireAsset
	var err error
	a.Path, err = selectionString(object, "path", true)
	if err != nil {
		return a, err
	}
	a.Checksum, err = selectionString(object, "checksum", checksumRequired)
	return a, err
}
func decodeSelection(raw []byte) (wireManifest, error) {
	var m wireManifest
	object, err := selectionObject(raw, "version", "segments", "cve_meta", "changelog")
	if err != nil {
		return m, err
	}
	version, err := selectionString(object, "version", true)
	if err != nil {
		return m, err
	}
	if strings.TrimSpace(version) == "" {
		return m, fmt.Errorf("blank manifest version")
	}
	segments, exists := object["segments"]
	if !exists {
		return m, fmt.Errorf("missing selection segments")
	}
	var list []json.RawMessage
	if err = json.Unmarshal(segments, &list); err != nil {
		return m, err
	}
	for _, rawSegment := range list {
		segment, err := selectionObject(rawSegment, "path", "checksum", "brief_count")
		if err != nil {
			return m, err
		}
		a, err := decodeAsset(segment, true)
		if err != nil {
			return m, err
		}
		count, exists := segment["brief_count"]
		if !exists {
			return m, fmt.Errorf("missing selection brief_count")
		}
		var n *int64
		if err = json.Unmarshal(count, &n); err != nil {
			return m, err
		}
		m.Segments = append(m.Segments, wireSegment{wireAsset: a, Count: n})
	}
	for _, optional := range []struct {
		key              string
		target           **wireAsset
		checksumRequired bool
	}{{"cve_meta", &m.CVE, true}, {"changelog", &m.Changelog, false}} {
		value, present := object[optional.key]
		if !present || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			continue
		}
		fields, err := selectionObject(value, "path", "checksum")
		if err != nil {
			return m, err
		}
		asset, err := decodeAsset(fields, optional.checksumRequired)
		if err != nil {
			return m, err
		}
		*optional.target = &asset
	}
	return m, nil
}

func Validate(ctx context.Context, r Resolver) (Selection, error) {
	var z Selection
	me, err := r.Lookup(ctx, ManifestPath)
	if err != nil {
		return z, err
	}
	if err = entry(me, "feed-metadata", MaxManifest); err != nil {
		return z, err
	}
	actual, raw, err := r.Resolve(ctx, ManifestPath)
	if err != nil {
		return z, err
	}
	if actual != me || len(raw) > MaxManifest || int64(len(raw)) != me.Ref.Size {
		return z, fmt.Errorf("manifest metadata changed")
	}
	if err = StrictJSON(raw); err != nil {
		return z, err
	}
	m, err := decodeSelection(raw)
	if err != nil {
		return z, err
	}
	if len(m.Segments) == 0 {
		return z, fmt.Errorf("empty segments")
	}
	s := Selection{Manifest: raw, Assets: []Asset{{ManifestPath, me}}}
	names := map[string]bool{"manifest.json": true}
	add := func(a wireAsset, kind string, checksumRequired, legacyOptional bool) error {
		if !ValidPath(a.Path) {
			return fmt.Errorf("invalid selection path")
		}
		// Only optional CVE/changelog entries historically carried output/.
		// Canonicalize that single spelling once, without fallback or decoding.
		relative := a.Path
		if legacyOptional {
			relative = strings.TrimPrefix(relative, "output/")
		}
		if strings.HasPrefix(relative, "output/") {
			return fmt.Errorf("repeated output prefix")
		}
		p := "output/" + relative
		if !ValidPath(p) {
			return fmt.Errorf("invalid canonical selection path")
		}
		name := path.Base(p)
		if names[name] {
			return fmt.Errorf("duplicate asset basename")
		}
		names[name] = true
		e, err := r.Lookup(ctx, p)
		if err != nil {
			return err
		}
		if err = entry(e, kind, feedstore.MaxArtifact); err != nil {
			return err
		}
		if checksumRequired || a.Checksum != "" {
			if !ValidHash(a.Checksum) || a.Checksum != e.Ref.SHA256 {
				return fmt.Errorf("selection checksum mismatch")
			}
		}
		s.Assets = append(s.Assets, Asset{p, e})
		return nil
	}
	for _, seg := range m.Segments {
		if seg.Count == nil || *seg.Count < 0 {
			return z, fmt.Errorf("invalid brief count")
		}
		if err = add(seg.wireAsset, "encrypted-envelope", true, false); err != nil {
			return z, err
		}
	}
	if m.CVE != nil {
		if err = add(*m.CVE, "encrypted-envelope", true, true); err != nil {
			return z, err
		}
	}
	if m.Changelog != nil {
		if err = add(*m.Changelog, "feed-metadata", false, true); err != nil {
			return z, err
		}
	}
	return s, nil
}
func entry(e feedstore.Entry, kind string, max int64) error {
	if e.Kind != kind || !ValidHash(e.Ref.SHA256) || e.Ref.Size <= 0 || e.Ref.Size > max {
		return fmt.Errorf("invalid selected entry")
	}
	return nil
}
func ValidHash(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}

// ValidPath treats percent bytes as literal opaque filename bytes.
func ValidPath(s string) bool {
	if s == "" || len(s) > 4096 || !utf8.ValidString(s) || strings.HasPrefix(s, "/") || path.Clean(s) != s || strings.Contains(s, "\\") {
		return false
	}
	for _, c := range s {
		if c < 32 || c == 127 {
			return false
		}
	}
	for _, p := range strings.Split(s, "/") {
		if p == "." || p == ".." || p == "" {
			return false
		}
	}
	return true
}
func Origin(s string) (string, error) {
	u, e := url.Parse(s)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#") || u.Opaque != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("origin must be an HTTPS origin")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("invalid origin port")
		}
	}
	return strings.TrimSuffix(s, "/"), nil
}

type releaseAsset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
}
type release struct {
	Tag    string         `json:"tag_name"`
	Assets []releaseAsset `json:"assets"`
}

func (s Selection) Latest(origin string, h feedstore.Head) ([]byte, error) {
	origin, e := Origin(origin)
	if e != nil {
		return nil, e
	}
	if h.Namespace != feedstore.Feed || h.Sequence == 0 || !ValidHash(h.Root.SHA256) || h.Root.Size <= 0 || h.Root.Size > feedstore.MaxMetadata {
		return nil, fmt.Errorf("invalid release head")
	}
	out := release{Tag: "snapshot-" + strconv.FormatUint(h.Sequence, 10) + "-" + h.Root.SHA256, Assets: make([]releaseAsset, 0, len(s.Assets))}
	for _, a := range s.Assets {
		u := url.URL{Path: "/api/v1/snapshots/" + h.Root.SHA256 + "/" + strconv.FormatInt(h.Root.Size, 10) + "/" + a.Path}
		out.Assets = append(out.Assets, releaseAsset{path.Base(a.Path), origin + u.EscapedPath()})
	}
	b, e := json.Marshal(out)
	if len(b) > MaxLatest {
		return nil, fmt.Errorf("release metadata too large")
	}
	return b, e
}

// ValidateAsset checks the wire envelope without decrypting or rewriting it.
// A storage-reference JSON object can never be served as an encrypted bundle.
func ValidateAsset(e feedstore.Entry, b []byte) error {
	if len(b) == 0 || len(b) > feedstore.MaxArtifact {
		return fmt.Errorf("invalid asset size")
	}
	if e.Kind != "encrypted-envelope" {
		return nil
	}
	if err := StrictJSON(b); err != nil {
		return err
	}
	var v struct {
		Version   string          `json:"version"`
		Published string          `json:"published_at"`
		Checksum  string          `json:"checksum"`
		Content   string          `json:"content"`
		Type      json.RawMessage `json:"type"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	if v.Version == "" || !ValidHash(v.Checksum) || len(v.Type) > 0 {
		return fmt.Errorf("invalid encrypted bundle")
	}
	if _, err := time.Parse(time.RFC3339, v.Published); err != nil {
		return fmt.Errorf("invalid bundle timestamp")
	}
	// Validate base64 using a streaming decoder to avoid another artifact allocation.
	n, err := io.Copy(io.Discard, base64.NewDecoder(base64.StdEncoding, strings.NewReader(v.Content)))
	if err != nil || n < 28 {
		return fmt.Errorf("invalid encrypted content")
	}
	return nil
}

// StrictJSON rejects duplicates at every depth, malformed UTF-8 and trailing JSON,
// while allowing future manifest fields. Depth is bounded for untrusted metadata.
func StrictJSON(b []byte) error {
	if !utf8.Valid(b) {
		return fmt.Errorf("invalid UTF-8 JSON")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := jsonValue(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing JSON")
	}
	return nil
}
func jsonValue(d *json.Decoder, depth int) error {
	if depth > 128 {
		return fmt.Errorf("JSON too deep")
	}
	t, e := d.Token()
	if e != nil {
		return e
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return e
			}
			key, ok := k.(string)
			if !ok || seen[key] {
				return fmt.Errorf("duplicate JSON key")
			}
			seen[key] = true
			if e = jsonValue(d, depth+1); e != nil {
				return e
			}
		}
		t, e = d.Token()
		if e != nil || t != json.Delim('}') {
			return fmt.Errorf("invalid object")
		}
	case '[':
		for d.More() {
			if e = jsonValue(d, depth+1); e != nil {
				return e
			}
		}
		t, e = d.Token()
		if e != nil || t != json.Delim(']') {
			return fmt.Errorf("invalid array")
		}
	default:
		return fmt.Errorf("invalid JSON delimiter")
	}
	return nil
}

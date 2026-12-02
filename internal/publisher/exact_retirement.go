package publisher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

type exactRetirementInvalid struct{ reason string }

func (e *exactRetirementInvalid) Error() string { return e.reason }
func invalidExact(format string, args ...any) error {
	return &exactRetirementInvalid{reason: fmt.Sprintf(format, args...)}
}

// exactStoredBrief reads the complete decrypted JSON object, including fields
// unknown to this binary. A missing or ambiguous identity fails closed.
func (p *Publisher) exactStoredBrief(key, id string) (map[string]any, error) {
	raw, _, err := p.fetchJSONFile("output/briefs/" + key + ".json")
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("segment %s is missing", key)
	}
	var wrapper struct {
		Content []byte `json:"content"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, err
	}
	plain, err := openSealed(wrapper.Content, p.publicKey)
	if err != nil {
		return nil, err
	}
	// This binary re-encodes the whole segment when retiring a brief. Refuse
	// if decoding would discard fields anywhere in that segment.
	var typed SegmentContent
	if err := json.Unmarshal(plain, &typed); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(typed)
	if err != nil {
		return nil, err
	}
	var before, after any
	if err := json.Unmarshal(plain, &before); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(encoded, &after); err != nil {
		return nil, err
	}
	if missingJSONField(before, after) {
		return nil, invalidExact("segment %s contains fields this publisher would discard", key)
	}
	var segment struct {
		Briefs []map[string]any `json:"briefs"`
	}
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.UseNumber()
	if err := dec.Decode(&segment); err != nil {
		return nil, err
	}
	var found map[string]any
	for _, brief := range segment.Briefs {
		if brief["id"] == id {
			if found != nil {
				return nil, fmt.Errorf("duplicate brief ID %q", id)
			}
			found = brief
		}
	}
	if found == nil {
		return nil, fmt.Errorf("brief %q missing from segment %s", id, key)
	}
	for _, field := range []string{"id", "slug", "event_id", "revision"} {
		delete(found, field)
	}
	return found, nil
}

func missingJSONField(before, after any) bool {
	switch original := before.(type) {
	case map[string]any:
		result, ok := after.(map[string]any)
		if !ok {
			return true
		}
		for key, value := range original {
			if value == nil {
				continue
			}
			next, ok := result[key]
			if !ok || missingJSONField(value, next) {
				return true
			}
		}
	case []any:
		result, ok := after.([]any)
		if !ok || len(original) != len(result) {
			return true
		}
		for i := range original {
			if missingJSONField(original[i], result[i]) {
				return true
			}
		}
	}
	return false
}

func exactPublicPage(raw []byte, id, slug string) (map[string]any, []byte, error) {
	if !bytes.HasPrefix(raw, []byte("---\n")) {
		return nil, nil, invalidExact("public page %q has no frontmatter", id)
	}
	header, body, found := bytes.Cut(raw[4:], []byte("\n---\n"))
	if !found {
		return nil, nil, invalidExact("public page %q has unterminated frontmatter", id)
	}
	var fields map[string]any
	if err := yaml.Unmarshal(header, &fields); err != nil {
		return nil, nil, invalidExact("public page %q has invalid frontmatter", id)
	}
	if fields["brief_id"] != id {
		return nil, nil, invalidExact("public page identity does not match %q", id)
	}
	if value, exists := fields["slug"]; exists && value != nil {
		pageSlug, ok := value.(string)
		if !ok || (strings.TrimSpace(pageSlug) != "" && normalizedSlug(pageSlug) != normalizedSlug(slug)) {
			return nil, nil, invalidExact("public page slug does not match %q", id)
		}
	}
	return fields, body, nil
}

func (p *Publisher) checkExactPublicPages(id, canonical string, duplicate, survivor canonicalBriefLocation) error {
	aRaw, _, err := p.fetchJSONFile(publicMarkdownPath(BundleBrief{ID: id, Slug: duplicate.slug}))
	if err != nil {
		return err
	}
	bRaw, _, err := p.fetchJSONFile(publicMarkdownPath(BundleBrief{ID: canonical, Slug: survivor.slug}))
	if err != nil {
		return err
	}
	a, aBody, err := exactPublicPage(aRaw, id, duplicate.slug)
	if err != nil {
		return err
	}
	b, bBody, err := exactPublicPage(bRaw, canonical, survivor.slug)
	if err != nil {
		return err
	}
	if history, ok := a["revision_history"]; ok && history != nil {
		items, isList := history.([]any)
		if (!isList || len(items) > 0) && !reflect.DeepEqual(history, b["revision_history"]) {
			return invalidExact("retirement would discard public revision history for %q", id)
		}
	}
	for _, key := range []string{"brief_id", "event_id", "id", "slug", "revision", "revision_history"} {
		delete(a, key)
		delete(b, key)
	}
	if !reflect.DeepEqual(a, b) || !bytes.Equal(aBody, bBody) {
		return invalidExact("public pages %q and %q differ", id, canonical)
	}
	return nil
}

func (p *Publisher) checkExactRetirement(id, canonical string, identity *canonicalBriefIdentity, pending map[string]bool) error {
	if pending[id] || pending[canonical] {
		return invalidExact("exact retirement cannot share a release with a pending change to either brief")
	}
	survivor, ok := identity.byID[canonical]
	if !ok {
		return invalidExact("exact retirement survivor %q is missing", canonical)
	}
	duplicate, ok := identity.byID[id]
	if !ok {
		oldSlug := normalizedSlug(p.pendingRetirements[id])
		canonicalSlug := normalizedSlug(survivor.slug)
		if !safeRetirementSlug.MatchString(oldSlug) || !safeRetirementSlug.MatchString(canonicalSlug) || oldSlug == canonicalSlug {
			return invalidExact("already-absent retirement has invalid slugs")
		}
		sha, err := p.getFileSHA("site/static/briefs/" + oldSlug + "/index.html")
		if err != nil {
			return err
		}
		if sha != gitBlobSHA(retirementRedirectContent(canonicalSlug)) {
			return invalidExact("already-absent retirement has no matching redirect")
		}
		return nil // the redirect stage also verifies the canonical page
	}
	a, err := p.exactStoredBrief(duplicate.key, id)
	if err != nil {
		return err
	}
	b, err := p.exactStoredBrief(survivor.key, canonical)
	if err != nil {
		return err
	}
	retiredHistory, hasHistory := a["revision_history"]
	if history, isList := retiredHistory.([]any); hasHistory && (!isList || len(history) > 0) && !reflect.DeepEqual(retiredHistory, b["revision_history"]) {
		return invalidExact("exact retirement would discard revision history for %q", id)
	}
	delete(a, "revision_history")
	delete(b, "revision_history")
	if !reflect.DeepEqual(a, b) {
		return invalidExact("exact retirement records %q and %q differ", id, canonical)
	}
	return p.checkExactPublicPages(id, canonical, duplicate, survivor)
}

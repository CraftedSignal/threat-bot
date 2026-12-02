package publisher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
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
	return nil
}

package publisher

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/craftedsignal/threat-bot/pkg/feedsegment"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

// partitionEncryptedSegment emits complete, deterministic contiguous partitions.
// The cap is checked against the finalized AES-GCM JSON envelope, including base64.
// A single item never gets truncated and any error aborts the caller's publication.
func partitionEncryptedSegment(content *SegmentContent, version, now, key string, limit int, visit func(*SegmentContent, *BundleManifest) error) error {
	return partitionSegmentContent(content, version, now, limit, func(part *SegmentContent) error {
		env, err := EncryptSegment(part, version, now, key)
		if err != nil {
			return err
		}
		wire, err := json.Marshal(env)
		if err != nil {
			return err
		}
		if len(wire) > limit {
			return fmt.Errorf("final encrypted segment exceeds %d bytes", limit)
		}
		return visit(part, env)
	})
}

// AES-GCM wire length is deterministic, even though its nonce/content are random.
// This planning pass avoids encrypting and retaining an oversized parent body.
// Every emitted envelope is independently serialized and checked above.
func partitionSegmentContent(content *SegmentContent, version, now string, limit int, visit func(*SegmentContent) error) error {
	plain, err := json.Marshal(content)
	if err != nil {
		return err
	}
	header, err := json.Marshal(BundleManifest{Version: version, PublishedAt: now, Checksum: strings.Repeat("0", 64)})
	if err != nil {
		return err
	}
	size := len(header) + base64.StdEncoding.EncodedLen(len(plain)+12+16)
	if size <= limit {
		return visit(content)
	}
	count := len(content.Briefs) + len(content.Digests)
	if count <= 1 {
		return fmt.Errorf("single segment item exceeds encrypted envelope limit %d", limit)
	}
	middle := count / 2
	left, right := &SegmentContent{}, &SegmentContent{}
	if middle < len(content.Briefs) {
		left.Briefs = content.Briefs[:middle]
		right.Briefs = content.Briefs[middle:]
		right.Digests = content.Digests
	} else {
		left.Briefs = content.Briefs
		left.Digests = content.Digests[:middle-len(content.Briefs)]
		right.Digests = content.Digests[middle-len(content.Briefs):]
	}
	if err = partitionSegmentContent(left, version, now, limit, visit); err != nil {
		return err
	}
	return partitionSegmentContent(right, version, now, limit, visit)
}

// monthWriteKey selects an existing physical owner for new records in a split month.
func (m *SegmentManifest) monthWriteKey(month string) string {
	var keys []string
	for _, entry := range m.Segments {
		p, err := feedsegment.Parse(entry.Path)
		if err == nil && p.Month == month {
			keys = append(keys, p.Key)
		}
	}
	if len(keys) == 0 {
		return month
	}
	sort.Strings(keys)
	return keys[0]
}

func (p *Publisher) writeSegmentParts(m *SegmentManifest, key string, content *SegmentContent, sha, now string) error {
	parsed, err := feedsegment.Parse(segmentPath(key))
	if err != nil || parsed.Month == "" {
		return fmt.Errorf("cannot mutate unsupported legacy segment %q", key)
	}
	limit := p.partLimit
	if limit == 0 {
		limit = feedstore.MaxArtifact
	}
	// Precompute how many parts are required without retaining their bodies.
	count := 0
	if err = partitionSegmentContent(content, bundleVersion(), now, limit, func(*SegmentContent) error { count++; return nil }); err != nil {
		return err
	}
	maxPart := 0
	for _, entry := range m.Segments {
		v, e := feedsegment.Parse(entry.Path)
		if e != nil {
			return e
		}
		if v.Month == parsed.Month && v.Part > maxPart {
			maxPart = v.Part
		}
	}
	var extensions map[string]json.RawMessage
	for _, entry := range m.Segments {
		if entry.Path == segmentPath(key) {
			extensions = entry.extra
			break
		}
	}
	replacement := make([]SegmentEntry, 0, count)
	index := 0
	err = partitionEncryptedSegment(content, bundleVersion(), now, p.publicKey, limit, func(part *SegmentContent, env *BundleManifest) error {
		physical := key
		if count > 1 && parsed.Part == 0 || index > 0 {
			maxPart++
			if maxPart > 999999 {
				return fmt.Errorf("segment part space exhausted")
			}
			physical = fmt.Sprintf("%s.part-%06d", parsed.Month, maxPart)
		}
		oldSHA := ""
		if physical == key {
			oldSHA = sha
		}
		checksum, e := p.putFile("output/"+segmentPath(physical), env, oldSHA, "chore: update encrypted segment")
		if e != nil {
			return e
		}
		replacement = append(replacement, SegmentEntry{extra: extensions, Path: segmentPath(physical), Checksum: checksum, BriefCount: len(part.Briefs), LastModified: now})
		if m.BriefLocations != nil {
			for _, b := range part.Briefs {
				m.BriefLocations[b.ID] = []string{physical}
			}
		}
		index++
		return nil
	})
	if err != nil {
		return err
	}
	kept := m.Segments[:0]
	for _, entry := range m.Segments {
		if entry.Path != segmentPath(key) {
			kept = append(kept, entry)
		}
	}
	m.Segments = append(kept, replacement...)
	sort.Slice(m.Segments, func(i, j int) bool { return m.Segments[i].Path < m.Segments[j].Path })
	if count > 1 && parsed.Part == 0 {
		if err = p.stageGitDelete("output/" + segmentPath(key)); err != nil {
			return err
		}
	}
	return nil
}

func physicalSegmentKey(name string) string {
	return strings.TrimSuffix(strings.TrimPrefix(name, "briefs/"), ".json")
}

// A month has one active layout. Old roots retain replaced physical URLs.
func validateSegmentLayout(entries []SegmentEntry) error {
	paths := map[string]bool{}
	layouts := map[string]bool{}
	months := map[string]bool{}
	for _, entry := range entries {
		v, err := feedsegment.Parse(entry.Path)
		if err != nil {
			return err
		}
		if paths[entry.Path] {
			return fmt.Errorf("duplicate physical segment %q", entry.Path)
		}
		paths[entry.Path] = true
		if v.Month == "" {
			continue
		}
		split := v.Part > 0
		if months[v.Month] && layouts[v.Month] != split {
			return fmt.Errorf("ambiguous monthly/part layout for %s", v.Month)
		}
		months[v.Month] = true
		layouts[v.Month] = split
	}
	return nil
}

func requireCurrentSegments(entries []SegmentEntry) error {
	if err := validateSegmentLayout(entries); err != nil {
		return err
	}
	for _, entry := range entries {
		v, _ := feedsegment.Parse(entry.Path)
		if v.Month == "" {
			return fmt.Errorf("legacy yearly segment %s requires migration before mutation", entry.Path)
		}
	}
	return nil
}

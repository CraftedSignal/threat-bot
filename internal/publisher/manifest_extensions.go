package publisher

import (
	"encoding/json"
	"fmt"
	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
	"strings"
)

// Keep unknown extension values as exact JSON, including integers beyond float64.
func manifestExtensions(raw []byte, keys ...string) (map[string]json.RawMessage, error) {
	if err := feedrelease.StrictJSON(raw); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	for field := range fields {
		for _, key := range keys {
			if field == key {
				delete(fields, field)
				break
			}
			if strings.EqualFold(field, key) {
				return nil, fmt.Errorf("ambiguous manifest field %q", field)
			}
		}
	}
	return fields, nil
}
func marshalManifestExtensions(value any, extra map[string]json.RawMessage) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	if len(extra) == 0 {
		return raw, nil
	}
	fields := map[string]json.RawMessage{}
	if err = json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	for key, value := range extra {
		fields[key] = value
	}
	return json.Marshal(fields)
}
func (m *SegmentManifest) UnmarshalJSON(raw []byte) error {
	type wire SegmentManifest
	var value wire
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	extra, err := manifestExtensions(raw, "version", "segments", "cve_meta", "changelog", "brief_locations")
	if err != nil {
		return err
	}
	*m = SegmentManifest(value)
	m.extra = extra
	return nil
}
func (m SegmentManifest) MarshalJSON() ([]byte, error) {
	type wire SegmentManifest
	return marshalManifestExtensions(wire(m), m.extra)
}
func (m *SegmentEntry) UnmarshalJSON(raw []byte) error {
	type wire SegmentEntry
	var value wire
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	extra, err := manifestExtensions(raw, "path", "checksum", "brief_count", "last_modified")
	if err != nil {
		return err
	}
	*m = SegmentEntry(value)
	m.extra = extra
	return nil
}
func (m SegmentEntry) MarshalJSON() ([]byte, error) {
	type wire SegmentEntry
	return marshalManifestExtensions(wire(m), m.extra)
}

func (m *CVEMetaEntry) UnmarshalJSON(raw []byte) error {
	type wire CVEMetaEntry
	var value wire
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	extra, err := manifestExtensions(raw, "path", "checksum", "last_epss_refresh")
	if err != nil {
		return err
	}
	*m = CVEMetaEntry(value)
	m.extra = extra
	return nil
}
func (m CVEMetaEntry) MarshalJSON() ([]byte, error) {
	type wire CVEMetaEntry
	return marshalManifestExtensions(wire(m), m.extra)
}

func (m *ChangelogEntry) UnmarshalJSON(raw []byte) error {
	type wire ChangelogEntry
	var value wire
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	extra, err := manifestExtensions(raw, "path", "since")
	if err != nil {
		return err
	}
	*m = ChangelogEntry(value)
	m.extra = extra
	return nil
}
func (m ChangelogEntry) MarshalJSON() ([]byte, error) {
	type wire ChangelogEntry
	return marshalManifestExtensions(wire(m), m.extra)
}

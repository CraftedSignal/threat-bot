package storage

// FindBySourceID preserves the canonical draft association when a later source
// revision changes its URL, title, or subject identifiers.
func (d *DB) FindBySourceID(sourceID string) ([]ContentIndexEntry, error) {
	if sourceID == "" {
		return nil, nil
	}
	return d.scanContentIndex(
		`SELECT id, cve_id, title_hash, IFNULL(fingerprint_hash, ''), IFNULL(product_fingerprint_hash, ''), IFNULL(title_norm, ''), IFNULL(content_hash, ''), IFNULL(vendor_cycle_key, ''), IFNULL(source_url_hash, ''), IFNULL(source_published_day, ''), draft_id, source_id, source, cve_context, created_at
		 FROM content_index WHERE source_id = ? ORDER BY id ASC`, sourceID,
	)
}

// FindSplunkDetectionPath finds historical commit-scoped IDs for one exact
// path. The source_id range uses the existing index; substrings avoid LIKE's
// wildcard semantics for filenames containing '_' or '%'.
func (d *DB) FindSplunkDetectionPath(path string) ([]ContentIndexEntry, error) {
	if path == "" {
		return nil, nil
	}
	return d.scanContentIndex(
		`SELECT id, cve_id, title_hash, IFNULL(fingerprint_hash, ''), IFNULL(product_fingerprint_hash, ''), IFNULL(title_norm, ''), IFNULL(content_hash, ''), IFNULL(vendor_cycle_key, ''), IFNULL(source_url_hash, ''), IFNULL(source_published_day, ''), draft_id, source_id, source, cve_context, created_at
		 FROM content_index WHERE source = 'splunk-escu' AND source_id >= 'splunk-escu:' AND source_id < 'splunk-escu;' AND substr(source_id, 21, 1) = ':' AND substr(source_id, 22) = ? ORDER BY id ASC`, path,
	)
}

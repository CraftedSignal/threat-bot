package publisher

import "fmt"

const partsDir = "output/briefs"

// releaseMemory is what earlier releases learned about published files. A Git
// blob never changes, and it either is the payload or names it by its hash. So
// what was learned about a blob holds wherever that blob is, and its payload
// does not have to be read again. Without the memory a release reads more and
// publishes the same.
type releaseMemory struct {
	parts map[string]partFacts // by Git blob
	stix  map[string]stixFacts // by month
}

// partFacts is what a release has to know about the briefs of one part.
type partFacts struct {
	blob     string
	checksum string           // as the manifest had it when the part was read
	object   *ObjectReference // where the payload is, nil when it is in Git
	briefs   []briefFacts
}

type briefFacts struct {
	id, eventID, slug, publishedAt string
	cves                           []string
}

// stixFacts is the STIX file that was last built for one month.
type stixFacts struct {
	source string // the parts it was built from
	entry  stixIndexEntry
}

func factsOf(raw BundleBrief) briefFacts {
	brief := NormalizePublicationMetadata(raw)
	facts := briefFacts{id: brief.ID, eventID: brief.EventID, slug: brief.Slug, publishedAt: brief.PublishedAt}
	for _, cve := range brief.CVEs {
		facts.cves = append(facts.cves, cve.ID)
	}
	return facts
}

// learnPart returns what is known about a part, and its content if it had to be
// read for that. The blob comes from listBlobs, which makes the release depend
// on the whole directory: if another writer changes a part now, the release
// starts again, whether it read the part or not. A part that this release
// rewrites can differ from its manifest entry or not exist yet, so only the
// others are checked against the manifest. A known part that the bucket has lost
// is read as well, which fails the release.
func (p *Publisher) learnPart(entry SegmentEntry, blob string, rewritten bool) (partFacts, *SegmentContent, error) {
	if facts, ok := p.known.parts[blob]; ok && (rewritten || facts.checksum == entry.Checksum && len(facts.briefs) == entry.BriefCount) {
		stored := facts.object == nil
		if !stored {
			var err error
			if stored, err = p.objectStored(*facts.object); err != nil {
				return partFacts{}, nil, fmt.Errorf("checking segment %s: %w", entry.Path, err)
			}
		}
		if stored {
			return facts, nil, nil
		}
	}
	var content *SegmentContent
	var err error
	facts := partFacts{}
	if rewritten {
		content, facts.blob, err = p.fetchSegment("output/" + entry.Path)
	} else {
		facts.checksum = entry.Checksum
		content, facts.blob, facts.object, err = p.fetchStoredSegment(entry)
	}
	if err != nil {
		return partFacts{}, nil, err
	}
	for _, brief := range content.Briefs {
		facts.briefs = append(facts.briefs, factsOf(brief))
	}
	if facts.blob != "" {
		if p.known.parts == nil {
			p.known.parts = make(map[string]partFacts)
		}
		p.known.parts[facts.blob] = facts
	}
	return facts, content, nil
}

// forgetParts drops what is known about parts that are no longer published.
func (m *releaseMemory) forgetParts(published map[string]string) {
	kept := make(map[string]partFacts, len(published))
	for _, blob := range published {
		if facts, ok := m.parts[blob]; ok {
			kept[blob] = facts
		}
	}
	m.parts = kept
}

// finishedSTIX returns the file an earlier release built for the month from the
// same parts. The window only ever cuts off the oldest briefs of a month, so the
// same number of briefs means the same briefs.
func (p *Publisher) finishedSTIX(month stixMonth) (entry stixIndexEntry, finished bool, err error) {
	known, ok := p.known.stix[month.name]
	if !ok || known.source != month.source || known.entry.ReportCount != month.reports {
		return stixIndexEntry{}, false, nil
	}
	_, same, err := p.holdsSTIX("site/static"+known.entry.Path, known.entry)
	if err != nil {
		return stixIndexEntry{}, false, fmt.Errorf("checking immutable STIX artifact %s: %w", known.entry.Path, err)
	}
	return known.entry, same, nil
}

func (m *releaseMemory) keepSTIX(month stixMonth, entry stixIndexEntry) {
	if m.stix == nil {
		m.stix = make(map[string]stixFacts)
	}
	m.stix[month.name] = stixFacts{source: month.source, entry: entry}
}

// holdsSTIX reports whether path exists and holds exactly the bytes of entry. A
// pointer names them by hash, so they are not downloaded, but the bucket must
// still have them: the right pointer to a lost object counts as missing.
func (p *Publisher) holdsSTIX(path string, entry stixIndexEntry) (exists, same bool, err error) {
	raw, _, err := p.fetchGitJSONFile(path)
	if err != nil || raw == nil {
		return false, false, err
	}
	ref, err := objectReference(raw)
	if err != nil {
		return false, false, err
	}
	if !entry.describes(raw, ref) {
		return true, false, nil
	}
	if ref != nil {
		if stored, err := p.objectStored(*ref); err != nil || !stored {
			return false, false, err
		}
	}
	return true, true, nil
}

// describes reports whether a file in Git is the payload of the entry, or the
// pointer to it.
func (e stixIndexEntry) describes(raw []byte, ref *ObjectReference) bool {
	if ref == nil {
		return e.SizeBytes == len(raw) && e.Checksum == "sha256:"+ComputeChecksum(raw)
	}
	return int64(e.SizeBytes) == ref.Size && e.Checksum == "sha256:"+ref.SHA256
}

package pipeline

import (
	"crypto/sha256"
	"strings"
	"sync"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// briefFacts is what a comparison with a report or another brief needs to know
// about a stored brief. Its maps are shared: callers only read them.
type briefFacts struct {
	id      string
	slug    string              // in lower case
	kind    string              // see briefKind
	product string              // see ProductFingerprint
	cves    map[string]bool     // the CVEs it lists
	vendors map[string]struct{} // see normalizedVendorSet
}

func readBriefFacts(briefYAML string) briefFacts {
	// Parsed once, decoded twice: a brief keeps its ID and slug even if
	// another part of it cannot be read.
	var doc yaml.Node
	_ = yaml.Unmarshal([]byte(briefYAML), &doc) // doc stays empty on an error
	var brief map[string]any
	if doc.Decode(&brief) != nil {
		brief = nil
	}
	var identity struct {
		ID   string `yaml:"id"`
		Slug string `yaml:"slug"`
	}
	if doc.Decode(&identity) != nil {
		identity.ID, identity.Slug = "", ""
	}
	vendors := yamlStringList(brief["affected_vendors"])
	return briefFacts{
		id:      strings.TrimSpace(identity.ID),
		slug:    strings.ToLower(strings.TrimSpace(identity.Slug)),
		kind:    briefKind(brief),
		product: ProductFingerprint(vendors, yamlStringList(brief["affected_products"])),
		cves:    briefCVEIDs(brief),
		vendors: normalizedVendorSet(vendors),
	}
}

// maxKnownBriefs bounds the briefs a Deduplicator knows, at about one KiB for
// each. A month has about 7,000.
const maxKnownBriefs = 50000

// briefFactsCache parses a stored brief once per version. Every finished brief
// is compared with all briefs of the week and its identity with those of the
// month, and some of them list a thousand CVEs: parsing them anew took twenty
// seconds for each finished brief.
type briefFactsCache struct {
	limit int
	mu    sync.Mutex
	known map[string]knownBrief // by draft ID
}

type knownBrief struct {
	text  [sha256.Size]byte
	facts briefFacts
}

// of returns the facts of the draft's present text.
func (c *briefFactsCache) of(draft *storage.Draft) briefFacts {
	text := sha256.Sum256([]byte(draft.BriefYAML))
	c.mu.Lock()
	known, ok := c.known[draft.ID]
	c.mu.Unlock()
	if ok && known.text == text {
		return known.facts
	}
	facts := readBriefFacts(draft.BriefYAML)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.known == nil {
		c.known = make(map[string]knownBrief)
	}
	if !ok && len(c.known) >= c.limit {
		for id := range c.known { // any one will do
			delete(c.known, id)
			break
		}
	}
	c.known[draft.ID] = knownBrief{text: text, facts: facts}
	return facts
}

// storedBrief is a draft as one duplicate decision reads it.
type storedBrief struct {
	draft *storage.Draft // nil if it is missing or unreadable
	facts *briefFacts    // nil until they are asked for
	thin  *bool          // see isDraftThin; nil until it is asked for
}

// live reports whether the draft can still take a report.
func (b *storedBrief) live() bool {
	return b.draft != nil && b.draft.Status != storage.StatusRejected
}

// oneDecision returns a Deduplicator that reads each draft once. The index has
// a row for every CVE and source of a brief, hundreds for the monthly brief of
// a vendor, and one decision looks at all of them.
func (d *Deduplicator) oneDecision() *Deduplicator {
	one := *d
	one.read = make(map[string]*storedBrief)
	return &one
}

func (d *Deduplicator) stored(draftID string) *storedBrief {
	if brief := d.read[draftID]; brief != nil {
		return brief
	}
	brief := &storedBrief{}
	if draft, err := d.db.GetDraft(draftID); err == nil {
		brief.draft = draft
	}
	if d.read != nil {
		d.read[draftID] = brief
	}
	return brief
}

func (d *Deduplicator) factsOf(brief *storedBrief) briefFacts {
	if brief.facts == nil {
		facts := d.facts.of(brief.draft)
		brief.facts = &facts
	}
	return *brief.facts
}

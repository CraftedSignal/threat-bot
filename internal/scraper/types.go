package scraper

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Scraper polls a single TI source for new items.
type Scraper interface {
	Name() string
	Poll(ctx context.Context, since time.Time) ([]RawItem, error)
}

// streamPoller exposes the safely consumed prefix independently of candidates.
// eligible excludes candidates already durable or complete, so overlap cannot
// pin a capped poll. It is called only for relevant discovery candidates.
type streamPoller interface {
	PollWindow(context.Context, time.Time, func(RawItem) (bool, error)) (streamWindow, error)
}
type streamWindow struct {
	Items     []RawItem
	Watermark time.Time
}

// windowedPoller is a polled source that can read less than [since, now] in
// one poll, for example when a backlog exceeds its page budget. through is the
// end of the window it read completely: the cursor advances to it, never past
// it, even when an item's own timestamps are later.
type windowedPoller interface {
	PollThrough(ctx context.Context, since time.Time) (items []RawItem, through time.Time, err error)
}

// ItemFetcher is implemented by scrapers that can fetch specific items by
// source ID. `threat-bot sources replay` uses it for sources whose polls are
// capped and so cannot replay an older window.
type ItemFetcher interface {
	FetchItems(ctx context.Context, sourceIDs []string) ([]RawItem, error)
}

// ItemLister is implemented by scrapers whose source can be asked for all it
// published since a time, also what a poll has returned before. Comparing that
// with the published briefs shows what is missing, however it got lost.
type ItemLister interface {
	ItemsSince(ctx context.Context, since time.Time) ([]RawItem, error)
}

// RawItem is a single item from a TI source.
type RawItem struct {
	SourceID string
	Source   string
	Title    string
	URL      string
	Content  string
	// RSSDuplicateBytes marks two byte-identical feed fields at the start of
	// Content. The original content remains the durable evidence and revision;
	// only newly queued model requests omit the second copy.
	RSSDuplicateBytes int `json:",omitempty" yaml:",omitempty"`
	PublishedAt       time.Time
	UpdatedAt         time.Time
	Revision          string
	Metadata          map[string]string
	Discovery         *DiscoveryContext
	SigmaRule         *SigmaRule
	// NeedsFullArticle tells the pipeline that the feed body is only an
	// excerpt even when it is long enough to look complete.
	NeedsFullArticle bool
	// BodyCVEsAreSubjects is reserved for authoritative advisory sources whose
	// article CVE references identify the disclosure itself. Generic news bodies
	// leave this false because they often mention unrelated historical CVEs.
	BodyCVEsAreSubjects bool
	// CorroborationOnly prevents a secondary aggregator from becoming the sole
	// source for a new brief. It may still enrich an incident already identified
	// by a primary or authoritative source.
	CorroborationOnly bool
	// Enriched is set once the pipeline has tried to fetch the item's full
	// article, so a second pass does not append the page again.
	Enriched bool
}

// DiscoveryContext records public-social provenance without assigning trust to
// the author. It is populated only for broad discovery candidates.
type DiscoveryContext struct {
	Platform        string
	OriginalURL     string
	DiscoveryURL    string
	Author          string
	ParentURLs      []string
	QuoteURLs       []string
	ContextComplete bool
}

// SigmaRule is a parsed Sigma detection rule.
type SigmaRule struct {
	ID             string         `yaml:"id"`
	Title          string         `yaml:"title"`
	Status         string         `yaml:"status"`
	Description    string         `yaml:"description"`
	Author         string         `yaml:"author"`
	Date           string         `yaml:"date"`
	Modified       string         `yaml:"modified"`
	Tags           []string       `yaml:"tags"`
	Level          string         `yaml:"level"`
	LogSource      SigmaLogSource `yaml:"logsource"`
	Detection      map[string]any `yaml:"detection"`
	References     []string       `yaml:"references"`
	FalsePositives []string       `yaml:"falsepositives"`
}

type SigmaLogSource struct {
	Category string `yaml:"category"`
	Product  string `yaml:"product"`
	Service  string `yaml:"service"`
}

// MITRETechniques extracts technique IDs from Sigma tags (e.g., attack.t1059.003).
func (s *SigmaRule) MITRETechniques() []string {
	var techniques []string
	for _, tag := range s.Tags {
		if len(tag) > 7 && tag[:7] == "attack." {
			rest := tag[7:]
			if len(rest) >= 2 && (rest[0] == 't' || rest[0] == 'T') {
				techniques = append(techniques, strings.ToUpper(rest[:1])+rest[1:])
			}
		}
	}
	return techniques
}

// MITRETactics extracts tactic names from Sigma tags (e.g., attack.execution).
func (s *SigmaRule) MITRETactics() []string {
	var tactics []string
	for _, tag := range s.Tags {
		if len(tag) > 7 && tag[:7] == "attack." {
			rest := tag[7:]
			if len(rest) == 0 || rest[0] == 't' || rest[0] == 'T' {
				continue
			}
			tactics = append(tactics, rest)
		}
	}
	return tactics
}

// ContentRevision identifies the fetched evidence before enrichment. An explicit
// revision is preserved across pipeline-owned enrichment and retries.
func (r RawItem) ContentRevision() string {
	if r.Revision != "" {
		return r.Revision
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(r.EvidenceRevision()+"\x00"+r.UpdatedAt.UTC().Format(time.RFC3339Nano))))
}

// EvidenceRevision ignores delivery clocks. Missing feed dates are synthesized
// at poll time and must never turn identical evidence into a new AI job.
func (r RawItem) EvidenceRevision() string {
	r.Revision = ""
	r.RSSDuplicateBytes = 0
	r.PublishedAt = time.Time{}
	r.UpdatedAt = time.Time{}
	r.Enriched = false
	b, _ := json.Marshal(r)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// MarshalYAML stores the text of an item exactly. The text of a feed entry
// without a description starts with line breaks, and yaml.v3 drops the first one
// when it writes such text as a block. Every save then changed the evidence, and
// saved work no longer matched its item.
func (r RawItem) MarshalYAML() (any, error) {
	type stored RawItem
	if !strings.HasPrefix(r.Content, "\n") {
		return stored(r), nil
	}
	content := r.Content
	r.Content = ""
	var node yaml.Node
	if err := node.Encode(stored(r)); err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == "content" {
			*node.Content[i+1] = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: content}
			return &node, nil
		}
	}
	return nil, fmt.Errorf("storing item %s: no content field", r.SourceID)
}

// ModelContent drops a verified duplicate feed field while preserving all
// other evidence, including content appended by article enrichment. Legacy
// queued candidates have no marker and retain their original request keys.
func (r RawItem) ModelContent() string {
	n := r.RSSDuplicateBytes
	if n <= 0 || n > (len(r.Content)-2)/2 || r.Content[n:n+2] != "\n\n" || r.Content[:n] != r.Content[n+2:n+2+n] {
		return r.Content
	}
	return r.Content[:n] + r.Content[n+2+n:]
}

// itemFreshness uses upstream correction time without rewriting publication history.
func itemFreshness(item RawItem) time.Time {
	if item.UpdatedAt.After(item.PublishedAt) {
		return item.UpdatedAt
	}
	return item.PublishedAt
}

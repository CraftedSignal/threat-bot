package scraper

import (
	"encoding/json"
	"fmt"
	"time"
)

// PublishedBefore reports whether the runner skips the item as older than the
// cutoff of its lookback. An item without a publication date is not.
func PublishedBefore(item RawItem, cutoff time.Time) bool {
	return !item.PublishedAt.IsZero() && item.PublishedAt.Before(cutoff)
}

// ReadKeptItem reads the copy kept with an item's quarantine. The copy can be
// replayed when err is nil and tooOld is false: it decodes, it is of this item,
// and it was not published before the cutoff. The runner skips by the later of
// PublishedAt and UpdatedAt, so this is at least as strict.
func ReadKeptItem(itemJSON, sourceID string, cutoff time.Time) (item RawItem, tooOld bool, err error) {
	if err := json.Unmarshal([]byte(itemJSON), &item); err != nil {
		return RawItem{}, false, fmt.Errorf("decoding the kept copy: %w", err)
	}
	if item.SourceID != sourceID {
		return RawItem{}, false, fmt.Errorf("the kept copy is of another item, %q", item.SourceID)
	}
	return item, PublishedBefore(item, cutoff), nil
}

package scraper

import (
	"encoding/json"
	"fmt"
	"time"
)

// TooOldToReplay reports whether a replay of the item would be lost at the
// cutoff of the lookback: it was published before the cutoff, or the runner
// would skip it, which goes by the later of the publication and the update
// date. An item without a date is not too old.
func TooOldToReplay(item RawItem, cutoff time.Time) bool {
	if !item.PublishedAt.IsZero() && item.PublishedAt.Before(cutoff) {
		return true
	}
	fresh := itemFreshness(item)
	return !fresh.IsZero() && fresh.Before(cutoff)
}

// ReadKeptItem reads the copy kept with an item's quarantine. The copy can be
// replayed when err is nil and tooOld is false: it decodes, it is of this item,
// and TooOldToReplay does not hold for it at the cutoff.
func ReadKeptItem(itemJSON, sourceID string, cutoff time.Time) (item RawItem, tooOld bool, err error) {
	if err := json.Unmarshal([]byte(itemJSON), &item); err != nil {
		return RawItem{}, false, fmt.Errorf("decoding the kept copy: %w", err)
	}
	if item.SourceID != sourceID {
		return RawItem{}, false, fmt.Errorf("the kept copy is of another item, %q", item.SourceID)
	}
	return item, TooOldToReplay(item, cutoff), nil
}

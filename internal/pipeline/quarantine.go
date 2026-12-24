package pipeline

import (
	"encoding/json"

	"github.com/craftedsignal/threat-bot/internal/scraper"
)

// quarantine records that the pipeline stopped on an item and keeps the item
// itself, as the pipeline last read it. `sources replay` falls back on that
// copy when the source no longer returns the item, so a fix that comes later
// can still be applied to the item it was made for. An item that cannot be
// encoded is quarantined without a copy.
func (p *Pipeline) quarantine(item scraper.RawItem, rawOutput, reason string) error {
	itemJSON, _ := json.Marshal(item)
	if err := p.db.KeepQuarantinedItem(item.SourceID, string(itemJSON)); err != nil {
		return err
	}
	return p.db.QuarantinePipelineItem(item.SourceID, item.Source, item.Title, rawOutput, reason)
}

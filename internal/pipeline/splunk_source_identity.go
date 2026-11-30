package pipeline

import (
	"encoding/hex"
	"strings"
)

// The historical ID embeds a commit. Match only well-formed Splunk detection
// paths, keeping the commit-scoped ID itself intact for existing checkpoints.
func splunkDetectionSourcePath(source, sourceID string) (string, bool) {
	if source != "splunk-escu" {
		return "", false
	}
	parts := strings.SplitN(sourceID, ":", 3)
	if len(parts) != 3 || parts[0] != source || len(parts[1]) != 8 || !strings.HasPrefix(parts[2], "detections/") {
		return "", false
	}
	if _, err := hex.DecodeString(parts[1]); err != nil {
		return "", false
	}
	return parts[2], true
}

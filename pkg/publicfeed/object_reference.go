package publicfeed

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// MaxObjectBytes bounds immutable feed payloads to the supported feed file size.
const MaxObjectBytes = 100 << 20

const FeedObjectType = "craftedsignal.feed-object"

// ObjectReference replaces a large Git file with an immutable GCS object.
// Checksums in the segment manifest cover the referenced bytes, not this ref.
// Objects contain encrypted feed JSON or public STIX JSON, with identical bytes.
type ObjectReference struct {
	Type    string `json:"type"`
	Version int    `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

var objectBucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$`)
var objectPrefixPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*$`)

// ValidateObjectStorage rejects invalid locations before any credentials or
// network activity. References can only direct authenticated requests to GCS.
func ValidateObjectStorage(bucket, prefix string) error {
	if bucket == "" {
		if prefix != "" {
			return fmt.Errorf("object_prefix requires object_bucket")
		}
		return nil
	}
	if !objectBucketPattern.MatchString(bucket) {
		return fmt.Errorf("object_bucket must be a GCS bucket name")
	}
	if prefix != "" && !objectPrefixPattern.MatchString(prefix) {
		return fmt.Errorf("object_prefix must be slash-separated letters, digits, underscores or hyphens")
	}
	return nil
}

func (r ObjectReference) Validate() error {
	digest, err := hex.DecodeString(r.SHA256)
	if r.Type != FeedObjectType || r.Version != 1 || err != nil || len(digest) != 32 || r.SHA256 != strings.ToLower(r.SHA256) || r.Size <= 0 || r.Size > MaxObjectBytes {
		return fmt.Errorf("invalid feed object reference metadata")
	}
	u, err := url.Parse(r.URL)
	if err != nil || u.Scheme != "https" || u.Host != "storage.googleapis.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" {
		return fmt.Errorf("feed object URL must use the canonical HTTPS GCS host")
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) < 3 || !objectBucketPattern.MatchString(parts[0]) || !strings.HasSuffix(u.Path, "/"+r.SHA256+".json") {
		return fmt.Errorf("feed object URL is not content addressed")
	}
	if !objectPrefixPattern.MatchString(strings.Join(parts[1:len(parts)-1], "/")) {
		return fmt.Errorf("invalid feed object prefix")
	}
	return nil
}

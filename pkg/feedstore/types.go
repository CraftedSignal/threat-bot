package feedstore

import "errors"

const (
	MaxMetadata     = 1 << 20
	MaxShard        = 4 << 20
	MaxArtifact     = 50 << 20
	MaxShardEntries = 100000
)

type Namespace string

const (
	Feed Namespace = "feed"
	Web  Namespace = "web"
)

type Ref struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}
type Entry struct {
	Ref       Ref    `json:"ref"`
	MediaType string `json:"media_type"`
	Kind      string `json:"kind"`
}
type Head struct {
	Schema    string    `json:"schema"`
	Namespace Namespace `json:"namespace"`
	Sequence  uint64    `json:"sequence"`
	Root      Ref       `json:"root"`
}
type Operation struct {
	ID            string `json:"id"`
	PayloadSHA256 string `json:"payload_sha256"`
}
type Source struct {
	Sequence uint64 `json:"sequence"`
	Root     Ref    `json:"root"`
}
type Root struct {
	Schema    string         `json:"schema"`
	Namespace Namespace      `json:"namespace"`
	Sequence  uint64         `json:"sequence"`
	Previous  *Ref           `json:"previous"`
	Operation Operation      `json:"operation"`
	Source    *Source        `json:"source"`
	Shards    map[string]Ref `json:"shards"`
}
type Shard struct {
	Schema    string           `json:"schema"`
	Namespace Namespace        `json:"namespace"`
	Index     string           `json:"index"`
	Entries   map[string]Entry `json:"entries"`
}
type Change struct {
	Path      string
	Data      []byte
	MediaType string
	Kind      string
	Entry     *Entry
	Delete    bool
}
type CommitOutcome struct {
	Status   string
	Root     Ref
	Sequence uint64
}

var (
	ErrNotFound  = errors.New("feedstore: not found")
	ErrConflict  = errors.New("feedstore: conflict")
	ErrUnknown   = errors.New("feedstore: outcome unknown")
	ErrOperation = errors.New("feedstore: operation identity reused with different payload")
)

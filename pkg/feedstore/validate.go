package feedstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf8"
)

func validHash(h string) bool {
	if len(h) != 64 || strings.ToLower(h) != h {
		return false
	}
	_, e := hex.DecodeString(h)
	return e == nil
}
func validRef(r Ref, limit int64) error {
	if !validHash(r.SHA256) || r.Size < 0 || r.Size > limit {
		return fmt.Errorf("invalid reference")
	}
	return nil
}
func refFor(b []byte) Ref { h := sha256.Sum256(b); return Ref{hex.EncodeToString(h[:]), int64(len(b))} }
func verify(r Ref, b []byte, limit int64) error {
	if err := validRef(r, limit); err != nil {
		return err
	}
	if refFor(b) != r {
		return fmt.Errorf("content mismatch")
	}
	return nil
}
func validPath(p string) error {
	if p == "" || len(p) > 4096 || !utf8.ValidString(p) || strings.ContainsAny(p, "\\\x00") || strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return fmt.Errorf("invalid path %q", p)
	}
	for _, c := range p {
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("invalid control in path")
		}
	}
	for _, s := range strings.Split(p, "/") {
		if s == "." || s == ".." || s == "" {
			return fmt.Errorf("invalid path")
		}
	}
	return nil
}
func shardIndex(p string) string { h := sha256.Sum256([]byte(p)); return hex.EncodeToString(h[:1]) }
func namespace(n Namespace) error {
	if n != Feed && n != Web {
		return fmt.Errorf("invalid namespace")
	}
	return nil
}
func validateEntry(e Entry, n Namespace) error {
	if err := validRef(e.Ref, MaxArtifact); err != nil {
		return err
	}
	if e.MediaType == "" || strings.ContainsAny(e.MediaType, "\r\n\x00") {
		return fmt.Errorf("invalid media type")
	}
	if n == Feed && (e.Kind == "encrypted-envelope" || e.Kind == "public-input" || e.Kind == "public-stix" || e.Kind == "feed-metadata") || n == Web && e.Kind == "rendered-asset" {
		return nil
	}
	return fmt.Errorf("invalid kind")
}
func validateHead(h Head, n Namespace) error {
	if namespace(n) != nil || h.Schema != "feedstore-head-v1" || h.Namespace != n || h.Sequence == 0 {
		return fmt.Errorf("invalid head")
	}
	return validRef(h.Root, MaxMetadata)
}
func validateRoot(r Root, n Namespace) error {
	if namespace(n) != nil || r.Schema != "feedstore-root-v1" || r.Namespace != n || r.Sequence == 0 || r.Operation.ID == "" || len(r.Operation.ID) > 256 || !validHash(r.Operation.PayloadSHA256) || r.Shards == nil {
		return fmt.Errorf("invalid root")
	}
	if r.Sequence == 1 {
		if r.Previous != nil {
			return fmt.Errorf("invalid genesis")
		}
	} else if r.Previous == nil || validRef(*r.Previous, MaxMetadata) != nil {
		return fmt.Errorf("invalid parent")
	}
	if n == Feed && r.Source != nil || n == Web && (r.Source == nil || r.Source.Sequence == 0 || validRef(r.Source.Root, MaxMetadata) != nil) {
		return fmt.Errorf("invalid source")
	}
	for k, v := range r.Shards {
		if len(k) != 2 || strings.ToLower(k) != k {
			return fmt.Errorf("invalid shard index")
		}
		if _, err := hex.DecodeString(k); err != nil {
			return err
		}
		if validRef(v, MaxShard) != nil {
			return fmt.Errorf("invalid shard ref")
		}
	}
	return nil
}
func validateShard(s Shard, n Namespace, index string) error {
	if len(s.Entries) > MaxShardEntries {
		return fmt.Errorf("shard entry count exceeded")
	}
	if s.Schema != "feedstore-shard-v1" || s.Namespace != n || s.Index != index || s.Entries == nil {
		return fmt.Errorf("invalid shard")
	}
	for p, e := range s.Entries {
		if validPath(p) != nil || shardIndex(p) != index || validateEntry(e, n) != nil {
			return fmt.Errorf("invalid shard entry %q", p)
		}
	}
	return nil
}

// tokenWalk rejects duplicate keys at every nesting level before typed decoding.
func tokenWalk(d *json.Decoder) error {
	t, e := d.Token()
	if e != nil {
		return e
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return e
			}
			s, ok := k.(string)
			if !ok || seen[s] {
				return fmt.Errorf("duplicate key")
			}
			seen[s] = true
			if e = tokenWalk(d); e != nil {
				return e
			}
		}
		_, e = d.Token()
		return e
	case json.Delim('['):
		for d.More() {
			if e = tokenWalk(d); e != nil {
				return e
			}
		}
		_, e = d.Token()
		return e
	}
	return nil
}
func decode(b []byte, v any, limit int) error {
	if len(b) > limit || !utf8.Valid(b) {
		return fmt.Errorf("invalid metadata size/encoding")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if err := tokenWalk(d); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing data")
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	canonical, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if !bytes.Equal(b, canonical) {
		return fmt.Errorf("noncanonical metadata or missing fields")
	}
	return nil
}

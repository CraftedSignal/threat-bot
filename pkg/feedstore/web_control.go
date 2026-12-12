package feedstore

import (
	"context"
	"encoding/json"
	"fmt"
)

// MaxWebControl is an application control-record bound, independent of public
// artifact bounds. Records are private, immutable, and must not be garbage
// collected while referenced by any Web root or publication journal.
const MaxWebControl = 64 * MaxShard

const webControlPrefix = "private-control/web-publication/"

type webControlManifest struct {
	Schema string `json:"schema"`
	Recipe Ref    `json:"recipe"`
	Chunks []Ref  `json:"chunks"`
}

// WriteWebControl seals canonical application recipe bytes in the same backend,
// outside every public catalog. Existing credentials may lack this private
// prefix: permission failure holds publication, with no public-path fallback.
func (s *Store) WriteWebControl(ctx context.Context, raw []byte) (Ref, error) {
	if len(raw) == 0 || len(raw) > MaxWebControl {
		return Ref{}, fmt.Errorf("web control size out of bounds")
	}
	ref := refFor(raw)
	manifest := webControlManifest{Schema: "web-control-v1", Recipe: ref}
	seen := map[Ref]bool{}
	for offset := 0; offset < len(raw); offset += MaxShard {
		end := offset + MaxShard
		if end > len(raw) {
			end = len(raw)
		}
		chunk := raw[offset:end]
		r := refFor(chunk)
		if seen[r] {
			return Ref{}, fmt.Errorf("duplicate control chunk")
		}
		seen[r] = true
		if e := s.immutable(ctx, webControlPrefix+"chunks/sha256/"+r.SHA256, chunk, MaxShard); e != nil {
			return Ref{}, e
		}
		manifest.Chunks = append(manifest.Chunks, r)
	}
	b, e := json.Marshal(manifest)
	if e != nil {
		return Ref{}, e
	}
	return ref, s.immutable(ctx, webControlPrefix+"recipes/sha256/"+ref.SHA256+".json", b, MaxMetadata)
}

// ReadWebControl discovers a recipe directly from a Web root's operation payload
// digest. No local journal or recursive previous-recipe embedding is required.
func (s *Store) ReadWebControl(ctx context.Context, digest string) (Ref, []byte, error) {
	if !validHash(digest) {
		return Ref{}, nil, fmt.Errorf("invalid control digest")
	}
	b, _, e := s.get(ctx, webControlPrefix+"recipes/sha256/"+digest+".json", MaxMetadata)
	if e != nil {
		return Ref{}, nil, e
	}
	var m webControlManifest
	if e = decode(b, &m, MaxMetadata); e != nil {
		return Ref{}, nil, e
	}
	if m.Schema != "web-control-v1" || m.Recipe.SHA256 != digest || validRef(m.Recipe, MaxWebControl) != nil || m.Recipe.Size == 0 || len(m.Chunks) == 0 || len(m.Chunks) > 64 {
		return Ref{}, nil, fmt.Errorf("invalid control manifest")
	}
	var size int64
	seen := map[Ref]bool{}
	for i, r := range m.Chunks {
		if validRef(r, MaxShard) != nil || r.Size == 0 || seen[r] || i < len(m.Chunks)-1 && r.Size != MaxShard {
			return Ref{}, nil, fmt.Errorf("invalid control chunk")
		}
		seen[r] = true
		size += r.Size
	}
	if size != m.Recipe.Size {
		return Ref{}, nil, fmt.Errorf("control chunk length mismatch")
	}
	raw := make([]byte, 0, int(size))
	for _, r := range m.Chunks {
		chunk, _, err := s.get(ctx, webControlPrefix+"chunks/sha256/"+r.SHA256, MaxShard)
		if err != nil {
			return Ref{}, nil, err
		}
		if err = verify(r, chunk, MaxShard); err != nil {
			return Ref{}, nil, err
		}
		raw = append(raw, chunk...)
	}
	if e = verify(m.Recipe, raw, MaxWebControl); e != nil {
		return Ref{}, nil, e
	}
	return m.Recipe, raw, nil
}

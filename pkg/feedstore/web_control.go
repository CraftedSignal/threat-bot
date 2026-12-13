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

// ReadWebArtifact verifies one already staged public Web artifact without
// claiming that any candidate root has been committed. Private controls cannot
// be addressed through this method.
func (s *Store) ReadWebArtifact(ctx context.Context, entry Entry) ([]byte, error) {
	if e := validateEntry(entry, Web); e != nil {
		return nil, e
	}
	b, _, e := s.get(ctx, objectName(Web, entry.Ref), MaxArtifact)
	if e == nil {
		e = verify(entry.Ref, b, MaxArtifact)
	}
	return b, e
}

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

// WebOperationBinding makes a sealed recipe recoverable by a known operation ID
// even before a CAS fence exists and after loss of a coordinator's local DB.
type WebOperationBinding struct {
	Schema          string `json:"schema"`
	OperationID     string `json:"operation_id"`
	Recipe          Ref    `json:"recipe"`
	AuthoritySHA256 string `json:"authority_sha256"`
}

func webOperationName(id string) string {
	return webControlPrefix + "operations/sha256/" + refFor([]byte(id)).SHA256 + ".json"
}
func validWebOperation(b WebOperationBinding) bool {
	return b.Schema == "web-operation-v1" && b.OperationID != "" && len(b.OperationID) <= 256 && validRef(b.Recipe, MaxWebControl) == nil && b.Recipe.Size > 0 && validHash(b.AuthoritySHA256)
}

// SealWebOperation is create-only with exact verified readback, including when
// the upload response is lost. No absence is interpreted as cancellation proof.
func (s *Store) SealWebOperation(ctx context.Context, id string, recipe Ref, authority string) error {
	binding := WebOperationBinding{Schema: "web-operation-v1", OperationID: id, Recipe: recipe, AuthoritySHA256: authority}
	if !validWebOperation(binding) {
		return fmt.Errorf("invalid web operation binding")
	}
	raw, e := json.Marshal(binding)
	if e != nil {
		return e
	}
	writeErr := s.put(ctx, webOperationName(id), raw, 0)
	got, readErr := s.ReadWebOperation(ctx, id)
	if readErr != nil {
		return fmt.Errorf("web operation seal/readback: %v: %w", writeErr, readErr)
	}
	if got != binding {
		return ErrOperation
	}
	return nil
}
func (s *Store) ReadWebOperation(ctx context.Context, id string) (WebOperationBinding, error) {
	var binding WebOperationBinding
	if id == "" || len(id) > 256 {
		return binding, fmt.Errorf("invalid operation identity")
	}
	raw, _, e := s.get(ctx, webOperationName(id), MaxMetadata)
	if e != nil {
		return binding, e
	}
	if e = decode(raw, &binding, MaxMetadata); e != nil {
		return binding, e
	}
	if !validWebOperation(binding) || binding.OperationID != id {
		return binding, fmt.Errorf("invalid web operation binding")
	}
	return binding, nil
}

package feedstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

func prefix(n Namespace) string            { return "public-catalog/" + string(n) + "/" }
func objectName(n Namespace, r Ref) string { return prefix(n) + "objects/sha256/" + r.SHA256 }
func metadataName(n Namespace, r Ref) string {
	return prefix(n) + "snapshots/sha256/" + r.SHA256 + ".json"
}
func (s *Store) ReadHead(ctx context.Context, n Namespace) (Head, int64, error) {
	var h Head
	if e := namespace(n); e != nil {
		return h, 0, e
	}
	b, g, e := s.get(ctx, prefix(n)+"head/current.json", MaxMetadata)
	if e != nil {
		return h, 0, e
	}
	if e = decode(b, &h, MaxMetadata); e == nil {
		e = validateHead(h, n)
	}
	if e == nil {
		var root Root
		root, e = s.ReadRoot(ctx, n, h.Root)
		if errors.Is(e, ErrNotFound) {
			e = fmt.Errorf("head references missing root")
		}
		if e == nil && root.Sequence != h.Sequence {
			e = fmt.Errorf("head sequence mismatch")
		}
	}
	return h, g, e
}
func (s *Store) readMetadata(ctx context.Context, n Namespace, r Ref, limit int, v any) error {
	if e := validRef(r, int64(limit)); e != nil {
		return e
	}
	b, _, e := s.get(ctx, metadataName(n, r), limit)
	if e != nil {
		return e
	}
	if e = verify(r, b, int64(limit)); e != nil {
		return e
	}
	return decode(b, v, limit)
}
func (s *Store) ReadRoot(ctx context.Context, n Namespace, r Ref) (Root, error) {
	var root Root
	if e := namespace(n); e != nil {
		return root, e
	}
	e := s.readMetadata(ctx, n, r, MaxMetadata, &root)
	if e == nil {
		e = validateRoot(root, n)
	}
	return root, e
}
func (s *Store) Walk(ctx context.Context, n Namespace, r Ref, maxEntries int) (map[string]Entry, error) {
	root, e := s.ReadRoot(ctx, n, r)
	if e != nil {
		return nil, e
	}
	if maxEntries <= 0 {
		return nil, fmt.Errorf("invalid entry cap")
	}
	out := map[string]Entry{}
	for k, ref := range root.Shards {
		var shard Shard
		if e = s.readMetadata(ctx, n, ref, MaxShard, &shard); e != nil {
			return nil, e
		}
		if e = validateShard(shard, n, k); e != nil {
			return nil, e
		}
		for p, v := range shard.Entries {
			if _, ok := out[p]; ok {
				return nil, fmt.Errorf("duplicate path")
			}
			if len(out) >= maxEntries {
				return nil, fmt.Errorf("entry cap exceeded")
			}
			out[p] = v
		}
	}
	return out, nil
}

// Lookup verifies one root and selected shard without fetching the artifact.
func (s *Store) Lookup(ctx context.Context, n Namespace, r Ref, p string) (Entry, error) {
	var z Entry
	if e := validPath(p); e != nil {
		return z, e
	}
	root, e := s.ReadRoot(ctx, n, r)
	if e != nil {
		return z, e
	}
	idx := shardIndex(p)
	sr, ok := root.Shards[idx]
	if !ok {
		return z, ErrNotFound
	}
	var sh Shard
	if e = s.readMetadata(ctx, n, sr, MaxShard, &sh); e != nil {
		return z, e
	}
	if e = validateShard(sh, n, idx); e != nil {
		return z, e
	}
	entry, ok := sh.Entries[p]
	if !ok {
		return z, ErrNotFound
	}
	return entry, nil
}
func (s *Store) Resolve(ctx context.Context, n Namespace, r Ref, p string) (Entry, []byte, error) {
	entry, e := s.Lookup(ctx, n, r, p)
	if e != nil {
		return Entry{}, nil, e
	}
	b, _, e := s.get(ctx, objectName(n, entry.Ref), MaxArtifact)
	if e == nil {
		e = verify(entry.Ref, b, MaxArtifact)
	}
	return entry, b, e
}
func (s *Store) writeMetadata(ctx context.Context, n Namespace, v any, limit int) (Ref, error) {
	b, e := json.Marshal(v)
	if e != nil {
		return Ref{}, e
	}
	if len(b) > limit {
		return Ref{}, fmt.Errorf("metadata too large")
	}
	r := refFor(b)
	return r, s.immutable(ctx, metadataName(n, r), b, limit)
}
func (s *Store) Commit(ctx context.Context, n Namespace, base *Head, generation int64, op Operation, source *Source, changes []Change) (CommitOutcome, error) {
	var zero CommitOutcome
	if e := namespace(n); e != nil {
		return zero, e
	}
	if op.ID == "" || len(op.ID) > 256 || !validHash(op.PayloadSHA256) {
		return zero, fmt.Errorf("invalid operation")
	}
	existing, fenceErr := s.readFence(ctx, n, op.ID)
	if fenceErr != nil && !errors.Is(fenceErr, ErrNotFound) {
		return CommitOutcome{Status: "unknown"}, fmt.Errorf("%w: fence: %v", ErrUnknown, fenceErr)
	}
	hasFence := fenceErr == nil
	if hasFence {
		if existing.Operation != op || existing.BaseGeneration != generation || (existing.Base == nil) != (base == nil) || base != nil && *existing.Base != base.Root {
			return CommitOutcome{Status: "conflict"}, ErrOperation
		}
		return s.Resume(ctx, n, op, 10000)
	}
	head, g, e := s.ReadHead(ctx, n)
	if errors.Is(e, ErrNotFound) {
		if base != nil || generation != 0 {
			return CommitOutcome{Status: "conflict"}, ErrConflict
		}
	} else if e != nil {
		return zero, e
	} else if base == nil || *base != head || generation != g {
		f, fe := s.readFence(ctx, n, op.ID)
		if fe == nil {
			if f.Operation != op || f.BaseGeneration != generation || (f.Base == nil) != (base == nil) || base != nil && *f.Base != base.Root {
				return CommitOutcome{Status: "conflict"}, ErrOperation
			}
			return s.Resume(ctx, n, op, 10000)
		}
		if !errors.Is(fe, ErrNotFound) {
			return CommitOutcome{Status: "unknown"}, fmt.Errorf("%w: %v", ErrUnknown, fe)
		}
		return CommitOutcome{Status: "conflict"}, ErrConflict
	}

	if n == Web {
		if source == nil {
			return zero, fmt.Errorf("missing source")
		}
		sr, e := s.ReadRoot(ctx, Feed, source.Root)
		if e != nil || sr.Sequence != source.Sequence {
			return zero, fmt.Errorf("invalid source")
		}
		if base != nil {
			old, e := s.ReadRoot(ctx, n, base.Root)
			if e != nil {
				return zero, e
			}
			if old.Source.Sequence > source.Sequence {
				return CommitOutcome{Status: "conflict"}, ErrConflict
			}
		}
	} else if source != nil {
		return zero, fmt.Errorf("unexpected source")
	}
	seq := uint64(1)
	var prev *Ref
	oldRefs := map[string]Ref{}
	if base != nil {
		old, e := s.ReadRoot(ctx, n, base.Root)
		if e != nil {
			return zero, e
		}
		if old.Sequence != base.Sequence {
			return zero, fmt.Errorf("head sequence mismatch")
		}
		oldRefs = old.Shards
		seq = base.Sequence + 1
		if seq == 0 {
			return zero, fmt.Errorf("sequence overflow")
		}
		p := base.Root
		prev = &p
	}
	grouped := map[string][]Change{}
	seen := map[string]bool{}
	for _, c := range changes {
		if e = validPath(c.Path); e != nil {
			return zero, e
		}
		if seen[c.Path] {
			return zero, fmt.Errorf("duplicate change")
		}
		seen[c.Path] = true
		idx := shardIndex(c.Path)
		grouped[idx] = append(grouped[idx], c)
	}
	refs := map[string]Ref{}
	for i := 0; i < 256; i++ {
		idx := fmt.Sprintf("%02x", i)
		entries := map[string]Entry{}
		if oldRef, ok := oldRefs[idx]; ok {
			var sh Shard
			if e = s.readMetadata(ctx, n, oldRef, MaxShard, &sh); e != nil {
				return zero, e
			}
			if e = validateShard(sh, n, idx); e != nil {
				return zero, e
			}
			entries = sh.Entries
			if len(grouped[idx]) == 0 {
				refs[idx] = oldRef
				continue
			}
		}
		for _, c := range grouped[idx] {
			if c.Delete {
				delete(entries, c.Path)
				continue
			}
			var entry Entry
			if c.Entry != nil {
				if c.Data != nil || c.MediaType != "" || c.Kind != "" {
					return zero, fmt.Errorf("ambiguous change")
				}
				entry = *c.Entry
			} else {
				entry = Entry{Ref: refFor(c.Data), MediaType: c.MediaType, Kind: c.Kind}
				if e = validateEntry(entry, n); e != nil {
					return zero, e
				}
				if e = s.immutable(ctx, objectName(n, entry.Ref), c.Data, MaxArtifact); e != nil {
					return zero, e
				}
			}
			if e = validateEntry(entry, n); e != nil {
				return zero, e
			}
			b, _, err := s.get(ctx, objectName(n, entry.Ref), MaxArtifact)
			if err != nil {
				return zero, err
			}
			if err = verify(entry.Ref, b, MaxArtifact); err != nil {
				return zero, err
			}
			entries[c.Path] = entry
		}
		if len(entries) > MaxShardEntries {
			return zero, fmt.Errorf("shard entry count exceeded")
		}
		if len(entries) > 0 {
			refs[idx], e = s.writeMetadata(ctx, n, Shard{Schema: "feedstore-shard-v1", Namespace: n, Index: idx, Entries: entries}, MaxShard)
			if e != nil {
				return zero, e
			}
		}
	}

	root := Root{Schema: "feedstore-root-v1", Namespace: n, Sequence: seq, Previous: prev, Operation: op, Source: source, Shards: refs}
	if e = validateRoot(root, n); e != nil {
		return zero, e
	}
	rr, e := s.writeMetadata(ctx, n, root, MaxMetadata)
	if e != nil {
		return zero, e
	}
	fence := operationFence{Schema: "feedstore-operation-v1", Namespace: n, Operation: op, Base: prev, BaseGeneration: generation, Candidate: rr, Sequence: seq}
	_, e = s.sealFence(ctx, n, fence)
	if e != nil {
		return CommitOutcome{Status: "unknown", Root: rr, Sequence: seq}, e
	}
	h := Head{Schema: "feedstore-head-v1", Namespace: n, Sequence: seq, Root: rr}
	b, _ := json.Marshal(h)
	e = s.put(ctx, prefix(n)+"head/current.json", b, generation)
	if errors.Is(e, ErrConflict) {
		return s.Reconcile(ctx, n, op, rr, 10000)
	}
	if e != nil {
		return CommitOutcome{Status: "unknown", Root: rr, Sequence: seq}, fmt.Errorf("%w: %v", ErrUnknown, e)
	}
	return CommitOutcome{Status: "committed", Root: rr, Sequence: seq}, nil
}

// Stage uploads and verifies one bounded immutable artifact.
func (s *Store) Stage(ctx context.Context, n Namespace, kind, mediaType string, body io.Reader) (Entry, error) {
	var z Entry
	if e := namespace(n); e != nil {
		return z, e
	}
	b, e := io.ReadAll(io.LimitReader(body, MaxArtifact+1))
	if e != nil {
		return z, e
	}
	entry := Entry{Ref: refFor(b), MediaType: mediaType, Kind: kind}
	if e = validateEntry(entry, n); e != nil {
		return z, e
	}
	if e = s.immutable(ctx, objectName(n, entry.Ref), b, MaxArtifact); e != nil {
		return z, e
	}
	return entry, nil
}

// WalkShards processes at most one bounded shard at a time.
func (s *Store) WalkShards(ctx context.Context, n Namespace, r Ref, visit func(string, map[string]Entry) error) error {
	root, e := s.ReadRoot(ctx, n, r)
	if e != nil {
		return e
	}
	for i := 0; i < 256; i++ {
		idx := fmt.Sprintf("%02x", i)
		ref, ok := root.Shards[idx]
		if !ok {
			continue
		}
		var sh Shard
		if e = s.readMetadata(ctx, n, ref, MaxShard, &sh); e != nil {
			return e
		}
		if e = validateShard(sh, n, idx); e != nil {
			return e
		}
		if e = visit(idx, sh.Entries); e != nil {
			return e
		}
	}
	return nil
}

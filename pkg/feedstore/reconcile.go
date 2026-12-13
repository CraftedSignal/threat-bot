package feedstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

type operationFence struct {
	Schema         string    `json:"schema"`
	Namespace      Namespace `json:"namespace"`
	Operation      Operation `json:"operation"`
	Base           *Ref      `json:"base"`
	BaseGeneration int64     `json:"base_generation"`
	Candidate      Ref       `json:"candidate"`
	Sequence       uint64    `json:"sequence"`
}

func fenceName(n Namespace, id string) string {
	return prefix(n) + "operations/sha256/" + refFor([]byte(id)).SHA256 + ".json"
}
func (s *Store) readFence(ctx context.Context, n Namespace, id string) (operationFence, error) {
	var f operationFence
	if namespace(n) != nil || id == "" || len(id) > 256 {
		return f, fmt.Errorf("invalid fence identity")
	}
	b, _, e := s.get(ctx, fenceName(n, id), MaxMetadata)
	if e != nil {
		return f, e
	}
	if e = decode(b, &f, MaxMetadata); e != nil {
		return f, e
	}
	if f.Schema != "feedstore-operation-v1" || f.Namespace != n || f.Operation.ID != id || !validHash(f.Operation.PayloadSHA256) || validRef(f.Candidate, MaxMetadata) != nil || f.Sequence == 0 {
		return f, fmt.Errorf("invalid fence")
	}
	if f.Base == nil {
		if f.BaseGeneration != 0 || f.Sequence != 1 {
			return f, fmt.Errorf("invalid fence base")
		}
	} else if validRef(*f.Base, MaxMetadata) != nil || f.BaseGeneration <= 0 || f.Sequence < 2 {
		return f, fmt.Errorf("invalid fence base")
	}
	r, e := s.ReadRoot(ctx, n, f.Candidate)
	if e != nil {
		return f, fmt.Errorf("fence candidate unavailable: %v", e)
	}
	if r.Sequence != f.Sequence || r.Operation != f.Operation || (r.Previous == nil) != (f.Base == nil) || r.Previous != nil && *r.Previous != *f.Base {
		return f, fmt.Errorf("fence candidate mismatch")
	}
	if n == Web {
		src, err := s.ReadRoot(ctx, Feed, r.Source.Root)
		if err != nil || src.Sequence != r.Source.Sequence {
			return f, fmt.Errorf("invalid fence source root")
		}
	}
	if f.Base != nil {
		base, err := s.ReadRoot(ctx, n, *f.Base)
		if err != nil || base.Sequence != f.Sequence-1 {
			return f, fmt.Errorf("invalid fence base root")
		}
		if n == Web && base.Source.Sequence > r.Source.Sequence {
			return f, fmt.Errorf("fence source regression")
		}
	}
	return f, nil
}
func (s *Store) sealFence(ctx context.Context, n Namespace, f operationFence) (bool, error) {
	b, e := json.Marshal(f)
	if e != nil {
		return false, e
	}
	e = s.put(ctx, fenceName(n, f.Operation.ID), b, 0)
	fresh := e == nil
	got, _, readErr := s.get(ctx, fenceName(n, f.Operation.ID), MaxMetadata)
	if readErr != nil {
		if e != nil {
			return false, fmt.Errorf("%w: fence create: %v; readback: %w", ErrUnknown, e, readErr)
		}
		return false, fmt.Errorf("%w: fence readback: %w", ErrUnknown, readErr)
	}
	var existing operationFence
	if de := decode(got, &existing, MaxMetadata); de != nil {
		return false, fmt.Errorf("%w: invalid fence", ErrUnknown)
	}
	if string(got) != string(b) {
		return false, ErrOperation
	}
	if _, de := s.readFence(ctx, n, f.Operation.ID); de != nil {
		return false, fmt.Errorf("%w: %v", ErrUnknown, de)
	}
	return fresh, nil
}
func (s *Store) Reconcile(ctx context.Context, n Namespace, op Operation, intended Ref, max int) (CommitOutcome, error) {
	if max <= 0 || op.ID == "" || len(op.ID) > 256 || !validHash(op.PayloadSHA256) {
		return CommitOutcome{Status: "unknown"}, ErrUnknown
	}
	f, e := s.readFence(ctx, n, op.ID)
	if errors.Is(e, ErrNotFound) {
		return CommitOutcome{}, ErrNotFound
	}
	if e != nil {
		return CommitOutcome{Status: "unknown"}, fmt.Errorf("%w: fence: %v", ErrUnknown, e)
	}
	if f.Operation != op || intended != (Ref{}) && intended != f.Candidate {
		return CommitOutcome{Status: "conflict"}, ErrOperation
	}
	h, headGeneration, e := s.ReadHead(ctx, n)
	if errors.Is(e, ErrNotFound) && f.Base == nil {
		return CommitOutcome{Status: "unknown", Root: f.Candidate, Sequence: f.Sequence}, ErrUnknown
	}
	if e != nil {
		return CommitOutcome{Status: "unknown"}, fmt.Errorf("%w: %v", ErrUnknown, e)
	}
	r := h.Root
	seq := h.Sequence
	for i := 0; i < max; i++ {
		if r == f.Candidate {
			if seq != f.Sequence {
				return CommitOutcome{Status: "unknown"}, fmt.Errorf("%w: invalid candidate sequence", ErrUnknown)
			}
			return CommitOutcome{Status: "committed", Root: r, Sequence: seq}, nil
		}
		if f.Base != nil && r == *f.Base {
			if seq != f.Sequence-1 {
				return CommitOutcome{Status: "unknown"}, fmt.Errorf("%w: invalid base sequence", ErrUnknown)
			}
			if i == 0 && headGeneration == f.BaseGeneration {
				return CommitOutcome{Status: "unknown", Root: f.Candidate, Sequence: f.Sequence}, ErrUnknown
			}
			return CommitOutcome{Status: "conflict", Root: f.Candidate, Sequence: f.Sequence}, ErrConflict
		}
		root, e := s.ReadRoot(ctx, n, r)
		if e != nil || root.Sequence != seq {
			return CommitOutcome{Status: "unknown"}, fmt.Errorf("%w: invalid ancestry", ErrUnknown)
		}
		if root.Previous == nil {
			if f.Base == nil {
				return CommitOutcome{Status: "conflict", Root: f.Candidate, Sequence: f.Sequence}, ErrConflict
			}
			return CommitOutcome{Status: "unknown"}, ErrUnknown
		}
		r = *root.Previous
		seq--
	}
	return CommitOutcome{Status: "unknown"}, ErrUnknown
}

// Resume retries only the candidate and generation sealed by the operation fence.
func (s *Store) Resume(ctx context.Context, n Namespace, op Operation, max int) (CommitOutcome, error) {
	if max <= 0 || op.ID == "" || len(op.ID) > 256 || !validHash(op.PayloadSHA256) {
		return CommitOutcome{Status: "unknown"}, ErrUnknown
	}
	f, e := s.readFence(ctx, n, op.ID)
	if errors.Is(e, ErrNotFound) {
		return CommitOutcome{}, ErrNotFound
	}
	if e != nil {
		return CommitOutcome{Status: "unknown"}, fmt.Errorf("%w: fence: %v", ErrUnknown, e)
	}
	if f.Operation != op {
		return CommitOutcome{Status: "conflict"}, ErrOperation
	}
	h := Head{Schema: "feedstore-head-v1", Namespace: n, Sequence: f.Sequence, Root: f.Candidate}
	b, e := json.Marshal(h)
	if e != nil {
		return CommitOutcome{Status: "unknown"}, fmt.Errorf("%w: %v", ErrUnknown, e)
	}
	e = s.put(ctx, prefix(n)+"head/current.json", b, f.BaseGeneration)
	if e == nil {
		return CommitOutcome{Status: "committed", Root: f.Candidate, Sequence: f.Sequence}, nil
	}
	out, checkErr := s.Reconcile(ctx, n, op, f.Candidate, max)
	if checkErr == nil || errors.Is(checkErr, ErrConflict) {
		return out, checkErr
	}
	return CommitOutcome{Status: "unknown", Root: f.Candidate, Sequence: f.Sequence}, fmt.Errorf("%w: resume: %v; reconcile: %v", ErrUnknown, e, checkErr)
}

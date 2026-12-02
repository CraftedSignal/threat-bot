package storage

import (
	"path/filepath"
	"testing"
	"time"
)

func TestReplaceProcessingCheckpointRequiresExactSnapshot(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	original := ProcessingCheckpoint{SourceID: "source", InputKey: "key", Payload: "original", RetryAt: time.Now().UTC()}
	if err := db.PutProcessingCheckpoint(original); err != nil {
		t.Fatal(err)
	}
	next := original
	next.Payload = "held"
	newer := original
	newer.Payload = "newer paid work"
	if err := db.PutProcessingCheckpoint(newer); err != nil {
		t.Fatal(err)
	}
	ok, err := db.ReplaceProcessingCheckpointIfUnchanged(original, next)
	if err != nil || ok {
		t.Fatalf("stale replacement: ok=%v err=%v", ok, err)
	}
	got, err := db.GetProcessingCheckpoint("source")
	if err != nil || got.Payload != newer.Payload {
		t.Fatalf("newer work lost: %+v %v", got, err)
	}
	if err := db.DeleteProcessingCheckpoint("source"); err != nil {
		t.Fatal(err)
	}
	ok, err = db.ReplaceProcessingCheckpointIfUnchanged(newer, next)
	if err != nil || ok {
		t.Fatalf("resurrected deleted checkpoint: %v %v", ok, err)
	}
	if err := db.PutProcessingCheckpoint(original); err != nil {
		t.Fatal(err)
	}
	ok, err = db.ReplaceProcessingCheckpointIfUnchanged(original, next)
	if err != nil || !ok {
		t.Fatalf("matching replacement: %v %v", ok, err)
	}
}

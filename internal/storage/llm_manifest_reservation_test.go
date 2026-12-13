package storage

import (
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestLLMManifestReservationPreservesCompletedArtifact(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if ok, err := db.PutLLMCacheIfAbsent("scoped-request", `{"request":"exact frozen input"}`); err != nil || !ok {
		t.Fatalf("initial reservation: ok=%v err=%v", ok, err)
	}
	const result = `{"response":"completed paid artifact"}`
	if err := db.PutLLMCache("scoped-request", result); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.PutLLMCacheIfAbsent("scoped-request", `{"request":"delayed stale manifest"}`); err != nil || ok {
		t.Fatalf("stale reservation replaced paid artifact: ok=%v err=%v", ok, err)
	}
	if got, ok, err := db.GetLLMCache("scoped-request"); err != nil || !ok || got != result {
		t.Fatalf("completed artifact changed: got=%s ok=%v err=%v", got, ok, err)
	}
}

func TestLLMManifestReservationHasOneConcurrentWinner(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "manifest.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var wg sync.WaitGroup
	var winners atomic.Int32
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ok, err := db.PutLLMCacheIfAbsent("same-request", fmt.Sprintf(`{"writer":%d}`, i))
			if err != nil {
				t.Errorf("reserving manifest: %v", err)
			}
			if ok {
				winners.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("concurrent reservation winners=%d", winners.Load())
	}
}

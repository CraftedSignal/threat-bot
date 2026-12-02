package storage

import (
	"path/filepath"
	"testing"
)

func TestGroundingAttemptReservationIsAtomicallyCapped(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	type result struct {
		reserved bool
		err      error
	}
	results := make(chan result, 8)
	for range 8 {
		go func() {
			_, reserved, err := db.ReserveGroundingAttemptWithinLimit("candidate", 2)
			results <- result{reserved: reserved, err: err}
		}()
	}
	reserved := 0
	for range 8 {
		result := <-results
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.reserved {
			reserved++
		}
	}
	if reserved != 2 {
		t.Fatalf("concurrent reservations = %d, want 2", reserved)
	}
	if attempts, err := db.RecordGroundingAttempt("candidate"); err != nil || attempts != 3 {
		t.Fatalf("durable attempt count exceeded cap: attempts=%d err=%v", attempts, err)
	}
}

package storage

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"testing"
	"time"
)

func openEPSSIncidentDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "epss.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.ReplaceEPSSScores(epssRows(1, 0.1, nil)); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestEPSSPausedInputDoesNotBlockCheckpoint(t *testing.T) {
	for _, beforePause := range []int{1, epssLoadBatchRows, epssLoadBatchRows + 1} {
		t.Run(fmt.Sprint(beforePause), func(t *testing.T) {
			db := openEPSSIncidentDB(t)
			prior := time.Date(2026, 12, 29, 13, 0, 0, 0, time.UTC)
			if err := db.SaveScraperState("incident-source", prior, "old"); err != nil {
				t.Fatal(err)
			}
			paused, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			rows := func(yield func(EPSSRow, error) bool) {
				for i := 0; i < beforePause; i++ {
					if !yield(EPSSRow{CVEID: fmt.Sprintf("CVE-2099-%06d", i), EPSS: 0.75, Percentile: 0.9}, nil) {
						return
					}
				}
				close(paused)
				<-release
				yield(EPSSRow{CVEID: "CVE-2099-final", EPSS: 0.8, Percentile: 0.9}, nil)
			}
			go func() { _, err := db.ReplaceEPSSScores(rows); done <- err }()
			select {
			case <-paused:
			case <-time.After(3 * time.Second):
				close(release)
				t.Fatal("input did not reach controlled pause")
			}
			_, oldVisible, readErr := db.EPSSScore("CVE-2026-000000")
			started := time.Now()
			checkpointErr := db.SaveScraperState("incident-source", prior.Add(time.Hour), "new")
			elapsed := time.Since(started)
			state, stateErr := db.GetScraperState("incident-source")
			close(release)
			refreshErr := <-done
			if readErr != nil || !oldVisible {
				t.Errorf("published scores changed before final swap: found=%v err=%v", oldVisible, readErr)
			}
			if refreshErr != nil {
				t.Fatalf("refresh after release: %v", refreshErr)
			}
			wantCursor := "new"
			if checkpointErr != nil {
				wantCursor = "old"
			}
			if stateErr != nil || state == nil || state.Cursor != wantCursor {
				t.Errorf("checkpoint cursor mismatch: want=%s state=%+v err=%v", wantCursor, state, stateErr)
			}
			if err := db.SaveScraperState("incident-source", prior.Add(time.Hour), "new"); err != nil {
				t.Fatal(err)
			}
			requireEPSS(t, db, "CVE-2026-000000", 0, false)
			requireEPSS(t, db, "CVE-2099-final", 0.8, true)
			requireNoEPSSStaging(t, db)
			if checkpointErr != nil {
				t.Errorf("paused input held SQLite writer for %v: %v", elapsed, checkpointErr)
			}
		})
	}
}

func TestEPSSStagingBoundaries(t *testing.T) {
	for _, n := range []int{0, 1, epssLoadBatchRows, epssLoadBatchRows + 1} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			db := openEPSSIncidentDB(t)
			loaded, err := db.ReplaceEPSSScores(epssRows(n, 0.75, nil))
			if err != nil || loaded != n {
				t.Fatalf("loaded=%d err=%v want=%d", loaded, err, n)
			}
			var count int
			if err := db.db.QueryRow("SELECT COUNT(*) FROM epss_scores").Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != n {
				t.Errorf("published row count=%d want=%d", count, n)
			}
			requireEPSS(t, db, "CVE-2026-000000", 0.75, n > 0)
			requireNoEPSSStaging(t, db)
		})
	}
}

func TestEPSSDuplicateRowsKeepLastValue(t *testing.T) {
	db := openEPSSIncidentDB(t)
	rows := func(yield func(EPSSRow, error) bool) {
		if !yield(EPSSRow{CVEID: "CVE-2099-duplicate", EPSS: 0.2, Percentile: 0.3}, nil) {
			return
		}
		yield(EPSSRow{CVEID: "CVE-2099-duplicate", EPSS: 0.8, Percentile: 0.9}, nil)
	}
	n, err := db.ReplaceEPSSScores(rows)
	if err != nil || n != 2 {
		t.Fatalf("loaded=%d err=%v want=2 input records", n, err)
	}
	requireEPSS(t, db, "CVE-2099-duplicate", 0.8, true)
	requireEPSS(t, db, "CVE-2026-000000", 0, false)
}

func TestEPSSInputFailurePreservesPublishedScores(t *testing.T) {
	for _, n := range []int{0, 1, epssLoadBatchRows, epssLoadBatchRows + 1} {
		for _, sourceErr := range []error{errors.New("controlled input interruption"), context.Canceled} {
			t.Run(fmt.Sprintf("%d/%v", n, sourceErr), func(t *testing.T) {
				db := openEPSSIncidentDB(t)
				if _, err := db.ReplaceEPSSScores(epssRows(n, 0.75, sourceErr)); !errors.Is(err, sourceErr) {
					t.Fatalf("input error lost: %v", err)
				}
				requireEPSS(t, db, "CVE-2026-000000", 0.1, true)
				requireEPSS(t, db, "CVE-2026-000001", 0, false)
				requireNoEPSSStaging(t, db)
				if err := db.SaveScraperState("after-abort", time.Now(), "ok"); err != nil {
					t.Fatalf("writer left open after input abort: %v", err)
				}
			})
		}
	}
}

func TestEPSSCommitsEachBoundedInputWindow(t *testing.T) {
	db := openEPSSIncidentDB(t)
	rows := func(yield func(EPSSRow, error) bool) {
		for i := 0; i < 2*epssLoadBatchRows+1; i++ {
			if i > 0 && i%epssLoadBatchRows == 0 {
				var committed int
				if err := db.db.QueryRow("SELECT COUNT(*) FROM epss_scores_next").Scan(&committed); err != nil {
					yield(EPSSRow{}, err)
					return
				}
				if committed != i {
					yield(EPSSRow{}, fmt.Errorf("read beyond %d-record window before commit: committed=%d consumed=%d", epssLoadBatchRows, committed, i))
					return
				}
				if err := db.SaveScraperState("between-windows", time.Now(), fmt.Sprint(i)); err != nil {
					yield(EPSSRow{}, fmt.Errorf("writer held across input window: %w", err))
					return
				}
			}
			if !yield(EPSSRow{CVEID: fmt.Sprintf("CVE-2099-%06d", i), EPSS: 0.75, Percentile: 0.9}, nil) {
				return
			}
		}
	}
	n, err := db.ReplaceEPSSScores(rows)
	if err != nil || n != 2*epssLoadBatchRows+1 {
		t.Fatalf("loaded=%d err=%v", n, err)
	}
	requireNoEPSSStaging(t, db)
}

func TestEPSSSQLFailureRollsBackStaging(t *testing.T) {
	db := openEPSSIncidentDB(t)
	rows := func(yield func(EPSSRow, error) bool) {
		if !yield(EPSSRow{CVEID: "CVE-2099-valid", EPSS: 0.75, Percentile: 0.9}, nil) {
			return
		}
		yield(EPSSRow{CVEID: "CVE-2099-invalid", EPSS: math.NaN(), Percentile: 0.9}, nil)
	}
	if _, err := db.ReplaceEPSSScores(rows); err == nil {
		t.Fatal("expected NOT NULL failure from SQLite NaN conversion")
	}
	requireEPSS(t, db, "CVE-2026-000000", 0.1, true)
	requireNoEPSSStaging(t, db)
	if err := db.SaveScraperState("after-sql-failure", time.Now(), "ok"); err != nil {
		t.Fatalf("writer left open after SQL error: %v", err)
	}
}

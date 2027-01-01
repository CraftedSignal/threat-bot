package storage

import (
	"path/filepath"
	"testing"
	"time"
)

// Failure cases: a restart forgets that a person was told, so every release
// tells them again; or old records of work nobody repeats stay for good.
func TestRepeatedFailuresSurviveReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bot.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	want := RepeatedFailure{Operation: "item:sigma-hq:1", Source: "sigma-hq", Input: "rev", Build: "v1", Class: "request_failed", Detail: "no extraction", Failures: 3, FirstAt: at, LastAt: at.Add(time.Hour), RetryAt: at.Add(5 * time.Hour), ReportedAt: at.Add(time.Hour)}
	open := RepeatedFailure{Operation: "poll error", FirstAt: at, LastAt: at, Failures: 1}
	old := RepeatedFailure{Operation: "item:gone", FirstAt: at.AddDate(0, -2, 0), LastAt: at.AddDate(0, -2, 0), Failures: 1}
	for _, f := range []RepeatedFailure{open, old, {Operation: want.Operation, FirstAt: at, LastAt: at, Failures: 1}, want} {
		if err := db.SaveRepeatedFailure(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if db, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.PruneRepeatedFailures(at.AddDate(0, -1, 0)); err != nil {
		t.Fatal(err)
	}
	got := map[string]RepeatedFailure{}
	list := func() {
		clear(got)
		failures, err := db.RepeatedFailures()
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range failures {
			got[f.Operation] = f
		}
	}
	list()
	if len(got) != 2 || got[want.Operation] != want || got[open.Operation] != open {
		t.Fatalf("records after reopening = %+v", got)
	}
	if err := db.DeleteRepeatedFailure(want.Operation); err != nil {
		t.Fatal(err)
	}
	if list(); len(got) != 1 {
		t.Fatalf("deleted record stayed: %+v", got)
	}
}

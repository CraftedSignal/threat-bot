package storage

import (
	"testing"
	"time"
)

// The pipeline kept nothing of an item it stopped on but its title and the
// brief it had written. A replay then depended on the source returning the
// item again, and a feed lists an entry for a day or two: a fix that came
// later could not be applied to the item it was made for.
//
// What can go wrong in the store, and is tested here:
//
//   - the copy of an item is not kept, or is kept under another ID;
//   - a later quarantine of the item keeps the first copy, not the item as
//     the pipeline last read it;
//   - an item without a readable copy erases the copy that is kept;
//   - copies are never removed, or a copy is removed before its time;
//   - an item the pipeline never stopped on has a copy.
func TestKeptQuarantinedItem(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	kept := func(id string) string {
		t.Helper()
		item, ok, err := db.KeptQuarantinedItem(id)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return ""
		}
		return item
	}
	keep := func(id, item string) {
		t.Helper()
		if err := db.KeepQuarantinedItem(id, item); err != nil {
			t.Fatal(err)
		}
	}
	if got := kept("feed:a"); got != "" {
		t.Fatalf("an item that was never kept has the copy %q", got)
	}
	keep("feed:a", `{"SourceID":"feed:a","Content":"first"}`)
	keep("feed:b", `{"SourceID":"feed:b"}`)
	if kept("feed:a") != `{"SourceID":"feed:a","Content":"first"}` || kept("feed:b") != `{"SourceID":"feed:b"}` {
		t.Fatalf("copies: a=%q b=%q", kept("feed:a"), kept("feed:b"))
	}
	keep("feed:a", `{"SourceID":"feed:a","Content":"second"}`)
	if got := kept("feed:a"); got != `{"SourceID":"feed:a","Content":"second"}` {
		t.Fatalf("a later quarantine kept %q, want the item as it was last read", got)
	}
	keep("feed:a", "")
	if got := kept("feed:a"); got != `{"SourceID":"feed:a","Content":"second"}` {
		t.Fatalf("an item without a copy erased the kept one: %q", got)
	}

	// Copies leave with the next one that is kept after their retention.
	age := func(id string, d time.Duration) {
		t.Helper()
		if _, err := db.db.Exec(`UPDATE quarantined_items SET stored_at = ? WHERE source_id = ?`, time.Now().UTC().Add(-d), id); err != nil {
			t.Fatal(err)
		}
	}
	age("feed:a", quarantinedItemRetention+time.Hour)
	age("feed:b", quarantinedItemRetention-time.Hour)
	keep("feed:c", `{"SourceID":"feed:c"}`)
	if kept("feed:a") != "" || kept("feed:b") == "" || kept("feed:c") == "" {
		t.Fatalf("after the retention: a=%q b=%q c=%q, want only a removed", kept("feed:a"), kept("feed:b"), kept("feed:c"))
	}
}

package storage

import (
	"path/filepath"
	"testing"
)

func TestPublicationJournalPathCanonicalFile(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "journal.db")
	db, err := Open(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	filename, err = filepath.EvalSymlinks(filename)
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.PublicationJournalPath()
	if err != nil || got != filename {
		t.Fatalf("path=%q err=%v", got, err)
	}
	memory, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer memory.Close()
	if _, err = memory.PublicationJournalPath(); err == nil {
		t.Fatal("memory database accepted as spool volume")
	}
}

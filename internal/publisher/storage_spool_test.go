package publisher

import (
	"bytes"
	"errors"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStorageSpoolPrivateDeduplicatedVerified(t *testing.T) {
	p, _, _, _ := storagePublisherFixture(t)
	root := t.TempDir()
	journal, err := storage.Open(filepath.Join(root, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	p.journal = journal
	stop := errors.New("inspection finished")
	err = p.withAtomicPublication("spool", func() error {
		body := bytes.Repeat([]byte("x"), 2<<20)
		for _, name := range []string{"site/static/stix.json", "site/static/stix/2026-12.json"} {
			if _, err := p.stageStorageFile(name, body); err != nil {
				return err
			}
		}
		dirs, _ := filepath.Glob(filepath.Join(root, ".publication-spool-*"))
		if len(dirs) != 1 {
			t.Fatalf("expected one private disk spool, got %d", len(dirs))
		}
		spoolDir := dirs[0]
		files, err := filepath.Glob(filepath.Join(spoolDir, "*"))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != 1 {
			t.Fatalf("alias bodies must share one spool file, got %d", len(files))
		}
		info, err := os.Stat(files[0])
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("spool permissions %v", info.Mode())
		}
		info, err = os.Stat(spoolDir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0700 {
			t.Fatalf("directory permissions %v", info.Mode())
		}
		got, _, err := p.storageRead("site/static/stix.json")
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("read your writes %d %v", len(got), err)
		}
		if err = os.WriteFile(files[0], []byte("tampered"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err = p.storageRead("site/static/stix/2026-12.json"); err == nil {
			t.Fatal("tampered spool accepted")
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
}

func TestStorageSpoolRejectsOversizeRead(t *testing.T) {
	p, _, _, _ := storagePublisherFixture(t)
	root := t.TempDir()
	journal, err := storage.Open(filepath.Join(root, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	p.journal = journal
	stop := errors.New("inspection finished")
	err = p.withAtomicPublication("spool", func() error {
		if _, err := p.stageStorageFile("site/static/stix.json", []byte(`{}`)); err != nil {
			return err
		}
		dirs, _ := filepath.Glob(filepath.Join(root, ".publication-spool-*"))
		if len(dirs) != 1 {
			t.Fatalf("expected private disk spool, got %d", len(dirs))
		}
		files, _ := filepath.Glob(filepath.Join(dirs[0], "*"))
		f, err := os.OpenFile(files[0], os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer f.Close()
		if err = f.Truncate(51 << 20); err != nil {
			return err
		}
		if _, _, err = p.storageRead("site/static/stix.json"); err == nil || !strings.Contains(err.Error(), "spool") {
			t.Fatalf("oversize spool accepted: %v", err)
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
}

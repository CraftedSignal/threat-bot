package publisher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
	"github.com/google/uuid"
)

func TestStorageSpoolCrashRecoveryCleansOnlyOwned(t *testing.T) {
	if os.Getenv("CRAFTED_SPOOL_CRASH_CHILD") == "1" {
		db, err := storage.Open(os.Getenv("CRAFTED_SPOOL_DB"))
		if err != nil {
			t.Fatal(err)
		}
		p := New("", strings.Repeat("a", 64), nil, slog.New(slog.NewTextHandler(io.Discard, nil)), WithBackend("gcs"), WithPublicationJournal(db), WithPublicationSettings(PublicationSettings{ObjectBucket: "test", SiteURL: "https://example.org"}))
		p.feedStore, err = feedstore.NewTestStore("test", os.Getenv("CRAFTED_SPOOL_ENDPOINT"), func(context.Context) (string, error) { return "test", nil }, http.DefaultClient)
		if err != nil {
			t.Fatal(err)
		}
		err = p.withAtomicPublication("simulated abrupt crash", func() error {
			if _, err := p.stageStorageFile("site/static/stix.json", []byte(`{"approved":"synthetic public STIX"}`)); err != nil {
				return err
			}
			// A crash may interrupt a content file write. Ownership still permits
			// reclaiming this hash-named regular file without reading its contents.
			name := ComputeChecksum([]byte(`{"approved":"synthetic public STIX"}`))
			if err := os.WriteFile(filepath.Join(p.storageTx.spoolDir, name), []byte("partial write"), 0600); err != nil {
				return err
			}
			if err := os.WriteFile(os.Getenv("CRAFTED_SPOOL_INFO"), []byte(p.storageTx.spoolDir), 0600); err != nil {
				return err
			}
			os.Exit(0) // bypass publication/DB defers, as process/container death does
			return nil
		})
		t.Fatal(err)
	}
	p, s, _, endpoint := storagePublisherFixture(t)
	parent := t.TempDir()
	db, err := storage.Open(filepath.Join(parent, "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p.journal = db
	p.outbox = db
	if err = p.Publish(outboxBriefYAML("crash-pending", "Retained pending advisory")); err != nil {
		t.Fatal(err)
	}
	dbPath, err := db.PublicationJournalPath()
	if err != nil {
		t.Fatal(err)
	}
	infoPath := filepath.Join(parent, "crash-info")
	child := exec.Command(os.Args[0], "-test.run=^TestStorageSpoolCrashRecoveryCleansOnlyOwned$")
	child.Env = append(os.Environ(), "CRAFTED_SPOOL_CRASH_CHILD=1", "CRAFTED_SPOOL_DB="+dbPath, "CRAFTED_SPOOL_ENDPOINT="+endpoint, "CRAFTED_SPOOL_INFO="+infoPath)
	if output, e := child.CombinedOutput(); e != nil {
		t.Fatalf("crash child: %v %s", e, output)
	}
	raw, err := os.ReadFile(infoPath)
	if err != nil {
		t.Fatal(err)
	}
	dead := string(raw)
	if _, err = os.Stat(dead); err != nil {
		t.Fatalf("crash did not leave spool: %v", err)
	}

	// A different canonical DB can publish concurrently in the same parent.
	other, _, _, _ := storagePublisherFixture(t)
	otherDB, err := storage.Open(filepath.Join(parent, "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer otherDB.Close()
	other.journal = otherDB
	ready, release, result := make(chan string, 1), make(chan struct{}), make(chan error, 1)
	stop := errors.New("active inspection finished")
	go func() {
		result <- other.withAtomicPublication("other DB active", func() error {
			if _, e := other.stageStorageFile("site/static/stix.json", []byte(`{"other":true}`)); e != nil {
				return e
			}
			ready <- other.storageTx.spoolDir
			<-release
			return stop
		})
	}()
	var active string
	select {
	case active = <-ready:
	case e := <-result:
		t.Fatal(e)
	}
	defer func() {
		close(release)
		if e := <-result; !errors.Is(e, stop) {
			t.Error(e)
		}
	}()
	namespace := filepath.Dir(dead)
	foreign := filepath.Join(namespace, uuid.NewString())
	if err = os.Mkdir(foreign, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(foreign, ".owner.json"), []byte(`{"foreign":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(foreign, "retain")
	if err = os.WriteFile(sentinel, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(namespace, uuid.NewString())
	if err = os.Symlink(active, link); err != nil {
		t.Fatal(err)
	}
	malformed := filepath.Join(namespace, "not-an-attempt")
	if err = os.Mkdir(malformed, 0700); err != nil {
		t.Fatal(err)
	}
	// Pre-namespace legacy siblings cannot be attributed to this DB, even if UUID-shaped.
	legacy := filepath.Join(parent, ".publication-spool-"+uuid.NewString())
	if err = os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	if err = p.RecoverPublication(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(dead); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dead owned crash spool was not reclaimed: %s (%v)", dead, err)
	}
	for _, path := range []string{active, foreign, sentinel, link, malformed, legacy} {
		if _, e := os.Lstat(path); e != nil {
			t.Fatalf("cleanup removed active/foreign/malformed entry %s: %v", path, e)
		}
	}
	if info, e := os.Lstat(link); e != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("cleanup changed symlink")
	}
	if _, _, e := s.ReadHead(context.Background(), feedstore.Feed); !errors.Is(e, feedstore.ErrNotFound) {
		t.Fatalf("recovery promoted a preparing attempt: %v", e)
	}
	rows, err := db.ListPublishOutbox()
	if err != nil || len(rows) != 1 {
		t.Fatalf("recovery acknowledged pending work: %d %v", len(rows), err)
	}
}

func TestStorageSpoolActiveSameDBLockPreservesFiles(t *testing.T) {
	p, _, db, _ := storagePublisherFixture(t)
	second := New("", strings.Repeat("a", 64), nil, p.logger, WithBackend("gcs"), WithPublicationJournal(db), WithPublicationSettings(p.settings))
	second.feedStore = p.feedStore
	stop := errors.New("inspection finished")
	err := p.withAtomicPublication("active", func() error {
		if _, e := p.stageStorageFile("site/static/stix.json", []byte(`{}`)); e != nil {
			return e
		}
		active := p.storageTx.spoolDir
		if e := second.RecoverPublication(); !errors.Is(e, storage.ErrPublicationBusy) {
			t.Fatalf("second caller entered cleanup under active canonical DB lock: %v", e)
		}
		if _, e := os.Stat(active); e != nil {
			t.Fatal("active spool removed", e)
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal(fmt.Errorf("active lock regression: %w", err))
	}
}

func TestStorageSpoolOwnedBoundaryPreservation(t *testing.T) {
	for _, kind := range []string{"attempt-symlink", "body-symlink", "foreign-body", "foreign-marker", "marker-symlink", "marker-only", "empty"} {
		t.Run(kind, func(t *testing.T) {
			p, _, db, _ := storagePublisherFixture(t)
			unlock, err := db.LockPublication()
			if err != nil {
				t.Fatal(err)
			}
			spool, err := p.newPublicationSpool(uuid.NewString())
			if err != nil {
				unlock()
				t.Fatal(err)
			}
			path, marker := spool.path, filepath.Join(spool.namespace.path, spoolAttemptMarker(spool.id))
			target := filepath.Join(t.TempDir(), "retain")
			if err = os.WriteFile(target, []byte("foreign"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "attempt-symlink":
				err = os.Remove(path)
				if err == nil {
					err = os.Symlink(filepath.Dir(target), path)
				}
			case "body-symlink":
				err = os.Symlink(target, filepath.Join(path, strings.Repeat("a", 64)))
			case "foreign-body":
				err = os.WriteFile(filepath.Join(path, "not-a-hash"), []byte("foreign"), 0600)
			case "foreign-marker":
				err = os.WriteFile(marker, spoolOwnerBytes(strings.Repeat("b", 64), spool.id), 0600)
			case "marker-symlink":
				err = os.Remove(marker)
				if err == nil {
					err = os.Symlink(target, marker)
				}
			case "marker-only":
				err = os.Remove(path)
			}
			discardClose(spool.dir)
			discardClose(spool.namespace.dir)
			unlock()
			if err != nil {
				t.Fatal(err)
			}
			if err = p.RecoverPublication(); err != nil {
				t.Fatal(err)
			}
			if kind == "empty" || kind == "marker-only" {
				for _, gone := range []string{path, marker} {
					if _, e := os.Lstat(gone); !errors.Is(e, os.ErrNotExist) {
						t.Fatalf("owned empty orphan retained %s: %v", gone, e)
					}
				}
			} else {
				for _, retained := range []string{path, marker, target} {
					if _, e := os.Lstat(retained); e != nil {
						t.Fatalf("foreign/symlink removed %s: %v", retained, e)
					}
				}
			}
			if raw, e := os.ReadFile(target); e != nil || string(raw) != "foreign" {
				t.Fatalf("foreign target modified: %s %v", raw, e)
			}
		})
	}
}

func TestStorageSpoolNamespaceFailureRetainsPending(t *testing.T) {
	for _, kind := range []string{"symlink", "foreign-owner", "owner-symlink", "attempt-mode"} {
		t.Run(kind, func(t *testing.T) {
			p, s, db, _ := storagePublisherFixture(t)
			if err := p.Publish(outboxBriefYAML("namespace-pending", "Retained pending advisory")); err != nil {
				t.Fatal(err)
			}
			journal, err := db.PublicationJournalPath()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(filepath.Dir(journal), ".publication-spool-"+ComputeChecksum([]byte(journal)))
			target := t.TempDir()
			switch kind {
			case "attempt-mode":
				unlock, e := db.LockPublication()
				if e != nil {
					t.Fatal(e)
				}
				spool, e := p.newPublicationSpool(uuid.NewString())
				if e != nil {
					unlock()
					t.Fatal(e)
				}
				err = os.Chmod(spool.path, 0755)
				discardClose(spool.dir)
				discardClose(spool.namespace.dir)
				unlock()
			case "symlink":
				err = os.Symlink(target, path)
			default:
				err = os.Mkdir(path, 0700)
				if err == nil && kind == "foreign-owner" {
					err = os.WriteFile(filepath.Join(path, spoolOwnerFile), []byte("malformed foreign owner"), 0600)
				}
				if err == nil && kind == "owner-symlink" {
					err = os.Symlink(target, filepath.Join(path, spoolOwnerFile))
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = p.RecoverPublication(); err == nil {
				t.Fatal("unverified namespace accepted")
			}
			called := false
			if err = p.withAtomicPublication("blocked", func() error { called = true; return nil }); err == nil || called {
				t.Fatalf("entered publication after cleanup failure: %v called=%v", err, called)
			}
			if _, e := os.Lstat(path); e != nil {
				t.Fatal("unverified namespace removed", e)
			}
			if _, _, e := s.ReadHead(context.Background(), feedstore.Feed); !errors.Is(e, feedstore.ErrNotFound) {
				t.Fatalf("head changed: %v", e)
			}
			rows, e := db.ListPublishOutbox()
			if e != nil || len(rows) != 1 {
				t.Fatalf("pending row lost: %d %v", len(rows), e)
			}
		})
	}
}

func TestStorageSpoolIOFailureDoesNotPublish(t *testing.T) {
	for _, phase := range []string{"write", "read"} {
		t.Run(phase, func(t *testing.T) {
			p, s, db, _ := storagePublisherFixture(t)
			if err := p.Publish(outboxBriefYAML("io-pending", "Retained pending advisory")); err != nil {
				t.Fatal(err)
			}
			err := p.withAtomicPublication("forced local I/O error", func() error {
				if phase == "read" {
					if _, e := p.stageStorageFile("site/static/stix.json", []byte(`{}`)); e != nil {
						return e
					}
				}
				// Close the actual descriptor to force an OS I/O error without
				// depending on root/permission behavior or exhausting any volume.
				if e := p.storageTx.spool.dir.Close(); e != nil {
					return e
				}
				if phase == "read" {
					_, _, e := p.storageRead("site/static/stix.json")
					return e
				}
				_, e := p.stageStorageFile("site/static/stix.json", []byte(`{}`))
				return e
			})
			if err == nil {
				t.Fatal("local I/O error accepted")
			}
			if _, _, e := s.ReadHead(context.Background(), feedstore.Feed); !errors.Is(e, feedstore.ErrNotFound) {
				t.Fatalf("head changed: %v", e)
			}
			rows, e := db.ListPublishOutbox()
			if e != nil || len(rows) != 1 {
				t.Fatalf("pending row lost: %d %v", len(rows), e)
			}
			if e = p.RecoverPublication(); e != nil {
				t.Fatal(e)
			}
		})
	}
}

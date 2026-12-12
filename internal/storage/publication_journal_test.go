package storage

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestPublicationJournalFrozenRowsAndExactCompletion(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	seq, err := d.UpsertPublishOutbox("a", OutboxKindBrief, "old")
	if err != nil {
		t.Fatal(err)
	}
	a, err := d.BeginPublicationAttempt("feed", "one", "config", []OutboxRow{{ID: "a", Kind: OutboxKindBrief, Seq: seq, Payload: "old"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Rows) != 1 || a.Rows[0].Payload != "old" {
		t.Fatalf("frozen %+v", a)
	}
	if _, err = d.BeginPublicationAttempt("feed", "two", "config", nil); !errors.Is(err, ErrPublicationBusy) {
		t.Fatalf("second attempt: %v", err)
	}
	if err = d.SealPublicationAttempt("one", []byte(`{"sealed":true}`), "digest"); err != nil {
		t.Fatal(err)
	}
	if err = d.SealPublicationAttempt("one", []byte(`{"sealed":false}`), "other"); err == nil {
		t.Fatal("sealed plan was mutable")
	}
	if _, err = d.UpsertPublishOutbox("a", OutboxKindBrief, "new"); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ReplacePublishOutboxExact(a.Rows[0], "receipt"); err != nil {
		t.Fatal(err)
	}
	if err = d.DeletePublishOutboxExact(a.Rows[0]); err != nil {
		t.Fatal(err)
	}
	rows, _ := d.ListPublishOutbox()
	if len(rows) != 1 || rows[0].Payload != "new" {
		t.Fatalf("newer row lost: %+v", rows)
	}
	// Empty-table sequence reuse must not acknowledge a different payload.
	if err = d.DeletePublishOutboxExact(rows[0]); err != nil {
		t.Fatal(err)
	}
	reused, _ := d.UpsertPublishOutbox("a", OutboxKindBrief, "replacement")
	if reused != seq {
		t.Fatalf("fixture seq did not reuse: %d != %d", reused, seq)
	}
	d.DeletePublishOutboxExact(a.Rows[0])
	rows, _ = d.ListPublishOutbox()
	if len(rows) != 1 || rows[0].Payload != "replacement" {
		t.Fatal("seq reuse deleted replacement")
	}
}
func TestPublicationJournalLockAndCrashRelease(t *testing.T) {
	if path := os.Getenv("PUBLICATION_LOCK_CHILD"); path != "" {
		d, err := Open(path)
		if err != nil {
			os.Exit(20)
		}
		unlock, err := d.LockPublication()
		if err != nil {
			os.Exit(21)
		}
		defer unlock()
		os.Stdout.Write([]byte("locked\n"))
		select {}
	}
	path := filepath.Join(t.TempDir(), "journal.db")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	other, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	unlock, err := d.LockPublication()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = other.LockPublication(); !errors.Is(err, ErrPublicationBusy) {
		t.Fatalf("two handles: %v", err)
	}
	// SQLite remains writable while advisory publication lock is held.
	if _, err = other.UpsertPublishOutbox("live", OutboxKindBrief, "data"); err != nil {
		t.Fatal(err)
	}
	unlock()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPublicationJournalLockAndCrashRelease$")
	cmd.Env = append(os.Environ(), "PUBLICATION_LOCK_CHILD="+path)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	b := make([]byte, 7)
	if _, err = io.ReadFull(pipe, b); err != nil || string(b) != "locked\n" {
		t.Fatalf("child: %q %v", b, err)
	}
	if _, err = other.LockPublication(); !errors.Is(err, ErrPublicationBusy) {
		t.Fatalf("process lock: %v", err)
	}
	cmd.Process.Kill()
	cmd.Wait()
	release, err := other.LockPublication()
	if err != nil {
		t.Fatalf("crash retained lock: %v", err)
	}
	release()
}

func TestPublicationJournalLockCanonicalPath(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "journal.db")
	d, err := Open(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	alias := filepath.Join(dir, "alias.db")
	if err = os.Symlink(filename, alias); err != nil {
		t.Fatal(err)
	}
	other, err := Open(alias)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	release, err := d.LockPublication()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if unlock, err := other.LockPublication(); !errors.Is(err, ErrPublicationBusy) {
		if unlock != nil {
			unlock()
		}
		t.Fatalf("symlink bypassed active publication lock: %v", err)
	}
}

func TestWebPublicationJournalCompactTerminalLookup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.db")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := d.BeginWebPublicationAttempt("web-one", "policy")
	if err != nil {
		t.Fatal(err)
	}
	if a.Namespace != "web" || len(a.Rows) != 0 {
		t.Fatalf("web rows: %+v", a)
	}
	if _, err = d.BeginPublicationAttempt("feed", "feed-one", "feed-policy", nil); err != nil {
		t.Fatal(err)
	}
	plan := []byte(`{"sha256":"compact","size":99}`)
	for _, err = range []error{d.SealPublicationAttempt(a.ID, plan, "digest"), d.MarkPublicationUnknown(a.ID), d.ConfirmPublicationAttempt(a.ID, []byte("receipt")), d.CompletePublicationAttempt(a.ID)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	d, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	got, err := d.LoadPublicationAttempt("web", a.ID)
	if err != nil || got == nil || got.State != "complete" || string(got.Plan) != string(plan) || string(got.Receipt) != "receipt" {
		t.Fatalf("terminal: %+v %v", got, err)
	}
	if got, err = d.LoadPublicationAttempt("feed", a.ID); err != nil || got != nil {
		t.Fatalf("namespace leak: %+v %v", got, err)
	}
	if _, err = d.BeginPublicationAttempt("web", "bad", "policy", []OutboxRow{{ID: "x"}}); err == nil {
		t.Fatal("web admitted feed rows")
	}
}

func TestRestoreWebAttemptPreservesOriginalFrozenTime(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	rendered := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	plan := []byte(`{"sha256":"ref","size":8}`)
	a, err := d.RestoreWebPublicationAttempt("restored", "policy", rendered, plan, "digest")
	if err != nil || a.State != "sealed" || !a.RenderTime.Equal(rendered) {
		t.Fatalf("restore %+v %v", a, err)
	}
	if _, err = d.RestoreWebPublicationAttempt("restored", "policy", rendered, plan, "digest"); err != nil {
		t.Fatal(err)
	}
	if _, err = d.RestoreWebPublicationAttempt("restored", "policy", rendered.Add(time.Second), plan, "digest"); err == nil {
		t.Fatal("restored clock changed")
	}
}

func TestRestoreRepairsOnlyOriginalEmptyWebPreparingIdentity(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	a, err := d.BeginWebPublicationAttempt("original", "policy")
	if err != nil {
		t.Fatal(err)
	}
	plan := []byte(`{"sha256":"sealed","size":99}`)
	if _, err = d.RestoreWebPublicationAttempt(a.ID, a.Fingerprint, a.RenderTime.Add(time.Second), plan, "digest"); err == nil {
		t.Fatal("another frozen clock repaired preparing attempt")
	}
	got, err := d.LoadPublicationAttempt("web", a.ID)
	if err != nil || got.State != "preparing" || len(got.Plan) != 0 {
		t.Fatalf("failed restore changed attempt %+v %v", got, err)
	}
	got, err = d.RestoreWebPublicationAttempt(a.ID, a.Fingerprint, a.RenderTime, plan, "digest")
	if err != nil || got.State != "sealed" || string(got.Plan) != string(plan) {
		t.Fatalf("exact original seal repair %+v %v", got, err)
	}
}

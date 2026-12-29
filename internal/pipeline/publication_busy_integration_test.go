package pipeline_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/pipeline"
	"github.com/craftedsignal/threat-bot/internal/publisher"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

func TestProcessPublicationJournalBusyRetainsOutbox(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "native.db")
	db, err := storage.Open(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	other, err := storage.Open(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err = db.UpsertPublishOutbox("retained", storage.OutboxKindBrief, "synthetic retained payload"); err != nil {
		t.Fatal(err)
	}
	want, err := db.ListPublishOutbox()
	if err != nil {
		t.Fatal(err)
	}
	wantIntents, err := db.ListPublicationIntents()
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	pub := publisher.New("synthetic/never-requested", "", func() string {
		t.Fatal("contention test attempted credential/provider access")
		return ""
	}, logger, publisher.WithOutbox(db))
	p := pipeline.New(pipeline.Config{DB: db, Publisher: pub, AutoPublish: true, Logger: logger})
	unlock, err := other.LockPublication()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	if err = p.Process(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	var busy int
	for _, raw := range bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n")) {
		var line map[string]any
		if err = json.Unmarshal(raw, &line); err != nil {
			t.Fatal(err)
		}
		if line["level"] == "ERROR" {
			t.Errorf("native retained contention was an ERROR: %s", raw)
		}
		if line["level"] == "INFO" && line["error_class"] == "publication_busy" {
			busy++
		}
	}
	if busy != 1 {
		t.Errorf("want one typed contention deferral, got %d: %s", busy, logs.Bytes())
	}
	unlock()
	unlock = nil
	logs.Reset()
	if err = p.Process(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(logs.Bytes(), []byte(`"level":"ERROR"`)) || bytes.Contains(logs.Bytes(), []byte(`"error_class":"publication_busy"`)) {
		t.Fatalf("retry after native unlock failed: %s", logs.Bytes())
	}
	got, err := db.ListPublishOutbox()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("retained outbox changed: %v; %v", got, err)
	}
	gotIntents, err := db.ListPublicationIntents()
	if err != nil || !reflect.DeepEqual(gotIntents, wantIntents) {
		t.Fatalf("intent ownership changed: %v; %v", gotIntents, err)
	}
}

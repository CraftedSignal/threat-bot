package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/publisher"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

func noticeManifestValue(d *json.Decoder) error {
	token, err := d.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok {
				return errors.New("invalid manifest object key")
			}
			name = strings.ToLower(name)
			if seen[name] {
				return errors.New("duplicate manifest key")
			}
			seen[name] = true
			if err := noticeManifestValue(d); err != nil {
				return err
			}
		}
		token, err = d.Token()
		if err != nil || token != json.Delim('}') {
			return errors.New("invalid manifest object")
		}
	case json.Delim('['):
		for d.More() {
			if err := noticeManifestValue(d); err != nil {
				return err
			}
		}
		token, err = d.Token()
		if err != nil || token != json.Delim(']') {
			return errors.New("invalid manifest array")
		}
	}
	return nil
}
func readNoticeManifest(file string) (storage.NoticeBootstrap, error) {
	var b storage.NoticeBootstrap
	f, err := os.Open(file)
	if err != nil {
		return b, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, (64<<20)+1))
	if err != nil {
		return b, err
	}
	if len(raw) > 64<<20 {
		return b, errors.New("reviewed manifest exceeds 64 MiB bound")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := noticeManifestValue(d); err != nil {
		return b, err
	}
	if _, err := d.Token(); err != io.EOF {
		return b, errors.New("trailing manifest JSON")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&b); err != nil {
		return b, err
	}
	return b, nil
}
func runDraftNotifications(ctx context.Context, cfg *config.Config, args []string, out io.Writer) error {
	const usage = "usage: threat-bot drafts notifications <export --out FILE | digest --manifest FILE | adopt --manifest FILE | held [--limit N] [--after EVENT_ID]>"
	if len(args) == 0 {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet("drafts notifications", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	output := fs.String("out", "", "new private snapshot JSON file")
	manifest := fs.String("manifest", "", "reviewed canonical manifest JSON file")
	limit := fs.Int("limit", 100, "maximum held notices (1..100)")
	after := fs.String("after", "", "held-notice event cursor")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return errors.New(usage)
	}
	if args[0] == "held" {
		if *output != "" || *manifest != "" {
			return errors.New(usage)
		}
		db, err := storage.OpenReadOnly(cfg.DB.Path)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		notices, err := db.ListHeldNotices(*after, *limit)
		if err != nil {
			return err
		}
		next := ""
		if len(notices) == *limit {
			next = notices[len(notices)-1].EventID
		}
		return json.NewEncoder(out).Encode(struct {
			Schema    string
			Notices   []storage.HeldNotice
			NextAfter string
		}{"durable-notice-held-v1", notices, next})
	}
	if *limit != 100 || *after != "" {
		return errors.New(usage)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if args[0] == "export" {
		if *output == "" || *manifest != "" {
			return errors.New(usage)
		}
		db, err := storage.OpenReadOnly(cfg.DB.Path)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		pub := publisher.New(cfg.Publish.RepoSlug, cfg.Publish.FeedPublicKey, nil, logger, publicationSettings(cfg), publisher.WithPublicationJournal(db))
		authority := pub.NotificationFingerprint(cfg.Notifier.URL, cfg.Notifier.ReceiverContract, cfg.Notifier.ManifestDigest, cfg.Notifier.Epoch)
		db.ConfigureNoticeCapture(authority)
		snapshot, err := pub.ExportNoticeBacklog()
		if err != nil {
			return err
		}
		template := storage.NoticeBootstrap{Authority: authority, Epoch: cfg.Notifier.Epoch}
		for _, row := range snapshot.Rows {
			classification := "unresolved"
			if row.Kind == storage.OutboxKindDigest {
				classification = "digest"
			}
			template.Backlog = append(template.Backlog, storage.NoticeBacklogRow{ID: row.ID, Kind: row.Kind, Seq: row.Seq, PayloadSHA256: storage.NoticeHash(row.Payload), Classification: classification})
		}
		document := struct {
			Schema, Backend, Bucket, SiteURL, Authority string
			Snapshot                                    *storage.NoticeBacklogSnapshot
			ManifestTemplate                            storage.NoticeBootstrap
		}{"durable-notice-review-export-v1", cfg.Publish.Backend, cfg.Publish.ObjectBucket, cfg.Publish.SiteURL, authority, snapshot, template}
		raw, err := json.MarshalIndent(document, "", "  ")
		if err != nil {
			return err
		}
		if len(raw) > 64<<20 {
			return errors.New("notice review export exceeds 64 MiB bound")
		}
		f, err := os.OpenFile(*output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(append(raw, '\n'))
		closeErr := f.Close()
		if err := errors.Join(writeErr, closeErr); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "Exported %d exact publication rows to %s; briefs remain unresolved for review.\n", len(snapshot.Rows), *output)
		return err
	}
	if (args[0] != "digest" && args[0] != "adopt") || *manifest == "" || *output != "" {
		return errors.New(usage)
	}
	if cfg.Publish.Backend != "gcs" {
		return errors.New("notification manifest adoption/digest requires explicit GCS target configuration")
	}
	b, err := readNoticeManifest(*manifest)
	if err != nil {
		return err
	}
	pub := publisher.New("", cfg.Publish.FeedPublicKey, nil, logger, publicationSettings(cfg))
	digest := storage.NoticeManifestDigest(b, b.History)
	authority := pub.NotificationFingerprint(cfg.Notifier.URL, cfg.Notifier.ReceiverContract, digest, b.Epoch)
	if args[0] == "digest" {
		return json.NewEncoder(out).Encode(map[string]string{"manifest_digest": digest, "authority_fingerprint": authority})
	}
	if b.ManifestDigest != digest || b.Authority != authority || cfg.Notifier.ManifestDigest != digest || cfg.Notifier.Epoch != b.Epoch {
		return errors.New("reviewed manifest or configured target/epoch fingerprint differs")
	}
	if cfg.Notifier.AuthorityFingerprint != "" && cfg.Notifier.AuthorityFingerprint != authority {
		return errors.New("configured notification authority differs from reviewed manifest")
	}
	db, err := storage.Open(cfg.DB.Path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	publisher.WithPublicationJournal(db)(pub)
	pub.ConfigureNotificationCapture(authority)
	if err := pub.AdoptNoticeManifest(ctx, b); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Reviewed notice bootstrap and owed intents captured locally; no publication or notification sent.")
	return err
}

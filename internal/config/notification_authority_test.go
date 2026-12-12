package config

import (
	"strings"
	"testing"
)

func TestNotificationAuthorityDefaultsToCaptureForGCS(t *testing.T) {
	cfg, err := Load(writeConfig(t, "publish: {backend: gcs}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Notifier.Authority != "capture-only" {
		t.Fatalf("GCS gained dispatch authority: %q", cfg.Notifier.Authority)
	}
	git, err := Load(writeConfig(t, "{}"))
	if err != nil {
		t.Fatal(err)
	}
	if git.Notifier.Authority != "legacy-git" {
		t.Fatal("legacy authority changed")
	}
}
func TestDurableNotifierRequiresExplicitTransferIdentity(t *testing.T) {
	base := "db: {path: data/test.db}\npublish: {backend: gcs, object_bucket: test-feed, site_url: 'https://example.org', feed_public_key: '" + strings.Repeat("a", 64) + "'}\n"
	for _, notifier := range []string{"{authority: legacy-git}", "{authority: gcs-durable, url: 'https://receiver.example/dispatch', dispatch_token: token}", "{authority: imaginary}"} {
		cfg, err := Load(writeConfig(t, base+"notifier: "+notifier))
		if err == nil {
			err = cfg.ValidateFor("bundle")
		}
		if err == nil {
			t.Fatalf("unsafe authority accepted: %s", notifier)
		}
	}
}

package config

import (
	"testing"
	"time"
)

func TestFeedObjectStorageConfiguration(t *testing.T) {
	for _, tc := range []struct {
		extra string
		valid bool
	}{
		{"object_bucket: test-feed-bundles, object_prefix: objects/sha256", true},
		{"object_bucket: test-feed-bundles", true},
		{"object_prefix: objects/sha256", false},
		{"object_bucket: 'https://attacker.invalid'", false},
		{"object_bucket: test-feed-bundles, object_prefix: '../elsewhere'", false},
	} {
		cfg, err := Load(writeConfig(t, "db: {path: data/test.db}\npublish: {repo_slug: owner/feed, site_url: 'https://example.org', feed_public_key: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', "+tc.extra+"}"))
		if err == nil {
			err = cfg.ValidateFor("drafts")
		}
		if (err == nil) != tc.valid {
			t.Errorf("%s: %v", tc.extra, err)
		}
	}
}

func TestFeedObjectRetentionConfiguration(t *testing.T) {
	const base = "publish: {repo_slug: owner/feed, site_url: 'https://example.org', feed_public_key: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', "
	for _, tc := range []struct {
		name, extra string
		valid       bool
		want        time.Duration
	}{
		{"unset", "object_bucket: test-feed-bundles", true, 0},
		{"unset without bucket", "branch: main", true, 0},
		{"valid", "object_bucket: test-feed-bundles, object_retention: 168h", true, 168 * time.Hour},
		{"minimum", "object_bucket: test-feed-bundles, object_retention: 24h", true, 24 * time.Hour},
		{"git backend explicit", "backend: git, object_bucket: test-feed-bundles, object_retention: 48h", true, 48 * time.Hour},
		{"below minimum", "object_bucket: test-feed-bundles, object_retention: 23h59m", false, 0},
		{"negative", "object_bucket: test-feed-bundles, object_retention: -48h", false, 0},
		{"without bucket", "object_retention: 168h", false, 0},
		{"not a duration", "object_bucket: test-feed-bundles, object_retention: soon", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(writeConfig(t, "db: {path: data/test.db}\n"+base+tc.extra+"}"))
			if err == nil {
				err = cfg.ValidateFor("drafts")
			}
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
			if tc.valid && cfg.Publish.ObjectRetention != tc.want {
				t.Fatalf("retention=%v want %v", cfg.Publish.ObjectRetention, tc.want)
			}
		})
	}
	cfg, err := Load(writeConfig(t, "db: {path: data/test.db}\npublish: {backend: gcs, object_bucket: test-feed, object_retention: 168h, site_url: 'https://example.org', feed_public_key: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'}"))
	if err == nil {
		err = cfg.ValidateFor("drafts")
	}
	if err == nil {
		t.Fatal("gcs backend accepted object_retention")
	}
}

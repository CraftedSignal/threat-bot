package config

import "testing"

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

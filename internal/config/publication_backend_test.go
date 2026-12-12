package config

import "testing"

func TestGCSBackendIndependentOfGitCredentials(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	cfg, err := Load(writeConfig(t, "db: {path: data/test.db}\npublish: {backend: gcs, object_bucket: test-feed, site_url: 'https://example.org', feed_public_key: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'}"))
	if err == nil {
		err = cfg.ValidateFor("bundle")
	}
	if err != nil {
		t.Fatalf("GCS requires no repository or GitHub credentials: %v", err)
	}
}
func TestPublicationBackendRejectsInvalidCombinations(t *testing.T) {
	for _, extra := range []string{"backend: other", "backend: gcs", "backend: gcs, object_bucket: test-feed, object_prefix: custom", "backend: gcs, object_bucket: test-feed, repo_slug: owner/repo"} {
		cfg, err := Load(writeConfig(t, "db: {path: data/test.db}\npublish: {site_url: 'https://example.org', feed_public_key: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', "+extra+"}"))
		if err == nil {
			err = cfg.ValidateFor("bundle")
		}
		if err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
}

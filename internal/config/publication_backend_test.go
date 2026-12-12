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

func TestGCSValidationIgnoresObsoletePublicationApp(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	for _, github := range []string{"", "github: {app_id: 123}\n", "github: {installation_id: 456}\n", "github: {app_id: 123, installation_id: 456, private_key_path: missing-obsolete.pem}\n"} {
		cfg, err := Load(writeConfig(t, "db: {path: data/test.db}\nllm: {provider: ollama, model: fixture}\npipeline: {auto_publish: true}\n"+github+"publish: {backend: gcs, object_bucket: test-feed, site_url: 'https://example.org', feed_public_key: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'}"))
		if err != nil {
			t.Fatal(err)
		}
		for _, command := range []string{"run", "publish", "bundle", "drafts", "digests"} {
			if err = cfg.ValidateFor(command); err != nil {
				t.Errorf("%s %q: GCS preflight requires obsolete App: %v", command, github, err)
			}
		}
	}
}

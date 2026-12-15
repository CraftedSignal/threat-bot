package main

import (
	"log/slog"
	"os"
	"strings"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/github"
	"github.com/craftedsignal/threat-bot/internal/publisher"
)

func publicationSettings(cfg *config.Config) publisher.PublisherOption {
	settings := publisher.WithPublicationSettings(publisher.PublicationSettings{
		SiteURL: cfg.Publish.SiteURL, Branch: cfg.Publish.Branch,
		AuthorName: cfg.Publish.AuthorName, AuthorEmail: cfg.Publish.AuthorEmail,
		ObjectBucket: cfg.Publish.ObjectBucket, ObjectPrefix: cfg.Publish.ObjectPrefix,
		ObjectRetention: cfg.Publish.ObjectRetention,
	})
	return func(p *publisher.Publisher) { settings(p); publisher.WithBackend(cfg.Publish.Backend)(p) }
}

// Storage publication is independent of repository/App credentials, including
// partially configured legacy GitHub settings.
func publicationTokenFn(cfg *config.Config, logger *slog.Logger) (func() string, error) {
	if cfg.Publish.Backend == "gcs" {
		return func() string { return "" }, nil
	}
	return newGitHubTokenFn(cfg.GitHub, logger)
}
func publicationConfigured(cfg *config.Config) bool {
	return cfg.Publish.FeedPublicKey != "" && (cfg.Publish.Backend == "gcs" && cfg.Publish.ObjectBucket != "" || cfg.Publish.RepoSlug != "")
}

// serviceGitHubTokenFns preserves strict Git publication auth while keeping
// optional source polling credentials independent of GCS publication.
func serviceGitHubTokenFns(cfg *config.Config, logger *slog.Logger) (source, publish func() string, err error) {
	publish, err = publicationTokenFn(cfg, logger)
	if err != nil || cfg.Publish.Backend != "gcs" {
		return publish, publish, err
	}
	return optionalGitHubSourceTokenFn(cfg.GitHub, logger), publish, nil
}

func optionalGitHubSourceTokenFn(cfg config.GitHubConfig, logger *slog.Logger) func() string {
	// A supplied static token wins without opening an obsolete App key file.
	if token := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); token != "" {
		return func() string { return token }
	}
	anonymous := func() string { return "" }
	if !cfg.Configured() {
		return anonymous
	}
	warn := func(reason string) {
		logger.Warn("optional GitHub source authentication unavailable; using anonymous polling", "reason", reason)
	}
	if err := cfg.Validate(); err != nil {
		warn("incomplete App configuration")
		return anonymous
	}
	raw, err := os.ReadFile(cfg.PrivateKeyPath)
	if err != nil {
		warn("App key could not be read")
		return anonymous
	}
	auth, err := github.NewAppAuth(cfg.AppID, cfg.InstallationID, raw)
	if err != nil {
		warn("App key could not be initialized")
		return anonymous
	}
	logger.Info("using GitHub App for source polling")
	return func() string {
		token, err := auth.Token()
		if err != nil {
			warn("App token refresh failed")
			return ""
		}
		return token
	}
}

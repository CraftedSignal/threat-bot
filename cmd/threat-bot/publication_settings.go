package main

import (
	"log/slog"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/publisher"
)

func publicationSettings(cfg *config.Config) publisher.PublisherOption {
	settings := publisher.WithPublicationSettings(publisher.PublicationSettings{
		SiteURL: cfg.Publish.SiteURL, Branch: cfg.Publish.Branch,
		AuthorName: cfg.Publish.AuthorName, AuthorEmail: cfg.Publish.AuthorEmail,
		ObjectBucket: cfg.Publish.ObjectBucket, ObjectPrefix: cfg.Publish.ObjectPrefix,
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

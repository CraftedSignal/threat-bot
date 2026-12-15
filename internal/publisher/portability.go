package publisher

import (
	"io"
	"strings"
	"time"
)

// PublicationSettings selects the destination and attribution without changing
// feed object identities, key derivation, or the atomic publication protocol.
type PublicationSettings struct {
	SiteURL     string
	Branch      string
	AuthorName  string
	AuthorEmail string
	// ObjectBucket stores large feed payloads outside Git history. Empty keeps
	// the legacy inline format for portable standalone deployments.
	ObjectBucket string
	ObjectPrefix string
	// ObjectRetention enables pruning of unreferenced objects under
	// ObjectPrefix once they are this old (git backend only). Zero disables.
	ObjectRetention time.Duration
}

func WithPublicationSettings(settings PublicationSettings) PublisherOption {
	return func(p *Publisher) { p.settings = settings }
}

func (p *Publisher) publicationBranch() string {
	if p.settings.Branch != "" {
		return p.settings.Branch
	}
	return "main"
}

func (p *Publisher) publicationSiteURL() string {
	if p.settings.SiteURL != "" {
		return strings.TrimRight(p.settings.SiteURL, "/")
	}
	// Standalone fixture/export callers still need an absolute canonical URL.
	// Configured publishers are required to supply their real site_url.
	return "https://example.invalid"
}

func (p *Publisher) publicationAuthor() commitAuthor {
	name, email := p.settings.AuthorName, p.settings.AuthorEmail
	if name == "" {
		name = "threat-bot"
	}
	if email == "" {
		email = "threat-bot@users.noreply.github.com"
	}
	return commitAuthor{Name: name, Email: email}
}

func (p *Publisher) contentsPayload(message, sha string, size int, writeFile func(io.Writer) error) ([]byte, error) {
	return contentsPayload(message, sha, size, writeFile, p.settings)
}

// WithObjectPruning lets this publisher prune unreferenced feed objects after a
// successful Git publication, when PublicationSettings.ObjectRetention is also
// set. Only the long-running service passes it; command-line publishers must
// not, so a second process never deletes objects.
func WithObjectPruning() PublisherOption {
	return func(p *Publisher) { p.objectPruning = true }
}

// ObjectPruningEnabled reports whether WithObjectPruning was applied.
func (p *Publisher) ObjectPruningEnabled() bool { return p.objectPruning }

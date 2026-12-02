package publisher

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var safeRetirementSlug = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func retirementRedirectContent(canonicalSlug string) []byte {
	target := "/briefs/" + canonicalSlug + "/"
	return []byte(fmt.Sprintf("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0; url=%s\"><link rel=\"canonical\" href=\"%s\"><title>Redirecting to the canonical brief</title></head><body><p>This brief was consolidated into the <a href=\"%s\">canonical brief</a>.</p></body></html>\n", target, target, target))
}

// Check the actual URL rather than listing a potentially truncated directory.
// getFileSHA records a transaction read, fencing concurrent redirect creation.
func (p *Publisher) publicBriefSlugReserved(slug string) (bool, error) {
	if slug == "" || strings.ContainsAny(slug, "/\\") || slug == "." || slug == ".." {
		return false, fmt.Errorf("unsafe public slug %q", slug)
	}
	sha, err := p.getFileSHA("site/static/briefs/" + slug + "/index.html")
	return sha != "", err
}

// stageRetirementRedirect preserves the old public URL as part of the same
// atomic commit as the segment removal and Markdown deletion. The target must
// already be a real canonical Markdown page in that same Git snapshot.
func (p *Publisher) stageRetirementRedirect(oldSlug, canonicalID, canonicalSlug string) error {
	oldSlug = normalizedSlug(oldSlug)
	canonicalSlug = normalizedSlug(firstNonEmpty(canonicalSlug, canonicalID))
	if !safeRetirementSlug.MatchString(oldSlug) || !safeRetirementSlug.MatchString(canonicalSlug) || oldSlug == canonicalSlug {
		return fmt.Errorf("retirement needs distinct safe public slugs")
	}
	targetPath := publicMarkdownPath(BundleBrief{ID: canonicalID, Slug: canonicalSlug})
	raw, _, err := p.fetchJSONFile(targetPath)
	if err != nil {
		return fmt.Errorf("reading canonical public page: %w", err)
	}
	if !bytes.HasPrefix(raw, []byte("---\n")) {
		return fmt.Errorf("canonical public page is missing or has no frontmatter")
	}
	end := bytes.Index(raw[4:], []byte("\n---"))
	if end < 0 {
		return fmt.Errorf("canonical public page has unterminated frontmatter")
	}
	var identity existingPublicIdentity
	if err := yaml.Unmarshal(raw[4:4+end], &identity); err != nil || identity.BriefID != canonicalID {
		return fmt.Errorf("canonical public page identity does not match survivor")
	}
	redirect := retirementRedirectContent(canonicalSlug)
	path := "site/static/briefs/" + oldSlug + "/index.html"
	existing, err := p.getFileSHA(path)
	if err != nil {
		return fmt.Errorf("checking existing retirement redirect: %w", err)
	}
	if existing != "" && !strings.EqualFold(existing, gitBlobSHA(redirect)) {
		return fmt.Errorf("retirement redirect path already has different content")
	}
	if _, err := p.stageGitFile(path, redirect); err != nil {
		return fmt.Errorf("staging retirement redirect: %w", err)
	}
	return nil
}

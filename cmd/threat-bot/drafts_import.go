package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/pipeline"
	"github.com/craftedsignal/threat-bot/internal/publisher"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/google/uuid"
)

// runDraftsImport previews or imports an operator-reviewed brief as a new
// pending draft. It never publishes: the publication contract is checked
// first, the draft and its duplicate-detection index rows commit in one
// transaction, and the operator publishes with `drafts approve --publish`,
// which owns every publish backend.
func runDraftsImport(db *storage.DB, args []string, out io.Writer) error {
	opts, err := parseDraftImportOptions(args)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(opts.file)
	if err != nil {
		return fmt.Errorf("reading import YAML: %w", err)
	}
	if strings.TrimSpace(string(raw)) == "" {
		return fmt.Errorf("import YAML is empty")
	}
	brief, err := publisher.ParseBriefYAML(string(raw))
	if err != nil {
		return fmt.Errorf("parsing import brief: %w", err)
	}
	if strings.TrimSpace(brief.ID) == "" {
		return fmt.Errorf("import brief needs an id")
	}
	if strings.TrimSpace(brief.Slug) == "" {
		return fmt.Errorf("import brief needs a slug")
	}
	if strings.TrimSpace(brief.Title) == "" {
		return fmt.Errorf("import brief needs a title")
	}
	publishedAt, err := time.Parse(time.RFC3339, brief.PublishedAt)
	if err != nil {
		return fmt.Errorf("import published_at must be RFC3339: %w", err)
	}
	if brief.Lastmod != "" {
		if _, err := time.Parse(time.RFC3339, brief.Lastmod); err != nil {
			return fmt.Errorf("import lastmod must be RFC3339: %w", err)
		}
	}
	// The same checks, with the same wording, as the publisher's prepareBrief.
	if err := pipeline.ValidateBriefContract(string(raw)); err != nil {
		return fmt.Errorf("publication contract: %w", err)
	}
	if issues := pipeline.ValidatePublicationConsistency(string(raw)); len(issues) > 0 {
		return fmt.Errorf("brief requires editorial review: %s", strings.Join(issues, "; "))
	}
	var cves []string
	seenCVE := map[string]bool{}
	for _, cve := range brief.CVEs {
		id := strings.ToUpper(strings.TrimSpace(cve.ID))
		if id == "" || seenCVE[id] {
			continue
		}
		seenCVE[id] = true
		cves = append(cves, id)
	}

	skipped := 0
	for _, status := range []string{storage.StatusPending, storage.StatusApproved} {
		for draft, err := range db.DraftsWithStatus(status) {
			if err != nil {
				return fmt.Errorf("listing %s drafts: %w", status, err)
			}
			existing, err := publisher.ParseBriefYAML(draft.BriefYAML)
			if err != nil {
				skipped++
				continue
			}
			if strings.EqualFold(strings.TrimSpace(existing.ID), strings.TrimSpace(brief.ID)) {
				return fmt.Errorf("brief ID %q is already used by %s draft %s", brief.ID, draft.Status, draft.ID)
			}
			if strings.EqualFold(strings.TrimSpace(existing.Slug), strings.TrimSpace(brief.Slug)) {
				return fmt.Errorf("slug %q is already used by %s draft %s", brief.Slug, draft.Status, draft.ID)
			}
		}
	}
	for _, cve := range cves {
		entries, err := db.FindByCVE(cve)
		if err != nil {
			return fmt.Errorf("looking up %s in the content index: %w", cve, err)
		}
		for _, entry := range entries {
			if entry.DraftID == "" {
				continue
			}
			status, found, err := db.DraftStatus(entry.DraftID)
			if err != nil {
				return fmt.Errorf("looking up draft %s for %s: %w", entry.DraftID, cve, err)
			}
			if found && (status == storage.StatusPending || status == storage.StatusApproved) {
				draft, err := db.GetDraft(entry.DraftID)
				if err != nil {
					return fmt.Errorf("reading indexed draft %s for %s: %w", entry.DraftID, cve, err)
				}
				existing, err := publisher.ParseBriefYAML(draft.BriefYAML)
				if err != nil {
					return fmt.Errorf("parsing indexed draft %s for %s: %w", entry.DraftID, cve, err)
				}
				// An index row can outlive a neighboring CVE's removal from
				// the draft. Only its current declared subjects prove coverage.
				for _, subject := range existing.CVEs {
					if strings.EqualFold(strings.TrimSpace(subject.ID), cve) {
						return fmt.Errorf("%s is already covered by %s draft %s; amend or approve that draft instead of importing", cve, status, entry.DraftID)
					}
				}
			}
		}
	}

	source := opts.source
	if strings.TrimSpace(source) == "" {
		source = "operator"
	}
	sourceID := opts.sourceID
	if strings.TrimSpace(sourceID) == "" {
		sourceID = "operator:" + brief.ID
	}
	sha := fmt.Sprintf("%x", sha256.Sum256(raw))
	if _, err := fmt.Fprintf(out, "Brief ID: %s\nPublic slug: %s\nTitle: %s\nPublished: %s\nCVEs: %s\nSource: %s\nSource ID: %s\nSHA256: %s\n", brief.ID, brief.Slug, brief.Title, brief.PublishedAt, strings.Join(cves, ", "), source, sourceID, sha); err != nil {
		return err
	}
	if skipped > 0 {
		if _, err := fmt.Fprintf(out, "Skipped %d draft(s) with invalid brief YAML.\n", skipped); err != nil {
			return err
		}
	}
	if !opts.apply {
		_, err := fmt.Fprintln(out, "Preview only. Review the YAML, then rerun with --apply, --expect-sha256, --operator, and --reason.")
		return err
	}
	if opts.expectSHA == "" || !strings.EqualFold(opts.expectSHA, sha) {
		return fmt.Errorf("--expect-sha256 must match the YAML hash shown in preview")
	}
	if strings.TrimSpace(opts.operator) == "" || strings.TrimSpace(opts.reason) == "" {
		return fmt.Errorf("--operator and --reason are required with --apply")
	}

	notes, err := json.Marshal([]string{fmt.Sprintf("operator import by %s: %s", opts.operator, opts.reason)})
	if err != nil {
		return fmt.Errorf("encoding validation notes: %w", err)
	}
	sourceIDs, err := json.Marshal([]string{sourceID})
	if err != nil {
		return fmt.Errorf("encoding source IDs: %w", err)
	}
	now := time.Now().UTC()
	draft := &storage.Draft{
		ID: uuid.NewString(), Status: storage.StatusPending, Score: 5,
		Source: source, SourceIDs: string(sourceIDs), BriefYAML: string(raw),
		ValidationNotes: string(notes), CreatedAt: now,
	}
	url := ""
	if len(brief.References) > 0 {
		url = brief.References[0]
	}
	entries := pipeline.OperatorContentIndexEntries(draft.ID, source, sourceID, brief.Title, url, publishedAt, cves, string(raw))
	if err := db.ImportOperatorDraft(draft, entries); err != nil {
		return fmt.Errorf("storing imported draft: %w", err)
	}
	_, err = fmt.Fprintf(out, "Imported brief %s as pending draft %s.\nReview:  threat-bot drafts show %s\nPublish: threat-bot drafts approve --publish %s\n", brief.ID, draft.ID, draft.ID, draft.ID)
	return err
}

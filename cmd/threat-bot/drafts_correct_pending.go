package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/pipeline"
	"github.com/craftedsignal/threat-bot/internal/publisher"
	"github.com/craftedsignal/threat-bot/internal/sigma"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// runDraftsCorrectPending deliberately has no publisher parameter. It is an
// offline maintenance operation on one existing candidate, followed separately
// by normal approval/publication. Callers must quiesce all other DB writers.
func runDraftsCorrectPending(db *storage.DB, args []string, out io.Writer) error {
	opts, err := parseDraftCorrectPendingOptions(args)
	if err != nil {
		return err
	}
	selected, err := db.GetDraft(opts.id)
	if err != nil {
		return err
	}
	identity, err := publisher.ParseBriefYAML(selected.BriefYAML)
	if err != nil {
		return fmt.Errorf("parsing selected identity: %w", err)
	}
	selected, snapshot, err := db.PendingCorrectionDraft(opts.id, identity.ID)
	if err != nil {
		return err
	}
	current, err := publisher.ParseBriefYAML(selected.BriefYAML)
	if err != nil {
		return fmt.Errorf("parsing selected brief: %w", err)
	}
	if current.ID != identity.ID {
		return fmt.Errorf("selected identity changed; re-preview required")
	}
	raw, err := os.ReadFile(opts.file)
	if err != nil {
		return fmt.Errorf("reading proposed YAML: %w", err)
	}
	proposed, err := publisher.ParseBriefYAML(string(raw))
	if err != nil {
		return fmt.Errorf("parsing proposed brief: %w", err)
	}
	if err := validatePendingCorrection(selected, current, proposed, string(raw)); err != nil {
		return err
	}
	currentSHA := fmt.Sprintf("%x", sha256.Sum256([]byte(selected.BriefYAML)))
	proposedSHA := fmt.Sprintf("%x", sha256.Sum256(raw))
	if currentSHA == proposedSHA {
		return fmt.Errorf("proposed YAML is unchanged; no correction to audit")
	}
	result := struct {
		Action         string   `json:"action"`
		DraftID        string   `json:"draft_id"`
		Status         string   `json:"status"`
		BriefID        string   `json:"brief_id"`
		Slug           string   `json:"slug"`
		Subjects       []string `json:"subject_cves"`
		Source         string   `json:"source"`
		SourceIDs      string   `json:"source_ids"`
		CurrentSHA     string   `json:"current_sha256"`
		ProposedSHA    string   `json:"proposed_sha256"`
		SnapshotSHA    string   `json:"snapshot_sha256"`
		BackupPath     string   `json:"backup_path,omitempty"`
		WriterRequired string   `json:"precondition"`
	}{
		Action: "preview", DraftID: selected.ID, Status: selected.Status,
		BriefID: current.ID, Slug: current.Slug, Subjects: pendingCorrectionSubjects(current),
		Source: selected.Source, SourceIDs: selected.SourceIDs,
		CurrentSHA: currentSHA, ProposedSHA: proposedSHA, SnapshotSHA: snapshot,
		WriterRequired: "offline maintenance; all other database writers quiesced",
	}
	if opts.apply {
		if opts.expectSHA != currentSHA {
			return fmt.Errorf("current YAML changed or expected SHA256 is incorrect; re-preview required")
		}
		if opts.expectProposedSHA != proposedSHA {
			return fmt.Errorf("proposed YAML changed or expected SHA256 is incorrect; re-preview required")
		}
		if opts.expectSnapshotSHA != snapshot {
			return fmt.Errorf("selected row snapshot changed or expected SHA256 is incorrect; re-preview required")
		}
		backup, err := backupPendingCorrection(opts.backupDir, selected.ID, selected.BriefYAML)
		if err != nil {
			return err
		}
		if err := db.ApplyPendingEditorialCorrection(storage.PendingEditorialCorrection{
			DraftID: selected.ID, BriefID: current.ID, PreviousYAML: selected.BriefYAML,
			RevisedYAML: string(raw), ExpectedSnapshotSHA256: snapshot,
			Operator: opts.operator, Reason: opts.reason, BackupPath: backup,
		}); err != nil {
			return err
		}
		result.Action, result.BackupPath = "corrected", backup
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func pendingCorrectionDocument(raw string) (map[string]any, error) {
	decoder := yaml.NewDecoder(strings.NewReader(raw))
	var document map[string]any
	if err := decoder.Decode(&document); err != nil {
		return nil, err
	}
	if len(document) == 0 {
		return nil, fmt.Errorf("brief YAML must be a nonempty mapping")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("brief YAML must contain exactly one document")
	}
	return document, nil
}

func pendingCorrectionSubjects(brief *publisher.BundleBrief) []string {
	var ids []string
	for _, cve := range brief.CVEs {
		if id := strings.ToUpper(strings.TrimSpace(cve.ID)); id != "" {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

func validatePendingCorrection(draft *storage.Draft, current, proposed *publisher.BundleBrief, raw string) error {
	if current.PublishedAt != proposed.PublishedAt || current.Lastmod != proposed.Lastmod {
		return fmt.Errorf("pending correction must preserve exact publication/lastmod timestamps")
	}
	oldDocument, err := pendingCorrectionDocument(draft.BriefYAML)
	if err != nil {
		return fmt.Errorf("selected YAML: %w", err)
	}
	newDocument, err := pendingCorrectionDocument(raw)
	if err != nil {
		return fmt.Errorf("proposed YAML: %w", err)
	}
	for _, field := range []string{"id", "slug", "event_id", "published_at", "source", "lastmod", "revision", "revision_history", "updates"} {
		oldValue, oldPresent := oldDocument[field]
		newValue, newPresent := newDocument[field]
		if oldPresent != newPresent || !reflect.DeepEqual(oldValue, newValue) {
			return fmt.Errorf("pending correction must preserve %s", field)
		}
	}
	if !slices.Equal(pendingCorrectionSubjects(current), pendingCorrectionSubjects(proposed)) {
		return fmt.Errorf("pending correction must preserve declared subject CVEs")
	}
	if err := validatePendingMetadata(draft, current); err != nil {
		return err
	}
	if err := pipeline.ValidateBriefContract(raw); err != nil {
		return fmt.Errorf("publication contract: %w", err)
	}
	if issues := pipeline.ValidatePublicationConsistency(raw); len(issues) > 0 {
		return fmt.Errorf("brief requires editorial review: %s", strings.Join(issues, "; "))
	}
	for _, rule := range proposed.Rules {
		if problems := sigma.Problems(rule.Title, sigma.LogSource(rule.LogSource), rule.Detection); len(problems) > 0 {
			return fmt.Errorf("invalid Sigma rule %q: %s", rule.Title, strings.Join(problems, "; "))
		}
	}
	_, _, _, publish, err := publisher.RenderPublicBriefMarkdown(*proposed, nil)
	if err != nil {
		return fmt.Errorf("public projection contract: %w", err)
	}
	if !publish {
		return fmt.Errorf("proposed brief is suppressed by the public projection contract")
	}
	return nil
}

// Existing merge metadata must already agree. Correction has no authority to
// infer missing history or stamp a pending candidate as a published revision.
func validatePendingMetadata(draft *storage.Draft, current *publisher.BundleBrief) error {
	if (draft.Lastmod == nil) != (current.Lastmod == "") {
		return fmt.Errorf("selected SQL/YAML lastmod metadata disagrees; separate review required")
	}
	if draft.Lastmod != nil {
		if !pendingTimestampMatches(*draft.Lastmod, current.Lastmod) {
			return fmt.Errorf("selected SQL/YAML lastmod metadata disagrees; separate review required")
		}
	}
	var events []storage.UpdateEvent
	if draft.UpdateLog != "" {
		if err := json.Unmarshal([]byte(draft.UpdateLog), &events); err != nil {
			return fmt.Errorf("selected update metadata is invalid: %w", err)
		}
	}
	if draft.UpdateCount != len(events) || len(events) != len(current.UpdateLog) {
		return fmt.Errorf("selected SQL/YAML update metadata disagrees; separate review required")
	}
	for i, event := range events {
		update := current.UpdateLog[i]
		if !pendingTimestampMatches(event.At, update.At) || event.Level != update.Level || event.Summary != update.Summary || !slices.Equal(event.Sources, update.Sources) || !slices.Equal(event.SourceURLs, update.SourceURLs) {
			return fmt.Errorf("selected SQL/YAML update metadata disagrees; separate review required")
		}
	}
	return nil
}

// Update writers serialize YAML with RFC3339 seconds while SQL retains nanos.
// Only the writer's seconds form may lose precision; fractional YAML stays exact.
func pendingTimestampMatches(sqlTime time.Time, yamlTime string) bool {
	at, err := time.Parse(time.RFC3339Nano, yamlTime)
	return err == nil && (sqlTime.Equal(at) || yamlTime == at.Format(time.RFC3339) && sqlTime.Truncate(time.Second).Equal(at))
}

func backupPendingCorrection(dir, id, original string) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("creating private backup directory: %w", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("backup directory must be private (mode 0700)")
	}
	path, err := backupDraftYAML(dir, id, original)
	if err != nil {
		return "", err
	}
	// The shared helper syncs the private file; sync its directory entry too.
	folder, err := os.Open(dir)
	if err != nil {
		return "", fmt.Errorf("opening backup directory for sync: %w", err)
	}
	defer func() { _ = folder.Close() }()
	if err := folder.Sync(); err != nil {
		return "", fmt.Errorf("syncing backup directory: %w", err)
	}
	return path, nil
}

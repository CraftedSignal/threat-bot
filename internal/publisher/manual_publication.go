package publisher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedsegment"
)

// ErrManualExistingPublication is returned only after complete pinned native
// identity inspection. It preserves the preexisting revision contract; arbitrary
// manual errors must never become permission for generic publication.
var ErrManualExistingPublication = errors.New("existing_publication_uses_legacy_revision_contract")

func manualRefusal(reason string) error {
	return fmt.Errorf("%w: %s", storage.ErrManualPublication, reason)
}
func (p *Publisher) manualCapability() error {
	if (p.backend != "" && p.backend != "git") || p.journal == nil || p.llmClient != nil || p.objectPruning || p.outbox != nil {
		return manualRefusal("selected_git_publisher_required")
	}
	if p.publication != nil || len(p.pending) != 0 || len(p.pendingDigests) != 0 || len(p.pendingRetirements) != 0 || len(p.pendingDrafts) != 0 {
		return manualRefusal("selected_publisher_not_empty")
	}
	return nil
}
func (p *Publisher) manualFingerprint() string {
	raw, _ := json.Marshal(struct {
		Backend, Repo, Branch, FeedKeySHA256, Site string
		Settings                                   PublicationSettings
	}{"git", p.repoSlug, p.publicationBranch(), storage.ManualHash([]byte(p.publicKey)), p.publicationSiteURL(), p.settings})
	return storage.ManualHash(raw)
}
func manualPreparedHash(b BundleBrief) string {
	raw, _ := json.Marshal(NormalizePublicationMetadata(b))
	return storage.ManualHash(raw)
}
func manualIdentity(b BundleBrief) storage.ManualIdentity {
	b = NormalizePublicationMetadata(b)
	subjects := make([]string, 0, len(b.CVEs))
	for _, c := range b.CVEs {
		subjects = append(subjects, c.ID)
	}
	return storage.ManualIdentity{ID: b.ID, EventID: b.EventID, Slug: b.Slug, PublishedAt: b.PublishedAt, Subjects: subjects}
}
func (p *Publisher) manualPrepared(core storage.ManualPublicationCore) (*BundleBrief, error) {
	if core.Fingerprint != p.manualFingerprint() {
		return nil, manualRefusal("publication_config_changed")
	}
	b, e := p.prepareBriefAt(core.CandidateYAML, core.Preparation.At)
	if e != nil {
		return nil, e
	}
	normalized := NormalizePublicationMetadata(*b)
	b = &normalized
	path, body, _, publish, e := RenderPublicBriefMarkdown(*b, nil)
	if e != nil {
		return nil, e
	}
	identity, _ := json.Marshal(manualIdentity(*b))
	expected, _ := json.Marshal(core.Identity)
	if !publish || path != core.Preparation.MarkdownPath || storage.ManualHash(body) != core.Preparation.MarkdownSHA256 || manualPreparedHash(*b) != core.Preparation.PreparedSHA256 || !bytes.Equal(identity, expected) {
		return nil, manualRefusal("pinned_preparation_changed")
	}
	return b, nil
}

// AdmitManualDraft performs only native read-only preparation before the atomic
// SQLite admission. A crash immediately after this call is recoverable by main.
func (p *Publisher) AdmitManualDraft(id string, approvedOnly bool) (string, error) {
	if e := p.manualCapability(); e != nil {
		return "", e
	}
	unlock, e := p.journal.LockPublication()
	if e != nil {
		return "", e
	}
	defer unlock()
	if e = p.recoverPublicationLocked(); e != nil {
		return "", e
	}
	existing, e := p.journal.GetManualPublication(id)
	if e != nil {
		return "", e
	}
	if existing != nil {
		if _, e = p.manualPrepared(existing.Intent.Core); e != nil {
			return "", e
		}
		_, a, b, e := p.journal.ManualPublicationSnapshot(id)
		if e != nil {
			return "", e
		}
		if a != existing.Intent.Core.DraftSHA256 || b != existing.Intent.Core.SourceSHA256 {
			return "", manualRefusal("resume_source_changed")
		}
		return existing.Intent.Core.AcceptanceID, nil
	}
	draft, snapshot, source, e := p.journal.ManualPublicationSnapshot(id)
	if e != nil {
		return "", e
	}
	if (approvedOnly && draft.Status != storage.StatusApproved) || (!approvedOnly && draft.Status != storage.StatusPending) {
		return "", manualRefusal("admission_status")
	}
	at := time.Now().UTC()
	b, e := p.prepareBriefAt(draft.BriefYAML, at)
	if e != nil {
		return "", e
	}
	normalized := NormalizePublicationMetadata(*b)
	b = &normalized
	path, markdown, _, publish, e := RenderPublicBriefMarkdown(*b, nil)
	if e != nil {
		return "", e
	}
	if !publish {
		return "", manualRefusal("public_markdown_required")
	}
	tx, e := p.beginGitPublication("")
	if e != nil {
		return "", e
	}
	p.publication = tx
	defer func() { p.publication = nil }()
	core := storage.ManualPublicationCore{DraftID: id, CandidateYAML: draft.BriefYAML, CandidateSHA256: storage.ManualHash([]byte(draft.BriefYAML)), Identity: manualIdentity(*b), Fingerprint: p.manualFingerprint(), Preparation: storage.ManualPreparation{Contract: storage.ManualPreparationContract, At: at, PreparedSHA256: manualPreparedHash(*b), MarkdownPath: path, MarkdownSHA256: storage.ManualHash(markdown)}}
	_, published, e := p.manualSelected(tx, core, false)
	if e != nil {
		return "", e
	}
	if published != nil {
		return "", ErrManualExistingPublication
	}
	if b.Revision != 1 || len(b.RevisionHistory) != 0 {
		return "", manualRefusal("first_publication_only")
	}
	baseline, e := p.manualAbsence(tx, core)
	if e != nil {
		return "", e
	}
	core.Baseline = baseline
	r, e := p.journal.AdmitManualPublication(core, snapshot, source, approvedOnly)
	if e != nil {
		return "", e
	}
	return r.Intent.Core.AcceptanceID, nil
}

// manualSelected scans complete immutable native Git metadata at one pinned
// tree, including unlisted segments and a retained flat bundle. It reads no
// mutable branch download URL. An orphan selected path/index is not absence.
func (p *Publisher) manualSelected(tx *gitPublication, core storage.ManualPublicationCore, absence bool) (storage.ManualGitBaseline, *BundleBrief, error) {
	if !storage.ManualGitHashValid(tx.baseCommit) || !storage.ManualGitHashValid(tx.baseTree) {
		return storage.ManualGitBaseline{}, nil, manualRefusal("native_git_identity")
	}
	entries, e := p.publicationTree(tx.baseTree)
	if e != nil {
		return storage.ManualGitBaseline{}, nil, e
	}
	for path, entry := range entries {
		if !storage.ManualGitHashValid(entry.SHA) {
			return storage.ManualGitBaseline{}, nil, manualRefusal("native_tree_hash")
		}
		if absence && (strings.EqualFold(path, core.Preparation.MarkdownPath) || strings.EqualFold(path, "site/static/briefs/"+normalizedSlug(core.Identity.Slug)+"/index.html")) {
			return storage.ManualGitBaseline{}, nil, manualRefusal("selected_public_path_exists")
		}
	}
	manifest, manifestSHA, e := p.fetchManifest()
	if e != nil {
		return storage.ManualGitBaseline{}, nil, e
	}
	if (entries[manifestPath].SHA != "") != (manifestSHA != "") || (manifestSHA != "" && manifestSHA != entries[manifestPath].SHA) {
		return storage.ManualGitBaseline{}, nil, manualRefusal("manifest_tree_binding")
	}
	if absence && len(manifest.BriefLocations[core.Identity.ID]) != 0 {
		return storage.ManualGitBaseline{}, nil, manualRefusal("selected_index_exists")
	}
	paths := map[string]*SegmentEntry{}
	for i := range manifest.Segments {
		entry := &manifest.Segments[i]
		path := "output/" + entry.Path
		if entries[path].SHA == "" {
			return storage.ManualGitBaseline{}, nil, manualRefusal("listed_segment_missing")
		}
		paths[path] = entry
	}
	for path, entry := range entries {
		if entry.Type != "blob" || !strings.HasPrefix(path, "output/briefs/") {
			continue
		}
		if _, e := feedsegment.Parse(strings.TrimPrefix(path, "output/")); e != nil {
			return storage.ManualGitBaseline{}, nil, manualRefusal("unknown_segment_path")
		}
		if _, ok := paths[path]; !ok {
			paths[path] = nil
		}
	}
	ordered := make([]string, 0, len(paths))
	for path := range paths {
		ordered = append(ordered, path)
	}
	sort.Strings(ordered)
	seenID, seenEvent, seenSlug := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var selected *BundleBrief
	register := func(raw BundleBrief, legacy bool) error {
		b := NormalizePublicationMetadata(raw)
		slug := normalizedSlug(b.Slug)
		matches := b.ID == core.Identity.ID || b.EventID == core.Identity.EventID || (slug != "" && slug == normalizedSlug(core.Identity.Slug))
		if absence && matches {
			return manualRefusal("selected_identity_exists")
		}
		if !legacy {
			if seenID[b.ID] || seenEvent[b.EventID] || (slug != "" && seenSlug[slug]) {
				return manualRefusal("ambiguous_canonical_identity")
			}
			seenID[b.ID] = true
			seenEvent[b.EventID] = true
			seenSlug[slug] = true
		}
		if matches && !absence {
			if b.ID != core.Identity.ID || b.EventID != core.Identity.EventID || b.Slug != core.Identity.Slug || b.PublishedAt != core.Identity.PublishedAt || (selected != nil && !legacy) {
				return manualRefusal("selected_target_identity")
			}
			if !legacy || selected == nil {
				copy := b
				selected = &copy
			}
		}
		return nil
	}
	for _, path := range ordered {
		var content *SegmentContent
		var sha string
		if paths[path] != nil {
			content, sha, e = p.fetchManifestSegment(*paths[path])
		} else {
			content, sha, e = p.fetchSegment(path)
		}
		if e != nil {
			return storage.ManualGitBaseline{}, nil, e
		}
		if sha != entries[path].SHA {
			return storage.ManualGitBaseline{}, nil, manualRefusal("segment_tree_binding")
		}
		for _, b := range content.Briefs {
			if e = register(b, false); e != nil {
				return storage.ManualGitBaseline{}, nil, e
			}
		}
	}
	if entries[bundlePath].SHA != "" {
		bundle, sha, e := p.fetchBundle()
		if e != nil {
			return storage.ManualGitBaseline{}, nil, e
		}
		if sha != entries[bundlePath].SHA {
			return storage.ManualGitBaseline{}, nil, manualRefusal("legacy_tree_binding")
		}
		for _, b := range bundle.Briefs {
			if e = register(b, true); e != nil {
				return storage.ManualGitBaseline{}, nil, e
			}
		}
	}
	proof, _ := json.Marshal(struct {
		Contract    string
		Identity    storage.ManualIdentity
		Path, State string
	}{storage.ManualPublicationContract, core.Identity, core.Preparation.MarkdownPath, "complete-selected-absence"})
	return storage.ManualGitBaseline{Commit: tx.baseCommit, Tree: tx.baseTree, SelectedSHA256: storage.ManualHash(proof)}, selected, nil
}
func (p *Publisher) manualAbsence(tx *gitPublication, core storage.ManualPublicationCore) (storage.ManualGitBaseline, error) {
	b, _, e := p.manualSelected(tx, core, true)
	return b, e
}

type manualNativeCommit struct {
	SHA  string `json:"sha"`
	Tree struct {
		SHA string `json:"sha"`
	} `json:"tree"`
	Parents []struct {
		SHA string `json:"sha"`
	} `json:"parents"`
	Message string `json:"message"`
}

func (p *Publisher) manualCommit(sha string) (manualNativeCommit, error) {
	var c manualNativeCommit
	if !storage.ManualGitHashValid(sha) {
		return c, manualRefusal("commit_hash")
	}
	if e := p.gitJSON(context.Background(), http.MethodGet, "git/commits/"+sha, nil, &c, nil); e != nil {
		return c, e
	}
	if c.SHA != sha || !storage.ManualGitHashValid(c.Tree.SHA) || c.Parents == nil || len(c.Parents) > 1 {
		return c, manualRefusal("commit_metadata_or_merge")
	}
	for _, parent := range c.Parents {
		if !storage.ManualGitHashValid(parent.SHA) {
			return c, manualRefusal("parent_hash")
		}
	}
	return c, nil
}

// Returns only a complete bounded single-parent history. Exhaustion, a merge,
// missing/truncated metadata or an unknown ancestor is refusal, not noncommit.
func (p *Publisher) manualAncestry(head string, targets map[string]bool, stop string) (map[string]bool, error) {
	found := map[string]bool{}
	visited := map[string]bool{}
	at := head
	for i := 0; i <= storage.ManualGitHistoryLimit; i++ {
		if visited[at] {
			return nil, manualRefusal("ancestry_cycle")
		}
		visited[at] = true
		if targets[at] {
			found[at] = true
		}
		if at == stop || len(found) == len(targets) {
			return found, nil
		}
		c, e := p.manualCommit(at)
		if e != nil {
			return nil, e
		}
		if len(c.Parents) == 0 {
			return found, nil
		}
		at = c.Parents[0].SHA
	}
	return nil, manualRefusal("ancestry_limit")
}
func cloneManual(m storage.ManualPublicationIntent) storage.ManualPublicationIntent {
	raw, _ := json.Marshal(m)
	var copy storage.ManualPublicationIntent
	_ = json.Unmarshal(raw, &copy)
	return copy
}
func (p *Publisher) verifyManualTarget(m storage.ManualPublicationIntent, epoch storage.ManualGitEpoch) error {
	c, e := p.manualCommit(epoch.TargetCommit)
	if e != nil {
		return e
	}
	if c.Tree.SHA != epoch.TargetTree || len(c.Parents) != 1 || c.Parents[0].SHA != epoch.Base.Commit || c.Message != "chore: manual publication "+m.Core.AcceptanceID {
		return fmt.Errorf("%w: sealed_commit_binding tree=%t parent=%t message=%t", storage.ErrManualPublication, c.Tree.SHA == epoch.TargetTree, len(c.Parents) == 1 && c.Parents[0].SHA == epoch.Base.Commit, c.Message == "chore: manual publication "+m.Core.AcceptanceID)
	}
	saved := p.publication
	p.publication = &gitPublication{baseCommit: epoch.TargetCommit, baseTree: epoch.TargetTree, staged: map[string]stagedGitFile{}, readPaths: map[string]struct{}{}}
	defer func() { p.publication = saved }()
	entries, e := p.publicationTree(epoch.TargetTree)
	if e != nil {
		return e
	}
	entry, ok := entries[m.Core.Preparation.MarkdownPath]
	if !ok || entry.Type != "blob" || !entry.SizeKnown || entry.Size <= 0 || entry.Size > storage.ManualOutboxBytes || entry.SHA != epoch.SelectedBlob {
		return manualRefusal("selected_target_path")
	}
	body, e := p.fetchBlob(entry.SHA, entry.Size)
	if e != nil {
		return e
	}
	if storage.ManualHash(body) != m.Core.Preparation.MarkdownSHA256 || gitBlobSHA(body) != entry.SHA {
		return manualRefusal("selected_target_blob")
	}
	_, selected, e := p.manualSelected(p.publication, m.Core, false)
	if e != nil {
		return e
	}
	if selected == nil || manualPreparedHash(*selected) != m.Core.Preparation.PreparedSHA256 {
		return manualRefusal("selected_target_prepared_state")
	}
	return nil
}
func manualAllRejected(m storage.ManualPublicationIntent) bool {
	for _, s := range m.Sends {
		if s.Outcome != storage.ManualSendDefiniteNonFastForward {
			return false
		}
	}
	return true
}
func (p *Publisher) commitManualLocal(r *storage.ManualPublicationRecord, epoch storage.ManualGitEpoch, head string) error {
	if e := p.verifyManualTarget(r.Intent, epoch); e != nil {
		return e
	}
	if r.Intent.Phase != storage.ManualPhaseCommitted {
		next := cloneManual(r.Intent)
		next.Phase = storage.ManualPhaseCommitted
		next.LastError = ""
		next.Commit = &storage.ManualCommitProof{AcceptanceID: next.Core.AcceptanceID, CoreSHA256: next.Core.AcceptanceID, SourceSHA256: next.Core.SourceSHA256, TargetCommit: epoch.TargetCommit, TargetTree: epoch.TargetTree, BaseCommit: epoch.Base.Commit, SelectedBlob: epoch.SelectedBlob, ObservedHead: head}
		updated, e := p.journal.AdvanceManualPublication(*r, next)
		if e != nil {
			return e
		}
		r = updated
	} else if r.Row == nil {
		// Reconstruct from exact committed intent after an old restore-only drop.
		updated, e := p.journal.AdvanceManualPublication(*r, r.Intent)
		if e != nil {
			return e
		}
		r = updated
	}
	return p.journal.FinishManualPublication(*r)
}

// RecoverManualDraft owns one exact selected acceptance and never restores or
// flushes unrelated buffers. The OS lock spans reconciliation through local ack.
func (p *Publisher) RecoverManualDraft(id string) error {
	if e := p.manualCapability(); e != nil {
		return e
	}
	unlock, e := p.journal.LockPublication()
	if e != nil {
		return e
	}
	defer unlock()
	if e = p.recoverPublicationLocked(); e != nil {
		return e
	}
	r, e := p.journal.GetManualPublication(id)
	if e != nil {
		return e
	}
	if r == nil {
		return nil
	}
	if r.Intent.Core.Fingerprint != p.manualFingerprint() {
		return manualRefusal("publication_config_changed")
	}
	// Read native current ref first. No PATCH or mutable transaction is open.
	fresh, e := p.beginGitPublication("")
	if e != nil {
		return e
	}
	targets := map[string]bool{r.Intent.Core.Baseline.Commit: true}
	for _, epoch := range r.Intent.Epochs {
		targets[epoch.Base.Commit] = true
		if epoch.TargetCommit != "" {
			targets[epoch.TargetCommit] = true
		}
	}
	ancestry, e := p.manualAncestry(fresh.baseCommit, targets, r.Intent.Core.Baseline.Commit)
	if e != nil {
		return e
	}
	for i := len(r.Intent.Epochs) - 1; i >= 0; i-- {
		epoch := r.Intent.Epochs[i]
		if epoch.TargetCommit != "" && ancestry[epoch.TargetCommit] {
			return p.commitManualLocal(r, epoch, fresh.baseCommit)
		}
	}
	if r.Intent.Phase == storage.ManualPhaseCommitted {
		return manualRefusal("committed_target_not_reachable")
	}
	prepared, e := p.manualPrepared(r.Intent.Core)
	if e != nil {
		return e
	}
	r, e = p.journal.EnsureManualPublicationQueue(*r)
	if e != nil {
		return e
	}
	for {
		m := r.Intent
		var last *storage.ManualGitEpoch
		if len(m.Epochs) > 0 {
			last = &m.Epochs[len(m.Epochs)-1]
		}
		if last != nil && last.TargetCommit != "" && fresh.baseCommit == last.Base.Commit {
			r, e = p.sendManualTarget(r, *last)
			if e != nil {
				return e
			}
			if r.Intent.Phase == storage.ManualPhaseCommitted {
				return p.journal.FinishManualPublication(*r)
			}
			// Only a definitive rejection can reach here. Read the new global base,
			// then rebuild every shared artifact rather than reusing staged indexes.
			fresh, e = p.beginGitPublication("")
			if e != nil {
				return e
			}
			if fresh.baseCommit == last.Base.Commit {
				continue
			}
		}
		if last != nil && last.TargetCommit != "" && !manualAllRejected(r.Intent) {
			return manualRefusal("unknown_send_blocks_new_target")
		}
		base := m.Core.Baseline.Commit
		if last != nil {
			base = last.Base.Commit
		}
		if fresh.baseCommit != base {
			found, e := p.manualAncestry(fresh.baseCommit, map[string]bool{base: true}, base)
			if e != nil {
				return e
			}
			if !found[base] {
				return manualRefusal("changed_or_unknown_ancestry")
			}
		}
		reuseUnsealed := last != nil && last.TargetCommit == "" && fresh.baseCommit == last.Base.Commit
		if (!reuseUnsealed && len(r.Intent.Epochs) >= storage.ManualExecutionLimit) || len(r.Intent.Sends) >= storage.ManualExecutionLimit {
			return manualRefusal("execution_budget_exhausted")
		}
		p.publication = fresh
		baseline, e := p.manualAbsence(fresh, m.Core)
		p.publication = nil
		if e != nil {
			return e
		}
		if baseline.SelectedSHA256 != m.Core.Baseline.SelectedSHA256 {
			return manualRefusal("selected_baseline_changed")
		}
		next := cloneManual(r.Intent)
		if reuseUnsealed {
			if next.Epochs[len(next.Epochs)-1].Base != baseline {
				return manualRefusal("unsealed_baseline_changed")
			}
		} else {
			next.Epochs = append(next.Epochs, storage.ManualGitEpoch{Base: baseline})
		}
		r, e = p.journal.AdvanceManualPublication(*r, next)
		if e != nil {
			return e
		}
		fresh.message = "chore: manual publication " + m.Core.AcceptanceID
		p.publication = fresh
		p.manualAt = m.Core.Preparation.At
		p.pending = []BundleBrief{*prepared}
		p.rejectedIDs = nil
		e = p.flushSegmentedRelease()
		p.pending = nil
		p.manualAt = time.Time{}
		p.publication = nil
		if e != nil {
			return e
		}
		if len(p.rejectedIDs) > 0 {
			return manualRefusal("native_release_rejected_selected")
		}
		staged, ok := fresh.staged[m.Core.Preparation.MarkdownPath]
		if !ok || staged.deleted {
			return manualRefusal("selected_markdown_not_staged")
		}
		// Native first-publication preparation cannot silently repair identity.
		path, body, _, publish, e := RenderPublicBriefMarkdown(*prepared, nil)
		if e != nil {
			return e
		}
		if !publish || path != m.Core.Preparation.MarkdownPath || staged.sha != gitBlobSHA(body) {
			return manualRefusal("staged_candidate_identity_changed")
		}
		// Native segmented staging rewrites the generic release message. Bind the
		// selected acceptance only after staging and before the durable seal.
		fresh.message = "chore: manual publication " + m.Core.AcceptanceID
		tree, target, e := p.sealGitPublication(fresh)
		if e != nil {
			return e
		}
		next = cloneManual(r.Intent)
		epoch := &next.Epochs[len(next.Epochs)-1]
		epoch.TargetCommit = target
		epoch.TargetTree = tree
		epoch.SelectedBlob = staged.sha
		next.Phase = storage.ManualPhaseDispatching
		r, e = p.journal.AdvanceManualPublication(*r, next)
		if e != nil {
			return e
		}
		r, e = p.sendManualTarget(r, *epoch)
		if e != nil {
			return e
		}
		if r.Intent.Phase == storage.ManualPhaseCommitted {
			return p.journal.FinishManualPublication(*r)
		}
		fresh, e = p.beginGitPublication("")
		if e != nil {
			return e
		}
	}
}

// Exactly one physical PATCH per call. The generic retrying gitJSON transport
// is intentionally not used for this mutating operation: every dispatch/result
// has its own durable entry and shares the same total counter across restarts.
func (p *Publisher) sendManualTarget(r *storage.ManualPublicationRecord, epoch storage.ManualGitEpoch) (*storage.ManualPublicationRecord, error) {
	if len(r.Intent.Sends) >= storage.ManualExecutionLimit {
		return r, manualRefusal("physical_send_budget_exhausted")
	}
	if e := p.verifyManualTarget(r.Intent, epoch); e != nil {
		return r, e
	}
	next := cloneManual(r.Intent)
	next.Sends = append(next.Sends, storage.ManualGitSend{ID: len(next.Sends) + 1, TargetCommit: epoch.TargetCommit, Outcome: storage.ManualSendPending})
	updated, e := p.journal.AdvanceManualPublication(*r, next)
	if e != nil {
		return r, e
	}
	r = updated
	ctx := context.Background()
	if e = p.awaitRateLimit(ctx); e != nil {
		return r, e
	}
	payload, _ := json.Marshal(map[string]any{"sha": epoch.TargetCommit, "force": false})
	endpoint := fmt.Sprintf("%s/repos/%s/git/refs/heads/%s", p.apiURL, p.repoSlug, url.PathEscape(p.publicationBranch()))
	req, e := http.NewRequestWithContext(ctx, http.MethodPatch, endpoint, bytes.NewReader(payload))
	if e != nil {
		return r, e
	}
	p.setHeaders(req)
	outcome := storage.ManualSendUnknown
	var sendErr error
	var accepted bool
	singleSend := *p.client
	singleSend.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, e := singleSend.Do(req)
	if e != nil {
		sendErr = e
	} else {
		p.recordRateLimit(resp)
		// GitHub PATCH-ref acknowledgment is HTTP200. Accepted/no-content or
		// any other2xx echo is not proof the selected ref was updated.
		if resp.StatusCode == http.StatusOK {
			var ref struct {
				Object struct {
					SHA string `json:"sha"`
				} `json:"object"`
			}
			raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 65537))
			e = readErr
			if e == nil && len(raw) <= 65536 {
				e = json.Unmarshal(raw, &ref)
			} else if e == nil {
				e = manualRefusal("ref_response_oversized")
			}
			if e == nil && ref.Object.SHA == epoch.TargetCommit {
				outcome = storage.ManualSendAccepted
				accepted = true
			} else {
				sendErr = manualRefusal("ref_response_unknown")
			}
		} else {
			body, e := io.ReadAll(io.LimitReader(resp.Body, githubErrorBodyBytes))
			if e != nil {
				sendErr = e
			} else {
				sendErr = &githubAPIError{status: resp.StatusCode, body: string(body)}
				if isNonFastForward(sendErr) {
					outcome = storage.ManualSendDefiniteNonFastForward
				}
			}
		}
		discardClose(resp.Body)
	}
	next = cloneManual(r.Intent)
	next.Sends[len(next.Sends)-1].Outcome = outcome
	// The remote fact remains durable even when a source changed during HTTP.
	// Recording a send result is not a new dispatch; commit fact bypasses only
	// that source guard and final acknowledgment still requires exact source.
	if accepted {
		next.Phase = storage.ManualPhaseCommitted
		next.Commit = &storage.ManualCommitProof{AcceptanceID: next.Core.AcceptanceID, CoreSHA256: next.Core.AcceptanceID, SourceSHA256: next.Core.SourceSHA256, TargetCommit: epoch.TargetCommit, TargetTree: epoch.TargetTree, BaseCommit: epoch.Base.Commit, SelectedBlob: epoch.SelectedBlob, ObservedHead: epoch.TargetCommit}
	}
	updated, e = p.journal.AdvanceManualPublication(*r, next)
	if e != nil {
		return r, e
	}
	r = updated
	if accepted {
		return r, nil
	}
	if outcome == storage.ManualSendDefiniteNonFastForward {
		return r, nil
	}
	return r, fmt.Errorf("manual ref outcome unknown; acceptance retained: %w", sendErr)
}

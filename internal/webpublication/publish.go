package webpublication

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

type receipt struct {
	Recipe  feedstore.Ref           `json:"recipe"`
	Outcome feedstore.CommitOutcome `json:"outcome"`
}

// PublishPrepared and Resume share the exact same durable recovery path. Neither
// invokes the renderer, clock, source selector, nor a new operation identity.
func (c *Coordinator) PublishPrepared(ctx context.Context, id string) (feedstore.CommitOutcome, error) {
	return c.Resume(ctx, id)
}
func (c *Coordinator) Resume(ctx context.Context, id string) (feedstore.CommitOutcome, error) {
	var zero feedstore.CommitOutcome
	if c.Store == nil || c.Journal == nil {
		return zero, fmt.Errorf("missing durable publication adapter")
	}
	unlock, e := c.Journal.LockPublication()
	if e != nil {
		return zero, e
	}
	defer unlock()
	binding, e := c.Store.ReadWebOperation(ctx, id)
	if e != nil {
		return zero, fmt.Errorf("exact operation binding unavailable: %w", e)
	}
	if binding.AuthoritySHA256 != hashJSON(c.Policy) {
		return zero, fmt.Errorf("operation authority differs from fixed policy")
	}
	ref, r, e := c.readRecipe(ctx, binding.Recipe.SHA256)
	if e != nil {
		return zero, e
	}
	if ref != binding.Recipe || r.ID != id || hashJSON(policyFor(r.Trust)) != binding.AuthoritySHA256 {
		return zero, fmt.Errorf("operation recipe binding mismatch")
	}
	if e = c.verifyRecipeBindings(ctx, r); e != nil {
		return zero, e
	}
	a, e := c.Journal.LoadPublicationAttempt("web", id)
	if e != nil {
		return zero, e
	}
	plan, e := marshalRecipeRef(ref)
	if e != nil {
		return zero, e
	}
	if a == nil || a.State == "preparing" {
		clock, e := time.Parse(time.RFC3339Nano, r.Report.Clock)
		if e != nil {
			return zero, e
		}
		a, e = c.Journal.RestoreWebPublicationAttempt(id, r.Fingerprint, clock, plan, ref.SHA256)
		if e != nil {
			return zero, e
		}
	}
	if e = validateAttempt(a, r, ref); e != nil {
		return zero, e
	}
	op := feedstore.Operation{ID: r.ID, PayloadSHA256: ref.SHA256}
	if a.State == "complete" || a.State == "committed" {
		var saved receipt
		if e = strict(a.Receipt, &saved); e != nil {
			return zero, e
		}
		if saved.Recipe != ref || saved.Outcome.Status != "committed" {
			return zero, fmt.Errorf("invalid persisted receipt")
		}
		canonical, check := c.Store.Reconcile(ctx, feedstore.Web, op, saved.Outcome.Root, maxAncestry)
		if check != nil {
			return canonical, fmt.Errorf("persisted terminal receipt lacks canonical commitment: %w", check)
		}
		if canonical != saved.Outcome {
			return zero, fmt.Errorf("persisted terminal receipt differs from canonical outcome")
		}
		if e = c.verifyCommitted(ctx, r, saved.Outcome); e != nil {
			return zero, e
		}
		if a.State == "committed" {
			if e = c.Journal.CompletePublicationAttempt(id); e != nil {
				return saved.Outcome, e
			}
		}
		return saved.Outcome, nil
	}
	if a.State == "sealed" {
		if e = c.Journal.MarkPublicationUnknown(id); e != nil {
			return zero, e
		}
	} else if a.State != "unknown" {
		return zero, fmt.Errorf("unsealed or aborted attempt cannot resume")
	}
	out, e := c.Store.Reconcile(ctx, feedstore.Web, op, feedstore.Ref{}, maxAncestry)
	switch {
	case errors.Is(e, feedstore.ErrNotFound):
		// Only replay the same immutable recipe/base/entries. Fence absence is never
		// used to abort or build a replacement operation; Commit arbitrates any race.
		changes := make([]feedstore.Change, 0, len(r.Desired)+len(r.Deleted))
		for _, d := range r.Desired {
			entry := d.Entry
			changes = append(changes, feedstore.Change{Path: d.Path, Entry: &entry})
		}
		for _, p := range r.Deleted {
			changes = append(changes, feedstore.Change{Path: p, Delete: true})
		}
		out, e = c.Store.Commit(ctx, feedstore.Web, r.Base, r.BaseGeneration, op, &r.Trust.Source, changes)
	case errors.Is(e, feedstore.ErrUnknown):
		// Reconcile exposes a verified fenced candidate only when it can identify
		// that exact candidate. Verify its complete bytes before retrying head CAS.
		if out.Root == (feedstore.Ref{}) {
			return out, e
		}
		if check := c.verifyCommitted(ctx, r, feedstore.CommitOutcome{Status: "committed", Root: out.Root, Sequence: out.Sequence}); check != nil {
			return out, check
		}
		out, e = c.Store.Resume(ctx, feedstore.Web, op, maxAncestry)
	}
	if e != nil {
		if errors.Is(e, feedstore.ErrConflict) && out.Status == "conflict" {
			e = errors.Join(e, c.Journal.AbortPublicationAttempt(id))
		}
		return out, e
	}
	if out.Status != "committed" {
		return out, fmt.Errorf("unexpected Web outcome")
	}
	if e = c.verifyCommitted(ctx, r, out); e != nil {
		return out, e
	}
	raw, e := marshalReceipt(receipt{Recipe: ref, Outcome: out})
	if e != nil {
		return out, e
	}
	if e = c.Journal.ConfirmPublicationAttempt(id, raw); e != nil {
		return out, fmt.Errorf("%w: remote committed; local receipt: %v", feedstore.ErrUnknown, e)
	}
	if e = c.Journal.CompletePublicationAttempt(id); e != nil {
		return out, e
	}
	return out, nil
}
func validateAttempt(a *storage.PublicationAttempt, r Recipe, ref feedstore.Ref) error {
	if a == nil || a.ID != r.ID || a.Namespace != "web" || a.Fingerprint != r.Fingerprint || len(a.Rows) != 0 || a.RenderTime.Format(time.RFC3339Nano) != r.Report.Clock || a.Digest != ref.SHA256 {
		return fmt.Errorf("journal identity/digest mismatch")
	}
	var saved feedstore.Ref
	if e := strict(a.Plan, &saved); e != nil {
		return e
	}
	if saved != ref {
		return fmt.Errorf("journal recipe reference mismatch")
	}
	return nil
}
func (c *Coordinator) verifyRecipeBindings(ctx context.Context, r Recipe) error {
	// Recovery applies the same byte/path MIME check as fresh preparation, before
	// any journal restoration, head mutation or terminal-success claim.
	for _, d := range r.Desired {
		body, e := c.Store.ReadWebArtifact(ctx, d.Entry)
		if e != nil {
			return fmt.Errorf("sealed Web output unavailable: %w", e)
		}
		actual, e := fileMIME(d.Path, body)
		if e != nil || actual != d.Entry.MediaType {
			return fmt.Errorf("sealed Web output MIME mismatch: %s", d.Path)
		}
	}

	if _, e := c.verifySource(ctx, r.Trust); e != nil {
		return e
	}
	if e := c.verifyPublicBodies(ctx, r.Trust); e != nil {
		return e
	}
	if e := c.ancestry(ctx, r.ObservedFeedHead, r.Trust.Source); e != nil {
		return e
	}
	if r.Base == nil {
		for _, d := range r.Desired {
			if d.Retained {
				return fmt.Errorf("retained asset without prior Web root")
			}
		}
		if len(r.Deleted) != 0 {
			return fmt.Errorf("deletion without prior Web root")
		}
		return nil
	}
	previous, e := c.LoadPrevious(ctx, *r.Base, r.BaseGeneration)
	if e != nil {
		return e
	}
	if previous.RecipeRef != *r.PreviousRecipe || !same(previous.Recipe.Report.RouteState, r.Report.PreviousState) || previous.Recipe.Trust.FeedAnchor != r.Trust.FeedAnchor {
		return fmt.Errorf("previous recipe/state binding mismatch")
	}
	desired := map[string]DesiredFile{}
	for _, d := range r.Desired {
		desired[d.Path] = d
	}
	deleted := map[string]bool{}
	for _, p := range r.Deleted {
		deleted[p] = true
	}
	for _, old := range previous.Recipe.Desired {
		next, ok := desired[old.Path]
		if !ok {
			if !deleted[old.Path] {
				return fmt.Errorf("missing exact deletion")
			}
			delete(deleted, old.Path)
			continue
		}
		if next.Retained && next.Entry != old.Entry || retainedAsset(old.Path, old.Entry.MediaType) && next.Entry != old.Entry {
			return fmt.Errorf("previous asset byte identity mismatch")
		}
	}
	if len(deleted) != 0 {
		return fmt.Errorf("deletion outside previous output set")
	}
	prior := map[string]feedstore.Entry{}
	for _, d := range previous.Recipe.Desired {
		prior[d.Path] = d.Entry
	}
	for _, d := range r.Desired {
		if d.Retained {
			if prior[d.Path] != d.Entry {
				return fmt.Errorf("retained asset absent from exact prior root")
			}
			entry, _, e := c.Store.Resolve(ctx, feedstore.Web, r.Base.Root, d.Path)
			if e != nil || entry != d.Entry {
				return fmt.Errorf("retained asset bytes unavailable: %v", e)
			}
		}
	}
	return nil
}
func (c *Coordinator) verifyCommitted(ctx context.Context, r Recipe, out feedstore.CommitOutcome) error {
	root, e := c.Store.ReadRoot(ctx, feedstore.Web, out.Root)
	if e != nil {
		return e
	}
	if root.Sequence != out.Sequence || root.Operation.ID != r.ID || root.Operation.PayloadSHA256 != hashJSON(r) || root.Source == nil || *root.Source != r.Trust.Source || (root.Previous == nil) != (r.Base == nil) || r.Base != nil && (*root.Previous != r.Base.Root || root.Sequence != r.Base.Sequence+1) || r.Base == nil && root.Sequence != 1 {
		return fmt.Errorf("receipt/candidate root binding mismatch")
	}
	tree, e := c.Store.Walk(ctx, feedstore.Web, out.Root, maxEntries)
	if e != nil {
		return e
	}
	if len(tree) != len(r.Desired) {
		return fmt.Errorf("candidate complete output map mismatch")
	}
	for _, d := range r.Desired {
		if tree[d.Path] != d.Entry {
			return fmt.Errorf("candidate desired entry mismatch")
		}
		entry, _, e := c.Store.Resolve(ctx, feedstore.Web, out.Root, d.Path)
		if e != nil || entry != d.Entry {
			return fmt.Errorf("candidate output bytes unavailable: %v", e)
		}
	}
	return nil
}

func marshalReceipt(r receipt) ([]byte, error) { return json.Marshal(r) }

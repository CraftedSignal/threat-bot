package publisher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/pkg/publicfeed"
)

// Feed object pruning removes immutable GCS objects that the published Git
// tree no longer references. Every failure mode must mean "delete later" or
// "do nothing": a deleted object that a pointer still names breaks the public
// site build and the bot's own reads.
//
// A pass runs synchronously, after a Git publication has moved the branch ref,
// on the goroutine that serializes publications. See pruneFeedObjectsAfterPublication.
const (
	// objectPruneMinRetention mirrors config.MinObjectRetention; shorter values
	// disable pruning even for programmatic callers.
	objectPruneMinRetention = 24 * time.Hour
	// objectPruneInterval rate-limits passes (attempts, not successes).
	objectPruneInterval = 10 * time.Minute
	// objectPruneMaxDeletes bounds deletions per pass.
	objectPruneMaxDeletes = 200
	// objectPruneMaxPointerBytes is the largest Git blob examined for a pointer.
	objectPruneMaxPointerBytes = 2048
	objectPruneMaxPages        = 1000
	objectPruneMaxBodyBytes    = 16 << 20
	objectPruneStateSuffix     = ".feed-object-prune-v1.json"
	objectPruneDefaultPath     = "objects/sha256"
	// publicationTreeMaxRequests bounds a complete Git tree walk, including the
	// level-by-level fallback for truncated recursive listings.
	publicationTreeMaxRequests = 256
	// pruneObservationGap is the longest time between two completed passes for
	// which "first seen unreferenced" marks stay valid. After a longer gap an
	// object could have been referenced and unreferenced again unobserved, so
	// every timer restarts.
	pruneObservationGap = 24 * time.Hour
)

// feedPointerPath is the one rule for where a feed-object pointer may live in
// the Git tree: a path ending in ".json" (the feed readers apply the same
// rule). The pass only inspects such blobs, so writers must not put a pointer
// anywhere else.
func feedPointerPath(path string) bool { return strings.HasSuffix(path, ".json") }

func errPointerPath(path string) error {
	return fmt.Errorf("refusing to write a feed object pointer to %q: pointers must live in .json files", path)
}

// errRateLimitedRead is returned to maintenance reads that would otherwise
// sleep until the GitHub rate limit resets.
var errRateLimitedRead = errors.New("github rate limit is below the floor")

type maintenanceReadKey struct{}

// withMaintenanceRead marks a context as belonging to background maintenance:
// its GitHub reads never touch paid-publication admission and never sleep on
// the rate limit.
func withMaintenanceRead(ctx context.Context) context.Context {
	return context.WithValue(ctx, maintenanceReadKey{}, true)
}

func isMaintenanceRead(ctx context.Context) bool {
	marked, _ := ctx.Value(maintenanceReadKey{}).(bool)
	return marked
}

// objectPruneTimeout bounds a whole pass, including its network calls. It is a
// variable only so tests can shorten it.
var objectPruneTimeout = 2 * time.Minute

var (
	objectHashPattern       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	objectGenerationPattern = regexp.MustCompile(`^[0-9]{1,20}$`)
)

// pruneAbort ends a pass without deleting anything further.
type pruneAbort struct {
	reason string
	err    error
	attrs  []any
	// level and message default to a WARN "feed object pruning skipped".
	level   slog.Level
	message string
}

func (a *pruneAbort) Error() string { return a.reason }

func abortPrune(reason string, err error, attrs ...any) *pruneAbort {
	return &pruneAbort{reason: reason, err: err, attrs: attrs, level: slog.LevelWarn, message: "feed object pruning skipped"}
}

// abortGitHubRead classifies a failed GitHub read by type: a rate-limited read
// is its own skip reason, everything else keeps the caller's reason.
func abortGitHubRead(reason string, err error, attrs ...any) *pruneAbort {
	if errors.Is(err, errRateLimitedRead) {
		reason = "github_rate_limited"
	}
	return abortPrune(reason, err, attrs...)
}

// abortDamagedTree is the one skip that is an ERROR: the published tree itself
// points at a feed object the bucket does not hold intact.
func abortDamagedTree(reason string, err error, attrs ...any) *pruneAbort {
	abort := abortPrune(reason, err, attrs...)
	abort.level = slog.LevelError
	abort.message = "feed object pruning skipped: the published tree references a feed object that is missing or has the wrong size"
	return abort
}

// httpStatusError carries an HTTP status so callers classify by code, never text.
type httpStatusError struct {
	op     string
	status int
}

func (e *httpStatusError) Error() string { return fmt.Sprintf("%s: HTTP %d", e.op, e.status) }

// objectPruneStateStore persists the unreferenced-since map.
type objectPruneStateStore interface {
	// load returns nil, nil when no state exists.
	load() ([]byte, error)
	save([]byte) error
}

// objectPruneFileStore writes one JSON file by atomic temp-file + rename. The
// file lives next to the SQLite journal on the persistent volume. The generic
// processing_checkpoints table was rejected: ProcessingSummary counts every
// row there as a pending candidate, so a permanent row would skew that metric.
type objectPruneFileStore struct{ path string }

func (s objectPruneFileStore) load() ([]byte, error) {
	f, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, objectPruneMaxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > objectPruneMaxBodyBytes {
		return nil, fmt.Errorf("prune state exceeds %d bytes", objectPruneMaxBodyBytes)
	}
	return raw, nil
}

func (s objectPruneFileStore) save(raw []byte) (err error) {
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, filepath.Base(s.path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(raw); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), s.path); err != nil {
		return err
	}
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

type objectPruneState struct {
	Version int    `json:"version"`
	Bucket  string `json:"bucket"`
	Prefix  string `json:"prefix"`
	// LastPass is when the last pass computed the referenced set and saved
	// state. Zero means unknown.
	LastPass     time.Time            `json:"last_pass"`
	Unreferenced map[string]time.Time `json:"unreferenced_since"`
}

func (p *Publisher) objectPruneStateStore() (objectPruneStateStore, error) {
	if p.pruneStore != nil {
		return p.pruneStore, nil
	}
	if p.journal == nil {
		return nil, fmt.Errorf("no durable journal for prune state")
	}
	path, err := p.journal.SidecarPath(objectPruneStateSuffix)
	if err != nil {
		return nil, err
	}
	return objectPruneFileStore{path: path}, nil
}

// loadObjectPruneState treats missing, unreadable, corrupt or foreign state as
// empty: every timer restarts, which only delays deletion. The zero time means
// the last completed pass is unknown.
func (p *Publisher) loadObjectPruneState(store objectPruneStateStore, bucket, prefix string) (map[string]time.Time, time.Time) {
	empty := map[string]time.Time{}
	raw, err := store.load()
	if err != nil {
		p.logger.Warn("feed object pruning state unreadable; restarting retention timers", "error", err)
		return empty, time.Time{}
	}
	if raw == nil {
		return empty, time.Time{}
	}
	var state objectPruneState
	if err := json.Unmarshal(raw, &state); err != nil || state.Version != 1 {
		p.logger.Warn("feed object pruning state corrupt; restarting retention timers", "error", err)
		return empty, time.Time{}
	}
	if state.Bucket != bucket || state.Prefix != prefix {
		p.logger.Warn("feed object pruning state belongs to another location; restarting retention timers")
		return empty, time.Time{}
	}
	for hash, at := range state.Unreferenced {
		if !objectHashPattern.MatchString(hash) || at.IsZero() {
			p.logger.Warn("feed object pruning state corrupt; restarting retention timers")
			return empty, time.Time{}
		}
	}
	if state.Unreferenced == nil {
		return empty, state.LastPass
	}
	return state.Unreferenced, state.LastPass
}

func saveObjectPruneState(store objectPruneStateStore, bucket, prefix string, since map[string]time.Time, lastPass time.Time) error {
	raw, err := json.Marshal(objectPruneState{Version: 1, Bucket: bucket, Prefix: prefix, LastPass: lastPass.UTC(), Unreferenced: since})
	if err != nil {
		return err
	}
	return store.save(raw)
}

func (p *Publisher) objectPruneNow() time.Time {
	if p.pruneClock != nil {
		return p.pruneClock()
	}
	return time.Now()
}

func (p *Publisher) objectPrunePrefix() string {
	if p.settings.ObjectPrefix == "" {
		return objectPruneDefaultPath
	}
	return p.settings.ObjectPrefix
}

// objectPruneEnabled requires both the configured retention and the explicit
// WithObjectPruning option, which only the long-running service sets.
func (p *Publisher) objectPruneEnabled() bool {
	return p.objectPruning && p.settings.ObjectRetention >= objectPruneMinRetention &&
		p.settings.ObjectBucket != "" && (p.backend == "" || p.backend == "git") && p.repoSlug != ""
}

// noteObjectStored remembers hashes this process stored or re-verified. They are
// never pruned for the retention period, covering any stored-but-not-yet-
// referenced window even if a pass were ever invoked inside one.
func (p *Publisher) noteObjectStored(hash string) {
	if !p.objectPruneEnabled() {
		return
	}
	p.pruneMu.Lock()
	defer p.pruneMu.Unlock()
	if p.recentObjects == nil {
		p.recentObjects = map[string]time.Time{}
	}
	p.recentObjects[hash] = p.objectPruneNow()
}

func (p *Publisher) recentObjectHashes(now time.Time, retention time.Duration) map[string]bool {
	p.pruneMu.Lock()
	defer p.pruneMu.Unlock()
	protected := make(map[string]bool, len(p.recentObjects))
	for hash, at := range p.recentObjects {
		if now.Sub(at) >= retention && !at.After(now) {
			delete(p.recentObjects, hash)
			continue
		}
		protected[hash] = true
	}
	return protected
}

// pruneFeedObjectsAfterPublication is called only after a Git publication moved
// the branch ref and its transaction closed. It never returns an error, never
// panics outward and never starts a goroutine.
//
// The only caller is withAtomicPublication, after the branch ref moved and the
// transaction closed. The legacy Contents-API paths (Flush without segments,
// PublishDigest) never enter a transaction and do not trigger passes.
//
// Serialization: every publication entry point runs on the one goroutine that
// drives the pipeline/service loop, and nested transactions are refused by the
// p.publication check in withAtomicPublication. A pass runs on that goroutine
// after the transaction closed, so no in-process storeObject call can
// interleave with it.
func (p *Publisher) pruneFeedObjectsAfterPublication() {
	if !p.objectPruneEnabled() || p.publication != nil || p.storageTx != nil {
		// Disabled, or a transaction is open: never prune inside one.
		return
	}
	now := p.objectPruneNow()
	if !p.pruneLast.IsZero() && now.Sub(p.pruneLast) < objectPruneInterval {
		return
	}
	p.pruneLast = now
	defer func() {
		if r := recover(); r != nil {
			p.logger.Warn("feed object pruning skipped", "reason", "panic", "error", fmt.Sprint(r))
		}
	}()
	ctx, cancel := context.WithTimeout(withMaintenanceRead(context.Background()), objectPruneTimeout)
	defer cancel()
	if abort := p.runObjectPrune(ctx, now); abort != nil {
		attrs := []any{"reason", abort.reason}
		if abort.err != nil {
			attrs = append(attrs, "error", abort.err)
		}
		p.logger.Log(ctx, abort.level, abort.message, append(attrs, abort.attrs...)...)
	}
}

type storedObject struct {
	name, hash, generation string
	created                time.Time
	size                   int64
}

func (p *Publisher) runObjectPrune(ctx context.Context, now time.Time) *pruneAbort {
	bucket, prefix, retention := p.settings.ObjectBucket, p.objectPrunePrefix(), p.settings.ObjectRetention
	if err := publicfeed.ValidateObjectStorage(bucket, prefix); err != nil {
		return abortPrune("invalid_location", err)
	}
	store, err := p.objectPruneStateStore()
	if err != nil {
		return abortPrune("state_unwritable", err)
	}
	since, lastPass := p.loadObjectPruneState(store, bucket, prefix)

	head, tree, err := p.pruneHead(ctx)
	if err != nil {
		return abortGitHubRead("tree_unavailable", err)
	}
	entries, err := p.completePublicationTree(ctx, tree)
	if err != nil {
		return abortGitHubRead("tree_unavailable", err)
	}
	referenced, abort := p.referencedObjects(ctx, entries, bucket, prefix)
	if abort != nil {
		return abort
	}
	if len(referenced) == 0 {
		return abortPrune("no_references", errors.New("refusing to prune with no references"))
	}

	client, err := p.gcsClient()
	if err != nil {
		return abortPrune("list_failed", err)
	}
	stored, err := listFeedObjects(ctx, client, bucket, prefix)
	if err != nil {
		return abortPrune("list_failed", err)
	}
	byHash := make(map[string]storedObject, len(stored))
	for _, object := range stored {
		byHash[object.hash] = object
	}
	var missing []string
	for hash, ref := range referenced {
		object, ok := byHash[hash]
		switch {
		case !ok:
			missing = append(missing, hash)
		case object.size != ref.Size:
			return abortDamagedTree("referenced_object_mismatch", fmt.Errorf("stored size %d differs from pointer size %d", object.size, ref.Size), "hash", hash)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return abortDamagedTree("referenced_object_missing", errors.New("dangling pointer"), "missing", len(missing), "hashes", missing[:min(5, len(missing))])
	}

	// Marks are only valid under continuous observation: without a recent
	// completed pass an object may have been referenced and unreferenced again
	// unseen, so an old mark could overstate how long it has been unreferenced.
	timersRestarted := lastPass.IsZero() || lastPass.After(now) || now.Sub(lastPass) > pruneObservationGap
	if timersRestarted {
		since = map[string]time.Time{}
	}

	protected := p.recentObjectHashes(now, retention)
	next := make(map[string]time.Time, len(stored))
	var unreferenced []storedObject
	var unreferencedBytes int64
	for _, object := range stored {
		if _, ok := referenced[object.hash]; ok || protected[object.hash] {
			continue
		}
		at, known := since[object.hash]
		if !known || at.After(now) {
			// Unknown, or a timestamp from the future (clock skew): restart.
			at = now
		}
		next[object.hash] = at
		unreferenced = append(unreferenced, object)
		unreferencedBytes += object.size
	}
	var eligible []storedObject
	for _, object := range unreferenced {
		if now.Sub(next[object.hash]) >= retention && !object.created.After(now) && now.Sub(object.created) >= retention {
			eligible = append(eligible, object)
		}
	}
	sort.Slice(eligible, func(i, j int) bool {
		a, b := next[eligible[i].hash], next[eligible[j].hash]
		if !a.Equal(b) {
			return a.Before(b)
		}
		return eligible[i].name < eligible[j].name
	})
	if len(eligible) > objectPruneMaxDeletes {
		eligible = eligible[:objectPruneMaxDeletes]
	}

	// State must be durable before any deletion.
	if err := saveObjectPruneState(store, bucket, prefix, next, now); err != nil {
		return abortPrune("state_unwritable", err)
	}

	deleted, deletedBytes := 0, int64(0)
	if len(eligible) > 0 {
		// Last cheap guard: the branch must still be the head the references
		// were computed from.
		current, err := p.pruneHeadRef(ctx)
		if err != nil {
			return abortGitHubRead("tree_unavailable", err)
		}
		if current != head {
			return abortPrune("branch_moved", errors.New("publication branch advanced during the pass"))
		}
		var stop *pruneAbort
		for _, object := range eligible {
			if err := ctx.Err(); err != nil {
				stop = abortPrune("deadline_exceeded", err)
				break
			}
			outcome, err := deleteFeedObject(ctx, client, bucket, object)
			if err != nil {
				var statusErr *httpStatusError
				if errors.As(err, &statusErr) {
					stop = abortPrune("delete_refused", err, "status", statusErr.status)
				} else {
					stop = abortPrune("delete_failed", err)
				}
				break
			}
			switch outcome {
			case deleteDone:
				deleted++
				deletedBytes += object.size
				delete(next, object.hash)
			case deleteGone:
				delete(next, object.hash)
			case deleteChanged:
				// Replaced since the listing; leave it for a later pass.
			}
		}
		if deleted > 0 || len(next) != len(unreferenced) {
			if err := saveObjectPruneState(store, bucket, prefix, next, now); err != nil {
				p.logger.Warn("feed object pruning skipped", "reason", "state_unwritable", "stage", "after_delete", "error", err)
			}
		}
		if stop != nil {
			stop.attrs = append(stop.attrs, "deleted", deleted, "deleted_bytes", deletedBytes)
			return stop
		}
	}
	summary := []any{
		"referenced", len(referenced), "stored", len(stored), "unreferenced", len(unreferenced),
		"eligible", len(eligible), "deleted", deleted, "deleted_bytes", deletedBytes, "unreferenced_bytes", unreferencedBytes}
	if timersRestarted {
		summary = append(summary, "timers_restarted", true)
	}
	p.logger.Info("feed object pruning pass", summary...)
	return nil
}

// pruneHeadRef returns the commit SHA the publication branch points at.
func (p *Publisher) pruneHeadRef(ctx context.Context) (string, error) {
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := p.gitJSON(ctx, http.MethodGet, "git/ref/heads/"+url.PathEscape(p.publicationBranch()), nil, &ref, nil); err != nil {
		return "", err
	}
	if ref.Object.SHA == "" {
		return "", fmt.Errorf("GitHub returned an empty %s ref", p.publicationBranch())
	}
	return ref.Object.SHA, nil
}

func (p *Publisher) pruneHead(ctx context.Context) (commitSHA, treeSHA string, err error) {
	commitSHA, err = p.pruneHeadRef(ctx)
	if err != nil {
		return "", "", err
	}
	var commit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if err := p.gitJSON(ctx, http.MethodGet, "git/commits/"+commitSHA, nil, &commit, nil); err != nil {
		return "", "", err
	}
	if commit.Tree.SHA == "" {
		return "", "", fmt.Errorf("GitHub returned an empty head tree")
	}
	return commitSHA, commit.Tree.SHA, nil
}

// referencedObjects returns the objects named by pointer blobs in the tree that
// live in the configured bucket and prefix, keyed by SHA-256. A pointer-typed
// blob that fails validation, or any unreadable candidate, aborts the pass.
func (p *Publisher) referencedObjects(ctx context.Context, entries map[string]publicationTreeEntry, bucket, prefix string) (map[string]ObjectReference, *pruneAbort) {
	paths := make([]string, 0, len(entries))
	for path, entry := range entries {
		switch entry.Type {
		case "blob":
		case "tree", "commit":
			// A directory, or a submodule pointer: neither holds a blob itself.
			continue
		default:
			return nil, abortPrune("tree_unavailable", fmt.Errorf("tree entry %s has unexpected type %q", path, entry.Type))
		}
		if !feedPointerPath(path) {
			continue
		}
		if !entry.SizeKnown {
			return nil, abortPrune("tree_unavailable", fmt.Errorf("tree entry %s has no size", path))
		}
		if entry.Size > 0 && entry.Size <= objectPruneMaxPointerBytes {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	locationPrefix := "https://storage.googleapis.com/" + bucket + "/" + prefix + "/"
	referenced := map[string]ObjectReference{}
	for _, path := range paths {
		entry := entries[path]
		ref, abort := p.classifyBlob(ctx, path, entry)
		if abort != nil {
			return nil, abort
		}
		if ref == nil || ref.URL != locationPrefix+ref.SHA256+".json" {
			continue
		}
		referenced[ref.SHA256] = *ref
	}
	// The referenced set is complete: keep exactly the cache entries whose
	// blob is in the current tree.
	present := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry.Type == "blob" {
			present[entry.SHA] = struct{}{}
		}
	}
	p.pruneMu.Lock()
	for sha := range p.pruneBlobs {
		if _, ok := present[sha]; !ok {
			delete(p.pruneBlobs, sha)
		}
	}
	p.pruneMu.Unlock()
	return referenced, nil
}

// classifyBlob returns the validated pointer in a blob, or nil when the blob is
// not a feed-object pointer. Results are cached per immutable blob SHA.
func (p *Publisher) classifyBlob(ctx context.Context, path string, entry publicationTreeEntry) (*ObjectReference, *pruneAbort) {
	p.pruneMu.Lock()
	cached, ok := p.pruneBlobs[entry.SHA]
	p.pruneMu.Unlock()
	if ok {
		return cached, nil
	}
	raw, err := p.fetchSmallBlob(ctx, entry.SHA, entry.Size)
	if err != nil {
		return nil, abortGitHubRead("blob_unavailable", err, "path", path)
	}
	ref, err := parseObjectPointer(raw)
	if err != nil {
		return nil, abortPrune("pointer_invalid", err, "path", path)
	}
	p.pruneMu.Lock()
	if p.pruneBlobs == nil {
		p.pruneBlobs = map[string]*ObjectReference{}
	}
	p.pruneBlobs[entry.SHA] = ref
	p.pruneMu.Unlock()
	return ref, nil
}

// parseObjectPointer never guesses: a pointer-typed document must validate, and
// an undecodable document that mentions the pointer type is rejected.
func parseObjectPointer(raw []byte) (*ObjectReference, error) {
	var marker struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &marker); err != nil {
		if bytes.Contains(raw, []byte(publicfeed.FeedObjectType)) {
			return nil, fmt.Errorf("undecodable document mentions %s: %w", publicfeed.FeedObjectType, err)
		}
		return nil, nil
	}
	if marker.Type != publicfeed.FeedObjectType {
		return nil, nil
	}
	var ref ObjectReference
	if err := json.Unmarshal(raw, &ref); err != nil {
		return nil, fmt.Errorf("decoding feed object reference: %w", err)
	}
	if err := ref.Validate(); err != nil {
		return nil, err
	}
	return &ref, nil
}

// fetchSmallBlob reads a Git blob under ctx and verifies its size and SHA.
func (p *Publisher) fetchSmallBlob(ctx context.Context, sha string, size int64) ([]byte, error) {
	if !validBlobSHA(sha) || size <= 0 || size > objectPruneMaxPointerBytes {
		return nil, fmt.Errorf("invalid blob request %q (%d bytes)", sha, size)
	}
	if err := p.awaitRateLimit(ctx); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/git/blobs/%s", p.apiURL, p.repoSlug, sha), nil)
	if err != nil {
		return nil, err
	}
	p.setHeaders(req)
	req.Header.Set("Accept", "application/vnd.github.raw+json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer discardClose(resp.Body)
	p.recordRateLimit(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{op: "reading Git blob", status: resp.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, size+1))
	if err != nil {
		return nil, err
	}
	if err := validateBlobBytes(sha, size, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// listFeedObjects lists live objects under prefix. Only names that match the
// content-addressed pattern are considered; everything else is ignored.
func listFeedObjects(ctx context.Context, client *http.Client, bucket, prefix string) ([]storedObject, error) {
	pattern := regexp.MustCompile("^" + regexp.QuoteMeta(prefix) + "/([0-9a-f]{64})\\.json$")
	var out []storedObject
	seen := map[string]bool{}
	token, previous := "", ""
	for page := 0; ; page++ {
		if page >= objectPruneMaxPages {
			return nil, fmt.Errorf("object listing exceeds %d pages", objectPruneMaxPages)
		}
		query := url.Values{
			"prefix":     {prefix + "/"},
			"maxResults": {"1000"},
			"fields":     {"items(name,generation,timeCreated,size),nextPageToken"},
		}
		if token != "" {
			query.Set("pageToken", token)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://storage.googleapis.com/storage/v1/b/"+bucket+"/o?"+query.Encode(), nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("listing feed objects: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, objectPruneMaxBodyBytes+1))
		discardClose(resp.Body)
		if resp.StatusCode != http.StatusOK {
			return nil, &httpStatusError{op: "listing feed objects", status: resp.StatusCode}
		}
		if readErr != nil {
			return nil, fmt.Errorf("listing feed objects: %w", readErr)
		}
		if len(body) > objectPruneMaxBodyBytes {
			return nil, fmt.Errorf("object listing page exceeds %d bytes", objectPruneMaxBodyBytes)
		}
		var decoded struct {
			Items []struct {
				Name        string `json:"name"`
				Generation  string `json:"generation"`
				TimeCreated string `json:"timeCreated"`
				Size        string `json:"size"`
			} `json:"items"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := json.Unmarshal(body, &decoded); err != nil {
			return nil, fmt.Errorf("malformed object listing: %w", err)
		}
		for _, item := range decoded.Items {
			match := pattern.FindStringSubmatch(item.Name)
			if match == nil {
				continue
			}
			created, err := time.Parse(time.RFC3339Nano, item.TimeCreated)
			size, sizeErr := strconv.ParseInt(item.Size, 10, 64)
			if err != nil || sizeErr != nil || size <= 0 || !objectGenerationPattern.MatchString(item.Generation) {
				return nil, fmt.Errorf("malformed listing entry for %s", item.Name)
			}
			if seen[item.Name] {
				return nil, fmt.Errorf("duplicate listing entry for %s", item.Name)
			}
			seen[item.Name] = true
			out = append(out, storedObject{name: item.Name, hash: match[1], generation: item.Generation, created: created, size: size})
		}
		if decoded.NextPageToken == "" {
			return out, nil
		}
		if decoded.NextPageToken == token || decoded.NextPageToken == previous {
			return nil, fmt.Errorf("object listing page token did not advance")
		}
		previous, token = token, decoded.NextPageToken
	}
}

type deleteOutcome int

const (
	deleteDone deleteOutcome = iota
	deleteGone
	deleteChanged
)

// deleteFeedObject removes exactly the listed generation. Anything other than
// success, already-gone or precondition-failed is an error carrying its status.
func deleteFeedObject(ctx context.Context, client *http.Client, bucket string, object storedObject) (deleteOutcome, error) {
	if !objectGenerationPattern.MatchString(object.generation) {
		return 0, fmt.Errorf("invalid generation for %s", object.name)
	}
	query := url.Values{"generation": {object.generation}, "ifGenerationMatch": {object.generation}}
	endpoint := "https://storage.googleapis.com/storage/v1/b/" + bucket + "/o/" + url.PathEscape(object.name) + "?" + query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("deleting feed object: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	discardClose(resp.Body)
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return deleteDone, nil
	case http.StatusNotFound:
		return deleteGone, nil
	case http.StatusPreconditionFailed:
		return deleteChanged, nil
	}
	return 0, &httpStatusError{op: "deleting feed object", status: resp.StatusCode}
}

// completePublicationTree lists every entry of a tree. GitHub truncates a
// recursive listing at 100,000 entries or 7 MB; when that happens the tree is
// read one level at a time instead, descending into each sub-tree with the same
// fallback. The pass fails closed: any failed request, a truncated flat
// listing, an entry of an unexpected type, or more than
// publicationTreeMaxRequests requests abort it. Object pruning and publication
// conflict checks share this complete view of the repository.
func (p *Publisher) completePublicationTree(ctx context.Context, root string) (map[string]publicationTreeEntry, error) {
	requests := 0
	entries := map[string]publicationTreeEntry{}
	fetch := func(sha string, recursive bool) ([]publicationTreeEntry, bool, error) {
		if requests >= publicationTreeMaxRequests {
			return nil, false, fmt.Errorf("listing the publication tree needs more than %d requests", publicationTreeMaxRequests)
		}
		requests++
		return p.fetchPublicationTree(ctx, sha, recursive)
	}
	add := func(prefix string, entry publicationTreeEntry) error {
		if prefix != "" {
			entry.Path = prefix + "/" + entry.Path
		}
		if _, exists := entries[entry.Path]; exists {
			return fmt.Errorf("publication tree listing returned a duplicate path")
		}
		entries[entry.Path] = entry
		return nil
	}
	var walk func(sha, prefix string) error
	walk = func(sha, prefix string) error {
		list, truncated, err := fetch(sha, true)
		if err != nil {
			return err
		}
		if !truncated {
			for _, entry := range list {
				if err := add(prefix, entry); err != nil {
					return err
				}
			}
			return nil
		}
		flat, truncated, err := fetch(sha, false)
		if err != nil {
			return err
		}
		if truncated {
			return fmt.Errorf("publication tree level %q is truncated", prefix)
		}
		for _, entry := range flat {
			if strings.Contains(entry.Path, "/") {
				return fmt.Errorf("publication tree level %q returned a nested path", prefix)
			}
			switch entry.Type {
			case "blob":
				if err := add(prefix, entry); err != nil {
					return err
				}
			case "tree":
				subtree := entry.Path
				if prefix != "" {
					subtree = prefix + "/" + subtree
				}
				if err := add(prefix, entry); err != nil {
					return err
				}
				if err := walk(entry.SHA, subtree); err != nil {
					return err
				}
			case "commit":
				// A submodule pointer holds no blob of this repository, but it
				// remains part of the complete tree used for conflict checks.
				if err := add(prefix, entry); err != nil {
					return err
				}
			default:
				return fmt.Errorf("publication tree entry %q has unexpected type %q", entry.Path, entry.Type)
			}
		}
		return nil
	}
	if err := walk(root, ""); err != nil {
		return nil, err
	}
	return entries, nil
}

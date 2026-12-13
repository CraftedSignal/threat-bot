// Package feedreader serves verified immutable feed and web snapshots.
package feedreader

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

type Handler struct {
	store         *feedstore.Store
	origin        string
	logger        *slog.Logger
	slots         chan struct{}
	metadataSlots chan struct{}
}

func New(store *feedstore.Store, origin string, logger *slog.Logger) (*Handler, error) {
	origin, e := feedrelease.Origin(origin)
	if e != nil {
		return nil, e
	}
	if store == nil {
		return nil, fmt.Errorf("missing store")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Handler{store: store, origin: origin, logger: logger, slots: make(chan struct{}, 2), metadataSlots: make(chan struct{}, 2)}, nil
}

type headWriter struct{ http.ResponseWriter }

func (w headWriter) Write(b []byte) (int, error) { return len(b), nil }
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if r.Method == http.MethodHead {
		w = headWriter{w}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		failure(w, http.StatusMethodNotAllowed)
		return
	}
	if !safeRoute(r) {
		failure(w, http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/_health" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", "3")
		w.WriteHeader(http.StatusOK)
		// Headers are committed; a client write failure cannot change the response.
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	if r.URL.Path == "/_feed/publication" {
		if err := h.publication(w, r); err != nil {
			h.unavailable(w, r, err)
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, "/_feed/") {
		failure(w, http.StatusNotFound)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	case <-r.Context().Done():
		failure(w, http.StatusServiceUnavailable)
		return
	}
	var err error
	switch {
	case r.URL.Path == "/api/v1/releases/latest":
		err = h.latest(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/v1/snapshots/"):
		err = h.snapshot(w, r)
	case r.URL.Path == "/api/" || r.URL.Path == "/api/index.html" || r.URL.Path == "/api/feed.xml" || r.URL.Path == "/api/feed.json":
		// These three pre-existing site documents share the /api namespace.
		// Preserve them explicitly while keeping all unknown API paths reserved.
		err = h.web(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/"):
		failure(w, http.StatusNotFound)
	case r.URL.Path == "/stix":
		redirect(w, r, "/stix/")
	case r.URL.Path == "/stix.json" || strings.HasPrefix(r.URL.Path, "/stix/"):
		err = h.stix(w, r)
	default:
		err = h.web(w, r)
	}
	if err != nil {
		h.unavailable(w, r, err)
	}
}
func (h *Handler) unavailable(w http.ResponseWriter, r *http.Request, err error) {
	h.logger.ErrorContext(r.Context(), "snapshot request unavailable", "route", routeClass(r.URL.Path), "error_type", fmt.Sprintf("%T", err))
	failure(w, http.StatusServiceUnavailable)
}
func routeClass(p string) string {
	if strings.HasPrefix(p, "/api/") {
		return "api"
	}
	if strings.HasPrefix(p, "/stix") {
		return "stix"
	}
	return "web"
}
func failure(w http.ResponseWriter, status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
}

// URL.Path has already been decoded once by net/http. Only inspect the escaped
// wire spelling to reject encoded separators; never decode the logical name again.
func safeRoute(r *http.Request) bool {
	escaped := strings.ToLower(r.URL.EscapedPath())
	if strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") {
		return false
	}
	p := r.URL.Path
	if !strings.HasPrefix(p, "/") {
		return false
	}
	if p == "/" {
		return true
	}
	p = strings.TrimPrefix(p, "/")
	p = strings.TrimSuffix(p, "/")
	return feedrelease.ValidPath(p)
}
func (h *Handler) latest(w http.ResponseWriter, r *http.Request) error {
	head, _, e := h.store.ReadHead(r.Context(), feedstore.Feed)
	if e != nil {
		return e
	}
	selection, e := feedrelease.Validate(r.Context(), feedrelease.Pinned{Store: h.store, Root: head.Root})
	if e != nil {
		return e
	}
	b, e := selection.Latest(h.origin, head)
	if e != nil {
		return e
	}
	canonical, e := json.Marshal(head)
	if e != nil {
		return e
	}
	serveBytes(w, r, "latest.json", "application/json", b, "head-"+digest(canonical), mutableCache)
	return nil
}
func (h *Handler) snapshot(w http.ResponseWriter, r *http.Request) error {
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/api/v1/snapshots/"), "/", 3)
	if len(parts) != 3 || !feedrelease.ValidHash(parts[0]) || !feedrelease.ValidPath(parts[2]) {
		failure(w, http.StatusBadRequest)
		return nil
	}
	size, e := strconv.ParseInt(parts[1], 10, 64)
	if e != nil || size <= 0 || size > feedstore.MaxMetadata || strconv.FormatInt(size, 10) != parts[1] {
		failure(w, http.StatusBadRequest)
		return nil
	}
	root := feedstore.Ref{SHA256: parts[0], Size: size}
	// Only the canonical manifest's selected assets are public release downloads.
	// Validation reads metadata and the bounded manifest, never other asset bodies.
	selection, e := feedrelease.Validate(r.Context(), feedrelease.Pinned{Store: h.store, Root: root})
	if e != nil {
		return e
	}
	for _, a := range selection.Assets {
		if a.Path != parts[2] {
			continue
		}
		var b []byte
		var actual feedstore.Entry
		if a.Path == feedrelease.ManifestPath {
			actual = a.Entry
			b = selection.Manifest
		} else {
			actual, b, e = h.store.Resolve(r.Context(), feedstore.Feed, root, a.Path)
			if e != nil {
				return e
			}
		}
		if actual != a.Entry {
			return fmt.Errorf("selected entry mismatch")
		}
		if e = feedrelease.ValidateAsset(actual, b); e != nil {
			return e
		}
		serveBytes(w, r, a.Path, actual.MediaType, b, actual.Ref.SHA256, "public, max-age=31536000, immutable")
		return nil
	}
	failure(w, http.StatusNotFound)
	return nil
}
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// resolvePublic performs metadata-only policy checks before downloading a body.
func (h *Handler) resolvePublic(ctx context.Context, n feedstore.Namespace, root feedstore.Ref, p, kind string) (feedstore.Entry, []byte, error) {
	e, err := h.store.Lookup(ctx, n, root, p)
	if err != nil {
		return e, nil, err
	}
	if e.Kind != kind {
		return e, nil, fmt.Errorf("unexpected artifact kind")
	}
	actual, b, err := h.store.Resolve(ctx, n, root, p)
	if err != nil {
		return e, nil, err
	}
	if actual != e {
		return e, nil, fmt.Errorf("artifact metadata changed")
	}
	return e, b, nil
}
func notFound(err error) bool { return errors.Is(err, feedstore.ErrNotFound) }

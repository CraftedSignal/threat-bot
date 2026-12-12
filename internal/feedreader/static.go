package feedreader

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/craftedsignal/threat-bot/pkg/feedrelease"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

const mutableCache = "no-cache, no-store, must-revalidate"

func (h *Handler) stix(w http.ResponseWriter, r *http.Request) error {
	p := strings.TrimPrefix(r.URL.Path, "/")
	if !feedrelease.ValidPath(p) {
		failure(w, http.StatusNotFound)
		return nil
	}
	head, _, err := h.store.ReadHead(r.Context(), feedstore.Feed)
	if err != nil {
		return err
	}
	logical := "site/static/" + p
	e, err := h.store.Lookup(r.Context(), feedstore.Feed, head.Root, logical)
	if notFound(err) {
		failure(w, http.StatusNotFound)
		return nil
	}
	if err != nil {
		return err
	}
	if e.Kind != "public-stix" {
		return fmt.Errorf("unexpected STIX kind")
	}
	actual, b, err := h.resolvePublic(r.Context(), feedstore.Feed, head.Root, logical, "public-stix")
	if err != nil {
		return err
	}
	if actual != e {
		return fmt.Errorf("STIX metadata mismatch")
	}
	cache := mutableCache
	if strings.HasPrefix(p, "stix/releases/") && strings.Contains(path.Base(p), "-sha256-") {
		base := path.Base(p)
		_, hash, ok := strings.Cut(base, "-sha256-")
		hash = strings.TrimSuffix(hash, ".json")
		if !ok || !strings.HasSuffix(base, ".json") || !feedrelease.ValidHash(hash) || hash != e.Ref.SHA256 {
			return fmt.Errorf("immutable STIX filename mismatch")
		}
		cache = "public, max-age=31536000, immutable"
	}
	serveBytes(w, r, p, e.MediaType, b, e.Ref.SHA256, cache)
	return nil
}
func (h *Handler) web(w http.ResponseWriter, r *http.Request) error {
	head, _, err := h.store.ReadHead(r.Context(), feedstore.Web)
	if err != nil {
		return err
	}
	p := strings.TrimPrefix(r.URL.Path, "/")
	trailing := strings.HasSuffix(r.URL.Path, "/")
	candidate := p
	if trailing {
		candidate += "index.html"
	}
	e, err := h.store.Lookup(r.Context(), feedstore.Web, head.Root, candidate)
	if notFound(err) && trailing && p != "" {
		direct, lookupErr := h.store.Lookup(r.Context(), feedstore.Web, head.Root, strings.TrimSuffix(p, "/"))
		if lookupErr == nil {
			if direct.Kind != "rendered-asset" {
				return fmt.Errorf("unexpected web kind")
			}
			redirect(w, r, strings.TrimSuffix(r.URL.Path, "/"))
			return nil
		}
		if !notFound(lookupErr) {
			return lookupErr
		}
	}
	if notFound(err) && !trailing {
		idx, lookupErr := h.store.Lookup(r.Context(), feedstore.Web, head.Root, p+"/index.html")
		if notFound(lookupErr) {
			failure(w, http.StatusNotFound)
			return nil
		}
		if lookupErr != nil {
			return lookupErr
		}
		if idx.Kind != "rendered-asset" {
			return fmt.Errorf("unexpected web kind")
		}
		redirect(w, r, r.URL.Path+"/")
		return nil
	}
	if notFound(err) {
		failure(w, http.StatusNotFound)
		return nil
	}
	if err != nil {
		return err
	}
	if e.Kind != "rendered-asset" {
		return fmt.Errorf("unexpected web kind")
	}
	if strings.HasSuffix(r.URL.Path, "/index.html") {
		redirect(w, r, strings.TrimSuffix(r.URL.Path, "index.html"))
		return nil
	}
	actual, b, err := h.resolvePublic(r.Context(), feedstore.Web, head.Root, candidate, "rendered-asset")
	if err != nil {
		return err
	}
	if actual != e {
		return fmt.Errorf("web metadata mismatch")
	}
	serveBytes(w, r, candidate, e.MediaType, b, e.Ref.SHA256, mutableCache)
	return nil
}
func redirect(w http.ResponseWriter, r *http.Request, p string) {
	u := url.URL{Path: p, RawQuery: r.URL.RawQuery}
	w.Header().Set("Cache-Control", mutableCache)
	http.Redirect(w, r, u.String(), http.StatusMovedPermanently)
}

type acknowledgment struct {
	Schema string           `json:"schema"`
	Web    feedstore.Source `json:"web"`
	Source feedstore.Source `json:"source"`
}

func (h *Handler) publication(w http.ResponseWriter, r *http.Request) error {
	select {
	case h.metadataSlots <- struct{}{}:
		defer func() { <-h.metadataSlots }()
	case <-r.Context().Done():
		return r.Context().Err()
	}
	head, _, err := h.store.ReadHead(r.Context(), feedstore.Web)
	if err != nil {
		return err
	}
	root, err := h.store.ReadRoot(r.Context(), feedstore.Web, head.Root)
	if err != nil {
		return err
	}
	if root.Source == nil {
		return fmt.Errorf("missing web source")
	}
	source, err := h.store.ReadRoot(r.Context(), feedstore.Feed, root.Source.Root)
	if err != nil {
		return err
	}
	if source.Sequence != root.Source.Sequence {
		return fmt.Errorf("web source sequence mismatch")
	}
	b, err := json.Marshal(acknowledgment{Schema: "feed-web-ack-v1", Web: feedstore.Source{Sequence: head.Sequence, Root: head.Root}, Source: *root.Source})
	if err != nil {
		return err
	}
	if len(b) > feedstore.MaxMetadata {
		return fmt.Errorf("acknowledgment too large")
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	// The verified acknowledgment is complete; client disconnects cannot undo it.
	_, _ = w.Write(b)
	return nil
}

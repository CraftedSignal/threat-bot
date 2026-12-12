package feedstore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/oauth2/google"
)

type Store struct {
	bucket, endpoint string
	token            func(context.Context) (string, error)
	client           *http.Client
}

func NewGCS(bucket string) (*Store, error) {
	return newStore(bucket, "https://storage.googleapis.com", func(ctx context.Context) (string, error) {
		ts, e := google.DefaultTokenSource(ctx, "https://www.googleapis.com/auth/devstorage.read_write")
		if e != nil {
			return "", e
		}
		t, e := ts.Token()
		if e != nil {
			return "", e
		}
		return t.AccessToken, nil
	}, http.DefaultClient)
}
func NewTestStore(bucket, endpoint string, token func(context.Context) (string, error), client *http.Client) (*Store, error) {
	return newStore(bucket, endpoint, token, client)
}
func newStore(bucket, endpoint string, token func(context.Context) (string, error), client *http.Client) (*Store, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || bucket == "" || strings.ContainsAny(bucket, "/\\") || token == nil || client == nil {
		return nil, fmt.Errorf("invalid store config")
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Store{bucket, strings.TrimRight(endpoint, "/"), token, &c}, nil
}
func (s *Store) request(ctx context.Context, method, target string, body []byte) (*http.Response, error) {
	token, e := s.token(ctx)
	if e != nil {
		return nil, e
	}
	req, e := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if method == "POST" {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	return s.client.Do(req)
}
func (s *Store) objectURL(name string) string {
	return s.endpoint + "/storage/v1/b/" + url.PathEscape(s.bucket) + "/o/" + url.PathEscape(name)
}
func (s *Store) get(ctx context.Context, name string, limit int) ([]byte, int64, error) {
	resp, e := s.request(ctx, "GET", s.objectURL(name), nil)
	if e != nil {
		return nil, 0, e
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == 404 {
		return nil, 0, ErrNotFound
	}
	if resp.StatusCode != 200 {
		return nil, 0, fmt.Errorf("metadata status %d", resp.StatusCode)
	}
	var meta struct {
		Generation string `json:"generation"`
	}
	if e = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&meta); e != nil {
		return nil, 0, e
	}
	g, e := strconv.ParseInt(meta.Generation, 10, 64)
	if e != nil || g <= 0 {
		return nil, 0, fmt.Errorf("invalid generation")
	}
	resp2, e := s.request(ctx, "GET", s.objectURL(name)+"?alt=media&generation="+strconv.FormatInt(g, 10), nil)
	if e != nil {
		return nil, 0, e
	}
	defer func() { _ = resp2.Body.Close() }()
	if resp2.StatusCode != 200 {
		return nil, 0, fmt.Errorf("media status %d", resp2.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(resp2.Body, int64(limit)+1))
	if e != nil {
		return nil, 0, e
	}
	if len(b) > limit {
		return nil, 0, fmt.Errorf("object too large")
	}
	return b, g, nil
}
func (s *Store) put(ctx context.Context, name string, b []byte, gen int64) error {
	q := url.Values{"uploadType": {"media"}, "name": {name}, "ifGenerationMatch": {strconv.FormatInt(gen, 10)}}
	resp, e := s.request(ctx, "POST", s.endpoint+"/upload/storage/v1/b/"+url.PathEscape(s.bucket)+"/o?"+q.Encode(), b)
	if e != nil {
		return e
	}
	defer func() { _ = resp.Body.Close() }()
	// Draining is best effort; the status and verified readback determine outcome.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == 412 {
		return ErrConflict
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("upload status %d", resp.StatusCode)
	}
	return nil
}
func (s *Store) immutable(ctx context.Context, name string, b []byte, limit int) error {
	e := s.put(ctx, name, b, 0)
	if e != nil && e != ErrConflict {
		return e
	}
	got, _, e := s.get(ctx, name, limit)
	if e != nil {
		return e
	}
	if !bytes.Equal(got, b) {
		return fmt.Errorf("immutable object mismatch")
	}
	return nil
}

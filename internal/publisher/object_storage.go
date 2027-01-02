package publisher

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/craftedsignal/threat-bot/pkg/publicfeed"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// ObjectReference is shared with offline feed consumers.
type ObjectReference = publicfeed.ObjectReference

func (p *Publisher) gcsClient() (*http.Client, error) {
	if p.objectClient == nil {
		creds, err := google.FindDefaultCredentials(context.Background(), "https://www.googleapis.com/auth/devstorage.read_write")
		if err != nil {
			return nil, fmt.Errorf("finding feed object storage credentials: %w", err)
		}
		p.objectClient = &http.Client{Timeout: 5 * time.Minute, Transport: &oauth2.Transport{Source: creds.TokenSource}}
	}
	// Do not forward ADC credentials through redirects, even to another GCS
	// URL. The canonical object endpoint does not need redirects.
	client := *p.objectClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client, nil
}

func (p *Publisher) fetchObject(ref ObjectReference) ([]byte, error) {
	if err := ref.Validate(); err != nil {
		return nil, err
	}
	client, err := p.gcsClient()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ref.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("reading feed object: %w", err)
	}
	defer discardClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("reading feed object: GCS HTTP %d", resp.StatusCode)
	}
	raw, err := readFeedFile(resp.Body, ref.Size, ref.Size)
	if err != nil {
		return nil, fmt.Errorf("reading feed object: %w", err)
	}
	if int64(len(raw)) != ref.Size {
		return nil, fmt.Errorf("feed object size mismatch: got %d bytes, want %d", len(raw), ref.Size)
	}
	if ComputeChecksum(raw) != ref.SHA256 {
		return nil, fmt.Errorf("feed object SHA-256 mismatch")
	}
	return raw, nil
}

// objectStored reports whether the bucket still has the whole object, without
// downloading it. Its name is the hash of its bytes and it is never overwritten.
func (p *Publisher) objectStored(ref ObjectReference) (bool, error) {
	if err := ref.Validate(); err != nil {
		return false, err
	}
	client, err := p.gcsClient()
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodHead, ref.URL, nil)
	if err != nil {
		return false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("checking feed object: %w", err)
	}
	discardClose(resp.Body)
	switch resp.StatusCode {
	case http.StatusOK:
		return resp.ContentLength == ref.Size, nil
	case http.StatusNotFound:
		return false, nil
	}
	return false, fmt.Errorf("checking feed object: GCS HTTP %d", resp.StatusCode)
}

// objectReference returns the pointer in raw, or nil if raw is the payload itself.
func objectReference(raw []byte) (*ObjectReference, error) {
	var marker struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &marker) != nil || marker.Type != publicfeed.FeedObjectType {
		return nil, nil
	}
	var ref ObjectReference
	if err := json.Unmarshal(raw, &ref); err != nil {
		return nil, fmt.Errorf("decoding feed object reference: %w", err)
	}
	return &ref, nil
}

func (p *Publisher) resolveObjectReference(raw []byte) ([]byte, error) {
	ref, err := objectReference(raw)
	if err != nil {
		return nil, err
	}
	if ref == nil {
		return raw, nil
	}
	return p.fetchObject(*ref)
}

func (p *Publisher) storeObject(raw []byte) (*ObjectReference, error) {
	if err := publicfeed.ValidateObjectStorage(p.settings.ObjectBucket, p.settings.ObjectPrefix); err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > maxFeedFileBytes {
		return nil, fmt.Errorf("feed object size %d is out of bounds", len(raw))
	}
	prefix := p.settings.ObjectPrefix
	if prefix == "" {
		prefix = "objects/sha256"
	}
	hash := ComputeChecksum(raw)
	name := prefix + "/" + hash + ".json"
	ref := &ObjectReference{Type: publicfeed.FeedObjectType, Version: 1, URL: "https://storage.googleapis.com/" + p.settings.ObjectBucket + "/" + name, SHA256: hash, Size: int64(len(raw))}
	if err := ref.Validate(); err != nil {
		return nil, err
	}
	client, err := p.gcsClient()
	if err != nil {
		return nil, err
	}
	query := url.Values{"uploadType": {"media"}, "name": {name}, "ifGenerationMatch": {"0"}}
	endpoint := "https://storage.googleapis.com/upload/storage/v1/b/" + p.settings.ObjectBucket + "/o?" + query.Encode()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("creating immutable feed object: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	discardClose(resp.Body)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusPreconditionFailed {
		return nil, fmt.Errorf("creating immutable feed object: GCS HTTP %d", resp.StatusCode)
	}
	// Verify the durable bytes before staging the Git reference. A 412 may
	// be an earlier successful upload whose response was lost. Never overwrite.
	if _, err := p.fetchObject(*ref); err != nil {
		return nil, fmt.Errorf("verifying immutable feed object: %w", err)
	}
	p.noteObjectStored(hash)
	return ref, nil
}

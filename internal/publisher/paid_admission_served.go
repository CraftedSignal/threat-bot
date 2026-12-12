package publisher

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
	"unicode/utf8"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/storage"
	"github.com/craftedsignal/threat-bot/pkg/feedstore"
)

const paidAckLimit = 16 << 10
const paidAckTimeout = 3 * time.Second
const paidServedAncestryLimit = 10000

type paidPublicAck struct {
	Schema string           `json:"schema"`
	Web    feedstore.Source `json:"web"`
	Source feedstore.Source `json:"source"`
}

// paidJSONValue rejects duplicate keys and null at every nesting level before
// typed decoding; encoding/json otherwise accepts both silently.
func paidJSONValue(d *json.Decoder) error {
	token, e := d.Token()
	if e != nil {
		return e
	}
	if token == nil {
		return errors.New("null acknowledgment value")
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, e := d.Token()
			if e != nil {
				return e
			}
			s, ok := key.(string)
			if !ok || seen[s] {
				return errors.New("duplicate acknowledgment key")
			}
			seen[s] = true
			if e = paidJSONValue(d); e != nil {
				return e
			}
		}
		end, e := d.Token()
		if e != nil {
			return e
		}
		if end != json.Delim('}') {
			return errors.New("invalid acknowledgment object")
		}
	case json.Delim('['):
		return errors.New("unexpected acknowledgment array")
	}
	return nil
}
func paidExactObject(raw []byte, keys ...string) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	if e := json.Unmarshal(raw, &object); e != nil {
		return nil, e
	}
	if len(object) != len(keys) {
		return nil, errors.New("invalid acknowledgment fields")
	}
	for _, key := range keys {
		if _, ok := object[key]; !ok {
			return nil, errors.New("missing acknowledgment field")
		}
	}
	return object, nil
}
func validPaidAckSource(s feedstore.Source) bool {
	b, e := hex.DecodeString(s.Root.SHA256)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s.Root.SHA256 && s.Root.Size > 0 && s.Root.Size <= feedstore.MaxMetadata && s.Sequence > 0
}
func decodePaidPublicAck(raw []byte) (paidPublicAck, error) {
	var ack paidPublicAck
	if len(raw) > paidAckLimit || !utf8.Valid(raw) {
		return ack, errors.New("invalid acknowledgment encoding or size")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if e := paidJSONValue(d); e != nil {
		return ack, e
	}
	if _, e := d.Token(); e != io.EOF {
		return ack, errors.New("trailing acknowledgment payload")
	}
	object, e := paidExactObject(raw, "schema", "web", "source")
	if e != nil {
		return ack, e
	}
	for _, key := range []string{"web", "source"} {
		source, e := paidExactObject(object[key], "sequence", "root")
		if e != nil {
			return ack, e
		}
		if _, e = paidExactObject(source["root"], "sha256", "size"); e != nil {
			return ack, e
		}
	}
	if e = json.Unmarshal(raw, &ack); e != nil {
		return ack, e
	}
	if ack.Schema != "feed-web-ack-v1" || !validPaidAckSource(ack.Web) || !validPaidAckSource(ack.Source) {
		return ack, errors.New("invalid publication acknowledgment")
	}
	return ack, nil
}
func (p *Publisher) fetchPaidPublicAck(ctx context.Context) (paidPublicAck, error) {
	var zero paidPublicAck
	site, e := url.Parse(p.settings.SiteURL)
	if e != nil || site.Hostname() == "" || (site.Scheme != "https" && site.Scheme != "http") || site.User != nil || site.RawQuery != "" || site.Fragment != "" || site.Opaque != "" {
		return zero, errors.New("invalid public acknowledgment origin")
	}
	site.Path = "/_feed/publication"
	site.RawPath = ""
	site.ForceQuery = false
	request, e := http.NewRequestWithContext(ctx, http.MethodGet, site.String(), nil)
	if e != nil {
		return zero, e
	}
	request.Header.Set("Cache-Control", "no-cache, no-store")
	request.Header.Set("Pragma", "no-cache")
	request.Header.Set("Accept", "application/json")
	// This dedicated unauthenticated client never uses p.client or tokenFn, whose
	// transports/credentials belong to Git. Redirects cannot change the origin.
	client := &http.Client{Timeout: paidAckTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if p.admissionState != nil {
		client.Transport = p.admissionState.ackTransport
	}
	response, e := client.Do(request)
	if e != nil {
		return zero, e
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return zero, fmt.Errorf("publication acknowledgment HTTP %d", response.StatusCode)
	}
	raw, e := io.ReadAll(io.LimitReader(response.Body, paidAckLimit+1))
	if e != nil {
		return zero, e
	}
	return decodePaidPublicAck(raw)
}

// verifyPaidServedReceipts proves a point-in-time selection by the public
// origin. It cannot promise that a future deliberate Web rollback stays safe.
func (p *Publisher) verifyPaidServedReceipts(ctx context.Context, receipts []storage.PaidServedReceipt) error {
	if len(receipts) == 0 {
		return errors.New("no owed served receipt")
	}
	ctx, cancel := context.WithTimeout(ctx, paidAckTimeout)
	defer cancel()
	if err := p.initializeStorage(); err != nil {
		return err
	}
	for _, r := range receipts {
		if r.Fingerprint != p.storageFingerprint() {
			return errors.New("served receipt authority changed")
		}
	}
	ack, e := p.fetchPaidPublicAck(ctx)
	if e != nil {
		return fmt.Errorf("public serving unproved: %w", e)
	}
	head, _, e := p.feedStore.ReadHead(ctx, feedstore.Web)
	if e != nil {
		return e
	}
	if head.Root != ack.Web.Root || head.Sequence != ack.Web.Sequence {
		return errors.New("public acknowledgment is not the current Web selection")
	}
	web, e := p.feedStore.ReadRoot(ctx, feedstore.Web, ack.Web.Root)
	if e != nil {
		return e
	}
	if web.Sequence != ack.Web.Sequence || web.Source == nil || *web.Source != ack.Source {
		return errors.New("public acknowledgment source differs from immutable Web root")
	}
	return p.verifyPaidFeedCoverage(ctx, ack.Source, receipts, paidServedAncestryLimit)
}
func (p *Publisher) verifyPaidFeedCoverage(ctx context.Context, source feedstore.Source, receipts []storage.PaidServedReceipt, limit int) error {
	pending := make(map[feedstore.Ref]storage.PaidServedReceipt, len(receipts))
	for _, r := range receipts {
		if r.Sequence > source.Sequence {
			return errors.New("public source rolled back before owed receipt")
		}
		if _, exists := pending[r.Root]; exists {
			return errors.New("ambiguous owed receipt root")
		}
		pending[r.Root] = r
	}
	ref, sequence := source.Root, source.Sequence
	for step := 0; step < limit; step++ {
		root, e := p.feedStore.ReadRoot(ctx, feedstore.Feed, ref)
		if e != nil {
			return e
		}
		if root.Sequence != sequence {
			return errors.New("noncontiguous public source ancestry")
		}
		if owed, ok := pending[ref]; ok {
			if owed.Sequence != root.Sequence || root.Operation.ID != owed.AttemptID || root.Operation.PayloadSHA256 != owed.Digest {
				return errors.New("served receipt operation binding mismatch")
			}
			delete(pending, ref)
		}
		if len(pending) == 0 {
			return nil
		}
		if sequence <= 1 || root.Previous == nil {
			return errors.New("public source does not cover owed receipt")
		}
		sequence--
		ref = *root.Previous
	}
	return errors.New("public source ancestry bound exhausted")
}

func (p *Publisher) requirePaidServedAdmission(attemptID string) error {
	if p.admission == nil {
		return nil
	}
	s := p.admissionState
	p.admission.Hold()
	if err := p.paidServedAuthorityAllowed(); err != nil {
		return err
	}
	if s.hold == nil {
		now := p.paidAdmissionNow()
		h := paidadmission.Hold{Version: 1, Sink: p.paidAdmissionSink(), Since: now, RetryAt: now, Failures: 1}
		token, e := p.journal.CreatePaidServedAdmission(h, attemptID)
		if e != nil {
			return e
		}
		s.hold = &h
		s.token = token
	}
	token, e := p.journal.RequirePaidServedAdmission(s.token)
	if e != nil {
		return e
	}
	s.token = token
	return nil
}

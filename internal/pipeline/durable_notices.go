package pipeline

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
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/storage"
	"gopkg.in/yaml.v3"
)

// NoticeServedVerifier proves committed/current publication without authorizing writes.
type NoticeServedVerifier interface {
	RecoverNoticeBindings(context.Context) error
	VerifyNoticeServed(context.Context, storage.NoticeBinding) error
}

func (p *Pipeline) gcsNotices() bool {
	if p.notifierBackend == "gcs" {
		return true
	}
	s, ok := p.publisher.(interface{ IsGCS() bool })
	return ok && s.IsGCS()
}

// prepareL3Notice keeps source/cooldown/publication/lifecycle qualification at
// the originating transaction. KEV window and stale-only checks remain at the
// two callers that have that evidence; the queue never reconstructs update logs.
func (p *Pipeline) prepareL3Notice(draft *storage.Draft, sourceYAML, summary, source string) *storage.NoticeUpdate {
	if !p.gcsNotices() || draft == nil {
		return nil
	}
	if _, ok := l3SourceAllowlist[strings.ToLower(strings.TrimSpace(source))]; !ok {
		return nil
	}
	cooldown := p.notifierCooldown
	if cooldown <= 0 {
		cooldown = 6 * time.Hour
	}
	if draft.LastL3Dispatch != nil && time.Since(*draft.LastL3Dispatch) < cooldown {
		return nil
	}
	var lifecycle struct {
		ClaimState string `yaml:"claim_state"`
	}
	if yaml.Unmarshal([]byte(sourceYAML), &lifecycle) != nil {
		return nil
	}
	if lifecycle.ClaimState == "disputed" || lifecycle.ClaimState == "retracted" {
		return nil
	}
	if err := p.validatePublication(sourceYAML); err != nil {
		return nil
	}
	projector, ok := p.publisher.(notificationProjector)
	if explicit, yes := p.noticeVerifier.(notificationProjector); yes {
		projector, ok = explicit, true
	}
	if !ok {
		return nil
	}
	if _, err := projector.PublicNotificationFields(sourceYAML); err != nil {
		return nil
	}
	return &storage.NoticeUpdate{Summary: summary, Source: source}
}

var errNoticeReceiverConflict = errors.New("durable notifier event conflict or oversized immutable event")

func decodeNoticeAcceptance(raw []byte) error {
	if len(raw) > 8192 {
		return errors.New("notifier acceptance exceeds bound")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return errors.New("invalid notifier acceptance object")
	}
	fields := map[string]int{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return errors.New("invalid notifier acceptance")
		}
		name, ok := key.(string)
		if !ok {
			return errors.New("invalid notifier acceptance key")
		}
		if _, ok := fields[name]; ok {
			return errors.New("duplicate notifier acceptance field")
		}
		if name != "briefs" && name != "queued" && name != "overflow_flushed" {
			return errors.New("unexpected notifier acceptance field")
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil || bytes.Equal(value, []byte("null")) {
			return errors.New("invalid notifier acceptance count")
		}
		var count int
		if json.Unmarshal(value, &count) != nil || count < 0 {
			return errors.New("invalid notifier acceptance count")
		}
		fields[name] = count
	}
	if token, err = dec.Token(); err != nil || token != json.Delim('}') {
		return errors.New("invalid notifier acceptance close")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing notifier acceptance")
	}
	if len(fields) != 3 || fields["briefs"] != 1 {
		return errors.New("notifier did not durably accept one event")
	}
	return nil
}
func postStoredNotice(ctx context.Context, endpoint, token string, body []byte) error {
	if endpoint == "" || token == "" || len(body) == 0 || len(body) > 1<<20 {
		return errors.New("durable notifier configuration or request bound invalid")
	}
	var payload struct {
		Briefs []struct {
			EventID string `json:"event_id"`
		} `json:"briefs"`
	}
	if json.Unmarshal(body, &payload) != nil || len(payload.Briefs) != 1 {
		return errors.New("durable notifier requires one stored event")
	}
	id := payload.Briefs[0].EventID
	decoded, err := hex.DecodeString(id)
	if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != id {
		return errors.New("invalid durable notifier event identity")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Fragment != "" {
		return errors.New("invalid notifier endpoint")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid notifier request")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("durable notifier request failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusConflict || response.StatusCode == http.StatusRequestEntityTooLarge {
		return fmt.Errorf("%w: HTTP %d", errNoticeReceiverConflict, response.StatusCode)
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("durable notifier HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	if err != nil {
		return errors.New("reading notifier acceptance failed")
	}
	return decodeNoticeAcceptance(raw)
}

// DrainNotifications is bounded, serial, model-free, and separate from Process
// and paid admission. The sidecar lock spans HTTP, without a SQL transaction.
func (p *Pipeline) DrainNotifications(ctx context.Context) error {
	if !p.gcsNotices() || p.notifierMode != "gcs-durable" {
		return nil
	}
	if p.db == nil || p.notifierAuthority == "" || p.db.NoticeCaptureAuthority() != p.notifierAuthority {
		return errors.New("durable notification authority fingerprint mismatch")
	}
	if err := p.db.NoticeActivationReady(p.notifierAuthority, p.notifierManifest); err != nil {
		return err
	}
	gate := p.noticeVerifier
	if gate == nil {
		gate, _ = p.publisher.(NoticeServedVerifier)
	}
	if gate == nil {
		return errors.New("durable notification served verifier unavailable")
	}
	unlock, err := p.db.LockNotifications()
	if errors.Is(err, storage.ErrPublicationBusy) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := gate.RecoverNoticeBindings(ctx); err != nil {
		return fmt.Errorf("recovering durable notification bindings: %w", err)
	}
	notices, err := p.db.ListDueNotices(time.Now().UTC(), 10)
	if err != nil {
		return err
	}
	var failures []error
	for _, notice := range notices {
		if ctx.Err() != nil {
			return errors.Join(append(failures, ctx.Err())...)
		}
		b := notice.NoticeBinding
		if err := gate.VerifyNoticeServed(ctx, b); err != nil {
			if errors.Is(err, storage.ErrNoticeSuperseded) {
				err = p.db.SkipNoticeExact(b, "source or selected public content superseded")
			} else {
				err = p.db.ScheduleNoticeRetryExact(b, time.Now().UTC().Add(time.Minute), "public serving proof unavailable")
			}
			if err != nil {
				failures = append(failures, err)
			}
			continue
		}
		if b.Intent.Kind == "l3" && !notice.Attempted {
			draft, err := p.db.GetDraft(b.Intent.DraftID)
			if err != nil {
				failures = append(failures, err)
				continue
			}
			cooldown := p.notifierCooldown
			if cooldown <= 0 {
				cooldown = 6 * time.Hour
			}
			if draft.LastL3Dispatch != nil && time.Since(*draft.LastL3Dispatch) < cooldown {
				if err := p.db.SkipNoticeExact(b, "later L3 dropped within accepted event cooldown"); err != nil {
					failures = append(failures, err)
				}
				continue
			}
		}
		if err := p.db.MarkNoticeAttemptExact(b); err != nil {
			failures = append(failures, err)
			continue
		}
		err := postStoredNotice(ctx, p.notifierURL, p.notifierToken, b.Body)
		if err == nil {
			err = p.db.AcceptNoticeExact(b, time.Now().UTC())
		} else if errors.Is(err, errNoticeReceiverConflict) {
			reason := fmt.Sprintf("%v; operator action required; inspect drafts notifications held", err)
			saved := p.db.ConflictNoticeExact(b, reason)
			err = errors.Join(fmt.Errorf("durable notice %s held: %s", b.Intent.EventID, reason), saved)
		} else {
			backoff := time.Minute << min(notice.Attempts, 6)
			err = p.db.ScheduleNoticeRetryExact(b, time.Now().UTC().Add(backoff), "receiver durable acceptance unconfirmed")
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

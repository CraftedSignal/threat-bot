package pipeline

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/paidadmission"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

type publicationBusySpoof struct{}

func (publicationBusySpoof) Error() string        { return storage.ErrPublicationBusy.Error() }
func (publicationBusySpoof) Is(target error) bool { return target == storage.ErrPublicationBusy }

type publicationFlushError struct{ err error }

func (publicationFlushError) Publish(string) error { return nil }
func (p publicationFlushError) Flush() error       { return p.err }

func TestPublicationBusyLogging(t *testing.T) {
	for _, held := range []bool{false, true} {
		for _, tc := range []struct {
			name string
			err  error
			busy bool
		}{
			{"native busy", storage.ErrPublicationBusy, true},
			{"wrapped busy", fmt.Errorf("recovery: %w", storage.ErrPublicationBusy), true},
			{"joined busy", errors.Join(storage.ErrPublicationBusy, storage.ErrPublicationBusy), true},
			{"nested deferred", fmt.Errorf("retry: %w", errors.Join(paidadmission.ErrDeferred, fmt.Errorf("flush: %w", storage.ErrPublicationBusy))), true},
			{"same text", errors.New(storage.ErrPublicationBusy.Error()), false},
			{"Is spoof", publicationBusySpoof{}, false},
			{"mixed unknown", errors.Join(storage.ErrPublicationBusy, errors.New("disk failed")), false},
			{"mixed auth", fmt.Errorf("retry: %w", errors.Join(storage.ErrPublicationBusy, &classedTestErr{"github_http_401"})), false},
		} {
			t.Run(fmt.Sprintf("held=%t/%s", held, tc.name), func(t *testing.T) {
				p, _, _, read := heldLogFixture(t, held)
				p.logPublicationFailure(PublicationFlush, "bundle flush failed", tc.err)
				if tc.busy {
					line := expectOne(t, read(), "INFO", "publication deferred; another writer owns the journal")
					if line["error_class"] != "publication_busy" || line["error"] != tc.err.Error() {
						t.Fatalf("lost typed contention or cause: %v", line)
					}
				} else {
					level := "WARN" // one failure outside a hold
					if held {
						level = "ERROR"
					}
					expectOne(t, read(), level, "bundle flush failed")
				}
			})
		}
	}
}

func TestShutdownPublicationUsesTypedDeferral(t *testing.T) {
	for _, tc := range []struct {
		name, level, message string
		err                  error
	}{
		{"busy", "INFO", "publication deferred; another writer owns the journal", storage.ErrPublicationBusy},
		{"failure", "WARN", "bundle flush failed during shutdown", errors.New("disk failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, _, _, read := heldLogFixture(t, false)
			p := New(Config{AutoPublish: true, Publisher: publicationFlushError{tc.err}, Logger: base.logger})
			if err := p.finishShutdown(context.Canceled); err != context.Canceled {
				t.Fatalf("shutdown return changed: %v", err)
			}
			expectOne(t, read(), tc.level, tc.message)
		})
	}
}

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/config"
	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

type serviceFixtureTransport func(*http.Request) (*http.Response, error)

func (f serviceFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGCSServiceSourceAuthenticationIndependentOfPublisher(t *testing.T) {
	for _, mode := range []string{"static-over-obsolete-app", "usable-app", "incomplete-app", "unreadable-app", "invalid-app-key", "app-refresh-failure", "anonymous"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			cfg := &config.Config{}
			cfg.Publish.Backend = "gcs"
			cfg.Publish.ObjectBucket = "test-feed"
			cfg.Publish.SiteURL = "https://example.org"
			cfg.Publish.FeedPublicKey = strings.Repeat("a", 64)
			cfg.Sources.GHSA.Enabled = true
			t.Setenv("GITHUB_TOKEN", "")
			t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(dir, "absent-adc.json"))
			wantToken := ""
			wantWarning := false
			wantApp := int32(0)
			switch mode {
			case "static-over-obsolete-app":
				wantToken = "synthetic-source-static-token"
				t.Setenv("GITHUB_TOKEN", " "+wantToken+" ")
				cfg.GitHub = config.GitHubConfig{AppID: 123, InstallationID: 456, PrivateKeyPath: filepath.Join(dir, "obsolete-secret-file.pem")}
			case "usable-app", "app-refresh-failure":
				wantToken = "synthetic-source-app-token"
				wantApp = 1
				if mode == "app-refresh-failure" {
					wantToken = ""
					wantApp = 3
					wantWarning = true
				}
				key, err := rsa.GenerateKey(rand.Reader, 2048)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, "synthetic-app.pem")
				raw := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
				if err = os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				cfg.GitHub = config.GitHubConfig{AppID: 123, InstallationID: 456, PrivateKeyPath: path}
			case "invalid-app-key":
				path := filepath.Join(dir, "synthetic-invalid-app.pem")
				if err := os.WriteFile(path, []byte("synthetic-secret-key-material"), 0600); err != nil {
					t.Fatal(err)
				}
				cfg.GitHub = config.GitHubConfig{AppID: 123, InstallationID: 456, PrivateKeyPath: path}
				wantWarning = true
			case "incomplete-app":
				cfg.GitHub.AppID = 123
				wantWarning = true
			case "unreadable-app":
				cfg.GitHub = config.GitHubConfig{AppID: 123, InstallationID: 456, PrivateKeyPath: filepath.Join(dir, "obsolete-secret-file.pem")}
				wantWarning = true
			}
			var sourceRequests, appRequests, unexpected atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/advisories":
					sourceRequests.Add(1)
					want := ""
					if wantToken != "" {
						want = "Bearer " + wantToken
					}
					if r.Header.Get("Authorization") != want {
						t.Error("source poller did not retain the selected authentication")
					}
					_, _ = io.WriteString(w, "[]")
				case r.Method == http.MethodPost && r.URL.Path == "/app/installations/456/access_tokens":
					appRequests.Add(1)
					if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
						t.Error("fixture App exchange lacked signed JWT")
					}
					if mode == "app-refresh-failure" {
						w.WriteHeader(http.StatusUnauthorized)
						_, _ = io.WriteString(w, "sensitive-provider-response")
						return
					}
					w.WriteHeader(http.StatusCreated)
					fmt.Fprintf(w, `{"token":%q,"expires_at":%q}`, wantToken, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
				default:
					unexpected.Add(1)
					t.Errorf("unexpected Git request path: %s", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			target, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			original := http.DefaultTransport
			http.DefaultTransport = serviceFixtureTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != "api.github.com" {
					unexpected.Add(1)
					return nil, fmt.Errorf("fixture forbids nonlocal provider request")
				}
				local := r.Clone(r.Context())
				copyURL := *r.URL
				local.URL = &copyURL
				local.URL.Scheme = target.Scheme
				local.URL.Host = target.Host
				local.Host = ""
				return original.RoundTrip(local)
			})
			defer func() { http.DefaultTransport = original }()
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			source, publish, err := serviceGitHubTokenFns(cfg, logger)
			if err != nil {
				t.Fatal(err)
			}
			if got := source(); got != wantToken {
				t.Error("service source closure lost optional configured auth")
			}
			if publish() == wantToken && wantToken != "" {
				t.Error("GCS publisher consumed source credentials")
			}
			db, err := storage.Open(filepath.Join(dir, "journal.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			runner := scraper.NewRunner(db, logger, time.Hour)
			registerScrapers(runner, cfg, source, nil, logger)
			if _, err = runner.PollAll(context.Background()); err != nil {
				t.Fatal(err)
			}
			if sourceRequests.Load() != 2 || appRequests.Load() != wantApp {
				t.Errorf("source wiring missed actual poll: source=%d app=%d", sourceRequests.Load(), appRequests.Load())
			}
			pub := newServicePublisher(cfg, publish, logger, nil, db)
			pub.UseSegmented = true
			if err = pub.Publish("id: source-fixture\nslug: source-fixture\ntitle: Source fixture\nsummary: Security notice.\ncontent: A security notice records suspicious host activity for analyst review.\nseverity: high\npublished_at: 2026-12-12T10:00:00Z\n"); err != nil {
				t.Fatal(err)
			}
			if err = pub.Flush(); err == nil {
				t.Fatal("fixture unexpectedly published without ADC")
			}
			if unexpected.Load() != 0 {
				t.Fatal("GCS publisher attempted Git/provider HTTP instead of independent storage authentication")
			}
			// Only warn for configured optional auth that cannot initialize; ordinary
			// anonymous polling and static-token precedence are not error conditions.
			warning := strings.Contains(logs.String(), "optional GitHub source authentication unavailable")
			if warning != wantWarning {
				t.Errorf("optional auth warning=%v want=%v; logs=%s", warning, wantWarning, logs.String())
			}
			for _, secret := range []string{"synthetic-source-static-token", "synthetic-source-app-token", "obsolete-secret-file.pem", "PRIVATE KEY", "synthetic-secret-key-material", "sensitive-provider-response"} {
				if strings.Contains(logs.String(), secret) {
					t.Error("source auth logs exposed credential material or obsolete credential path")
				}
			}
		})
	}
}

func TestGitServiceKeepsStrictPublicationAppValidation(t *testing.T) {
	cfg := &config.Config{}
	cfg.GitHub.AppID = 123
	t.Setenv("GITHUB_TOKEN", "synthetic-static-token")
	if _, _, err := serviceGitHubTokenFns(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("Git service fell back from invalid App configuration")
	}
}

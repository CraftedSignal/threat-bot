// Promoted existing pre-implementation actual CLI paths, with local-only test transport.
package publisher

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/craftedsignal/threat-bot/internal/testutil/nativecli"
)

func TestManualPublicationActualNativeCLI(t *testing.T) {
	adapter, e := filepath.Abs(filepath.Join("testdata", "manual_cli_transport.go"))
	if e != nil {
		t.Fatal(e)
	}
	binary := nativecli.Build(t, adapter)
	out := t.TempDir()
	for _, scenario := range []string{"approve_then_existing_revision", "uncertain_then_exact_republish"} {
		t.Run(scenario, func(t *testing.T) {
			f := newManualNative(t)
			before := f.protected()
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				u := *r.URL
				u.Scheme = "http"
				u.Host = strings.TrimPrefix(f.p.apiURL, "http://")
				req := r.Clone(r.Context())
				req.URL = &u
				req.RequestURI = ""
				req.Host = ""
				resp, e := f.p.client.Do(req)
				if e != nil {
					http.Error(w, "private fixture transport failed", http.StatusBadGateway)
					return
				}
				defer resp.Body.Close()
				for k, v := range resp.Header {
					w.Header()[k] = v
				}
				w.WriteHeader(resp.StatusCode)
				_, _ = io.Copy(w, resp.Body)
			}))
			defer proxy.Close()
			dbPath, e := f.db.PublicationJournalPath()
			if e != nil {
				t.Fatal(e)
			}
			cfg := filepath.Join(t.TempDir(), "config.yaml")
			body := fmt.Sprintf("db: {path: %q}\npublish: {repo_slug: %q, feed_public_key: %q, site_url: 'https://fixture.invalid'}\n", dbPath, f.p.repoSlug, f.p.publicKey)
			if e := os.WriteFile(cfg, []byte(body), 0600); e != nil {
				t.Fatal(e)
			}
			run := func(step string, args ...string) ([]byte, error) {
				cmd := exec.Command(binary, append([]string{"-config", cfg}, args...)...)
				cmd.Env = []string{"PATH=/usr/bin:/bin", "GITHUB_TOKEN=private-offline-fixture", "MANUAL_NATIVE_GIT_URL=" + proxy.URL}
				raw, e := cmd.CombinedOutput()
				if x := os.WriteFile(filepath.Join(out, scenario+"-"+step+".stdout"), raw, 0600); x != nil {
					t.Fatal(x)
				}
				return raw, e
			}
			if scenario == "uncertain_then_exact_republish" {
				f.loseResponse(false)
			}
			raw, e := run("approve", "drafts", "approve", "--publish", "selected")
			if scenario == "uncertain_then_exact_republish" {
				if e == nil || f.count("publication_intents") != "1" || f.scalar(`SELECT status FROM drafts WHERE id='selected'`) != "approved" {
					t.Fatalf("actual CLI lost durable uncertainty: %v %s", e, raw)
				}
				exact := f.intent()
				commits := countPublicationRequests(f.repo, "POST git/commits")
				bulk, bulkErr := run("bulk-refusal", "drafts", "republish", "--since", "2026-01-01T00:00:00Z")
				if bulkErr == nil || f.intent() != exact || countPublicationRequests(f.repo, "POST git/commits") != commits {
					t.Fatalf("actual bulk no-outbox constructor bypassed manual owner %v %s", bulkErr, bulk)
				}
				reviewed := f.scalar(`SELECT reviewed_at FROM drafts WHERE id='selected'`)
				show, showErr := run("sources", "sources", "unbriefed-cves")
				if showErr != nil || !strings.Contains(string(show), "Manual publication outstanding") {
					t.Fatalf("actual source status hid obligation %v %s", showErr, show)
				}
				shown, showErr := run("show-outstanding", "drafts", "show", "selected")
				if showErr != nil || !strings.Contains(string(shown), "Publication Obligation:") || !strings.Contains(string(shown), `"outstanding":true`) {
					t.Fatalf("actual show hid selected manual state %v %s", showErr, shown)
				}
				f.setHook(nil)
				raw, e = run("recover", "drafts", "republish", "--id", "selected")
				if e != nil {
					t.Fatalf("actual exact republish recovery %v %s", e, raw)
				}
				if f.scalar(`SELECT reviewed_at FROM drafts WHERE id='selected'`) != reviewed || countPublicationRequests(f.repo, "POST git/commits") != 1 {
					t.Fatal("native recovery reapproved or regenerated target")
				}
			} else if e != nil {
				t.Fatalf("actual approve CLI %v %s", e, raw)
			}
			if f.count("publication_intents") != "0" || f.count("publish_outbox") != "0" || f.repo.refUpdates != 1 || before != f.protected() {
				t.Fatal("actual CLI changed protected paid/source state or lost exact ack")
			}
			if !strings.Contains(string(raw), "Git ref accepted; downstream site delivery is not verified.") {
				t.Fatal("actual CLI overstated delivery")
			}
			if scenario == "approve_then_existing_revision" {
				reviewed := f.scalar(`SELECT reviewed_at FROM drafts WHERE id='selected'`)
				raw, e = run("revision", "drafts", "republish", "--id", "selected")
				if e != nil {
					t.Fatalf("existing revision contract %v %s", e, raw)
				}
				if f.count("publication_intents") != "0" || f.scalar(`SELECT reviewed_at FROM drafts WHERE id='selected'`) != reviewed {
					t.Fatal("existing revision unexpectedly admitted new manual authority")
				}
			}
			t.Logf("actual CLI scenario=%s Git ref updates=%d; protected source/paid snapshot unchanged", scenario, f.repo.refUpdates)
		})
	}
}

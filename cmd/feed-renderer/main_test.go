package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Catch silently defaulting clock/tool/revision or printing a success report
// after a real failing local executable.
func TestRunRejectsUnboundBuildAndDoesNotPrintReport(t *testing.T) {
	var out, diagnostics bytes.Buffer
	if code := run(context.Background(), nil, &out, &diagnostics); code == 0 || out.Len() != 0 || !strings.Contains(diagnostics.String(), "clock") {
		t.Fatalf("unbound build: stdout=%s diagnostics=%s", &out, &diagnostics)
	}
}

func TestRunPropagatesBuildFailureAndRejectsBadPriorState(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(root, "project")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "hugo.toml"), []byte("baseURL = 'https://feed.craftedsignal.io/'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(project, "content/briefs"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "content/briefs/a.md"), []byte("---\ntitle: A\nslug: a\nbrief_id: brief-a\nevent_id: event-a\nrevision: 1\ndate: 2026-01-01T00:00:00Z\nactivity_at: 2026-01-01T00:00:00Z\nexploitation_evidence:\n  status: unknown\n---\nA substantive example.\n"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--project-dir", project, "--destination", filepath.Join(root, "output"), "--work-dir", filepath.Join(root, "work"), "--clock", "2026-12-12T18:00:00Z", "--revision", strings.Repeat("a", 40), "--hugo", "/usr/bin/false", "--node", "/usr/bin/false", "--pagefind", "/usr/bin/false", "--python", "/usr/bin/false"}
	var out, diagnostics bytes.Buffer
	if code := run(context.Background(), args, &out, &diagnostics); code == 0 || out.Len() != 0 || !strings.Contains(diagnostics.String(), "native discovery") {
		t.Fatalf("failed tool: %d %s %s", code, &out, &diagnostics)
	}
	state := filepath.Join(root, "state.json")
	if err := os.WriteFile(state, []byte(`{"mappings":[],"owners":[],"unexpected":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	diagnostics.Reset()
	if code := run(context.Background(), append(args, "--previous-route-state", state), &out, &diagnostics); code == 0 || !strings.Contains(diagnostics.String(), "route state") {
		t.Fatalf("bad state: %d %s", code, &diagnostics)
	}
	if err := os.WriteFile(state, []byte(`{"mappings":[],"owners":[],"owners":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	diagnostics.Reset()
	if code := run(context.Background(), append(args, "--previous-route-state", state), &out, &diagnostics); code == 0 || !strings.Contains(diagnostics.String(), "route state") || !strings.Contains(diagnostics.String(), "duplicate") {
		t.Fatalf("ambiguous prior state was admitted: %d %s", code, &diagnostics)
	}
}

func TestRunRequiresTrustedBaselineBinding(t *testing.T) {
	var out, diagnostics bytes.Buffer
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(root, "project")
	if err := os.Mkdir(project, 0700); err != nil {
		t.Fatal(err)
	}
	args := []string{"--baseline-manifest", filepath.Join(root, "baseline.json"), "--baseline-sha256", "bad", "--baseline-project-dir", filepath.Join(root, "previous"), "--clock", "2026-12-12T18:00:00Z", "--revision", strings.Repeat("a", 40), "--hugo", "/usr/bin/false", "--node", "/usr/bin/false", "--pagefind", "/usr/bin/false", "--python", "/usr/bin/false", "--project-dir", project, "--destination", filepath.Join(root, "dest"), "--work-dir", filepath.Join(root, "work")}
	code := run(context.Background(), args, &out, &diagnostics)
	if code == 0 || !strings.Contains(diagnostics.String(), "baseline") || out.Len() != 0 {
		t.Fatalf("baseline binding is unsupported: %d %s", code, &diagnostics)
	}
	diagnostics.Reset()
	code = run(context.Background(), append(args, "--legacy-routes-manifest", filepath.Join(root, "legacy.json"), "--legacy-routes-sha256", strings.Repeat("d", 64)), &out, &diagnostics)
	if code == 0 || strings.Contains(diagnostics.String(), "flag provided but not defined") {
		t.Fatalf("legacy source binding is unsupported: %d %s", code, &diagnostics)
	}
}

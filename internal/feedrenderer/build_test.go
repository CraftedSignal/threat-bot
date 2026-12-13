package feedrenderer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const strictBuildBrief = "---\ntitle: A\nslug: a\nbrief_id: brief-a\nevent_id: event-a\nrevision: 1\ndate: 2026-01-01T00:00:00Z\nactivity_at: 2026-01-01T00:00:00Z\ntype: advisory\nexploitation_evidence:\n  status: unknown\n---\nA substantive example.\n"

// These tests catch admitting an unbound render, clobbering caller-owned data,
// following untrusted links and reporting a failed/cancelled tool as success.
func buildOptions(t *testing.T) Options {
	t.Helper()
	root := t.TempDir()
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "prepared")
	writeNative(t, p, "hugo.toml", []byte("baseURL = 'https://feed.craftedsignal.io/'\n"))
	writeNative(t, p, "content/briefs/a.md", []byte(strictBuildBrief))
	return Options{ProjectDir: p, Destination: filepath.Join(root, "output"), WorkDir: filepath.Join(root, "work"), Hugo: "/usr/bin/false", Pagefind: "/usr/bin/false", Node: "/usr/bin/false", Python: "/usr/bin/false", Clock: "2026-12-12T18:00:00Z", Revision: strings.Repeat("a", 40)}
}

func bindTestBaseline(t *testing.T, o *Options, data []byte) {
	t.Helper()
	previous := filepath.Join(filepath.Dir(o.ProjectDir), "previous")
	writeNative(t, previous, "content/briefs/a.md", data)
	h := sha256.Sum256(data)
	b, err := json.Marshal(map[string]any{"schema": "feed-renderer-accepted-baseline-v1", "revision": strings.Repeat("b", 40), "files": []map[string]any{{"path": "content/briefs/a.md", "sha256": hex.EncodeToString(h[:]), "size": len(data)}}})
	if err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(filepath.Dir(o.ProjectDir), "baseline.json")
	if err := os.WriteFile(manifest, b, 0600); err != nil {
		t.Fatal(err)
	}
	manifestHash := sha256.Sum256(b)
	o.BaselineManifest, o.BaselineSHA256, o.BaselineProjectDir = manifest, hex.EncodeToString(manifestHash[:]), previous
}

func TestBuildAcceptedBaselinePreservesHistoryAndChecksChanges(t *testing.T) {
	legacy := []byte("---\ntitle: Historic accepted brief\nslug: a\ndate: 2026-01-01T00:00:00Z\n---\nHistoric accepted text.\n")
	for _, kind := range []string{"unchanged", "wrong-manifest-hash", "new-legacy", "changed-legacy", "changed-identity", "changed-first-snapshot", "tampered-previous", "removed-history", "active-html", "invalid-utf8"} {
		t.Run(kind, func(t *testing.T) {
			o := buildOptions(t)
			data := append([]byte{}, legacy...)
			if kind == "active-html" {
				data = append(data, []byte("<iframe src='https://example.com'></iframe>")...)
			}
			if kind == "invalid-utf8" {
				data = append(data, 0xff)
			}
			bindTestBaseline(t, &o, data)
			writeNative(t, o.ProjectDir, "content/briefs/a.md", data)
			want := "discovery"
			switch kind {
			case "wrong-manifest-hash":
				o.BaselineSHA256 = strings.Repeat("c", 64)
				want = "baseline"
			case "new-legacy":
				writeNative(t, o.ProjectDir, "content/briefs/new.md", legacy)
				want = "brief.identity"
			case "changed-legacy":
				writeNative(t, o.ProjectDir, "content/briefs/a.md", append(data, []byte("Changed historical content.")...))
				want = "brief.identity"
			case "changed-identity":
				writeNative(t, o.ProjectDir, "content/briefs/a.md", []byte(strings.Replace(strictBuildBrief, "slug: a\n", "slug: new\n", 1)))
				want = "brief.append_only"
			case "changed-first-snapshot":
				writeNative(t, o.ProjectDir, "content/briefs/a.md", []byte(strictBuildBrief))
			case "tampered-previous":
				writeNative(t, o.ProjectDir, "content/briefs/a.md", []byte(strictBuildBrief))
				writeNative(t, o.BaselineProjectDir, "content/briefs/a.md", []byte("tampered"))
				want = "baseline"
			case "removed-history":
				if err := os.Remove(filepath.Join(o.ProjectDir, "content/briefs/a.md")); err != nil {
					t.Fatal(err)
				}
				want = "history"
			case "active-html":
				want = "brief.active_html"
			case "invalid-utf8":
				want = "UTF-8"
			}
			_, err := Build(context.Background(), o, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: expected %s, got %v", kind, want, err)
			}
			if _, err := os.Lstat(o.Destination); !os.IsNotExist(err) {
				t.Fatal("failed candidate published output")
			}
		})
	}
}

func TestBuildLegacyBootstrapRequiresBoundBaselineAndRejectsConflicts(t *testing.T) {
	for _, kind := range []string{"bound", "wrong-hash", "wrong-revision", "conflicting-state"} {
		t.Run(kind, func(t *testing.T) {
			o := buildOptions(t)
			bindTestBaseline(t, &o, []byte(strictBuildBrief))
			revision := strings.Repeat("b", 40)
			if kind == "wrong-revision" {
				revision = strings.Repeat("c", 40)
			}
			b, err := json.Marshal(map[string]any{"schema": "feed-renderer-legacy-routes-v1", "revision": revision, "inventory_sha256": strings.Repeat("d", 64), "routes": []RouteMapping{{Path: "/products/c#-driver", URL: "/products/c%23-driver/"}}})
			if err != nil {
				t.Fatal(err)
			}
			o.LegacyRoutesManifest = filepath.Join(filepath.Dir(o.ProjectDir), "legacy.json")
			if err := os.WriteFile(o.LegacyRoutesManifest, b, 0600); err != nil {
				t.Fatal(err)
			}
			h := sha256.Sum256(b)
			o.LegacyRoutesSHA256 = hex.EncodeToString(h[:])
			want := "discovery"
			if kind == "wrong-hash" {
				o.LegacyRoutesSHA256 = strings.Repeat("a", 64)
				want = "legacy"
			}
			if kind == "wrong-revision" {
				want = "legacy"
			}
			if kind == "conflicting-state" {
				o.PreviousRouteState.LegacyMappings = []RouteMapping{{Path: "/products/c#-driver", URL: "/products/different/"}}
				want = "conflict"
			}
			_, err = Build(context.Background(), o, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("legacy bootstrap %s: %v", kind, err)
			}
		})
	}
}

func TestBuildRejectsUnresolvedOrMismatchedSTIXInputs(t *testing.T) {
	bundle := []byte(`{"type":"bundle","id":"bundle--11111111-1111-4111-8111-111111111111","objects":[{"type":"report","id":"report--22222222-2222-4222-8222-222222222222","spec_version":"2.1"}]}`)
	for _, kind := range []string{"unresolved", "checksum", "count", "complete"} {
		t.Run(kind, func(t *testing.T) {
			o := buildOptions(t)
			h := sha256.Sum256(bundle)
			hash := hex.EncodeToString(h[:])
			path := "stix/releases/sha256-" + hash + ".json"
			data := bundle
			if kind == "unresolved" {
				data = []byte(`{"type":"craftedsignal.feed-object","version":1,"sha256":"` + hash + `","size":123,"url":"https://storage.googleapis.com/example/objects/` + hash + `.json"}`)
			}
			writeNative(t, o.ProjectDir, "static/"+path, data)
			writeNative(t, o.ProjectDir, "static/stix.json", data)
			count := 1
			if kind == "count" {
				count = 2
			}
			if kind == "checksum" {
				hash = strings.Repeat("a", 64)
			}
			index, _ := json.Marshal(map[string]any{"version": "2.0", "spec_version": "2.1", "rolling": map[string]any{"path": "/" + path, "checksum": "sha256:" + hash, "size_bytes": len(bundle), "report_count": count}, "months": []any{}})
			writeNative(t, o.ProjectDir, "static/stix/index.json", index)
			_, err := Build(context.Background(), o, &bytes.Buffer{})
			want := "STIX"
			if kind == "unresolved" {
				want = "unresolved"
			}
			if kind == "complete" {
				want = "discovery"
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("%s input: expected %s, got %v", kind, want, err)
			}
		})
	}
}

func TestBuildRejectsMissingBindingsBeforeCreatingDirectories(t *testing.T) {
	for _, field := range []string{"clock", "revision", "hugo", "node", "pagefind", "python"} {
		t.Run(field, func(t *testing.T) {
			o := buildOptions(t)
			switch field {
			case "clock":
				o.Clock = ""
			case "revision":
				o.Revision = "abcdef0"
			case "hugo":
				o.Hugo = "hugo"
			case "node":
				o.Node = ""
			case "pagefind":
				o.Pagefind = ""
			case "python":
				o.Python = ""
			}
			_, err := Build(context.Background(), o, &bytes.Buffer{})
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), field) {
				t.Fatalf("expected %s validation, got %v", field, err)
			}
			for _, dir := range []string{o.Destination, o.WorkDir} {
				if _, err := os.Lstat(dir); !os.IsNotExist(err) {
					t.Fatalf("invalid options created %s", dir)
				}
			}
		})
	}
}

func TestBuildPreservesExistingDestinationAndWorkDirectories(t *testing.T) {
	for _, target := range []string{"destination", "work"} {
		t.Run(target, func(t *testing.T) {
			o := buildOptions(t)
			dir := o.Destination
			if target == "work" {
				dir = o.WorkDir
			}
			writeNative(t, dir, "sentinel", []byte("caller owns this"))
			if _, err := Build(context.Background(), o, &bytes.Buffer{}); err == nil {
				t.Fatal("accepted an existing directory")
			}
			got, err := os.ReadFile(filepath.Join(dir, "sentinel"))
			if err != nil || string(got) != "caller owns this" {
				t.Fatalf("overwrote caller-owned directory: %q, %v", got, err)
			}
		})
	}
}

func TestBuildRejectsOverlappingDirectoriesAndSymlinkEscape(t *testing.T) {
	for _, target := range []string{"destination-in-source", "work-in-source", "source-in-work", "destination-in-work", "symlink-parent", "symlink-input"} {
		t.Run(target, func(t *testing.T) {
			o := buildOptions(t)
			switch target {
			case "destination-in-source":
				o.Destination = filepath.Join(o.ProjectDir, "result")
			case "work-in-source":
				o.WorkDir = filepath.Join(o.ProjectDir, "work")
			case "source-in-work":
				o.WorkDir = filepath.Dir(o.ProjectDir)
			case "destination-in-work":
				o.Destination = filepath.Join(o.WorkDir, "output")
			case "symlink-parent":
				link := filepath.Join(filepath.Dir(o.ProjectDir), "link")
				if err := os.Symlink(o.ProjectDir, link); err != nil {
					t.Fatal(err)
				}
				o.Destination = filepath.Join(link, "result")
			case "symlink-input":
				if err := os.Symlink("/etc/hosts", filepath.Join(o.ProjectDir, "escape")); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := Build(context.Background(), o, &bytes.Buffer{}); err == nil {
				t.Fatal("accepted overlap or symlink escape")
			}
			if _, err := os.Stat(filepath.Join(o.ProjectDir, "hugo.toml")); err != nil {
				t.Fatal("source changed:", err)
			}
		})
	}
}

func TestBuildRejectsUnsupportedPermalinksAndPropagatesToolFailure(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		o := buildOptions(t)
		if conflict {
			writeNative(t, o.ProjectDir, "hugo.toml", []byte("baseURL = 'https://feed.craftedsignal.io/'\n[permalinks]\nbriefs = '/custom/:slug/'\n"))
		}
		_, err := Build(context.Background(), o, &bytes.Buffer{})
		want := "discovery"
		if conflict {
			want = "permalink"
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %s failure, got %v", want, err)
		}
		if _, err := os.Lstat(o.Destination); !os.IsNotExist(err) {
			t.Fatal("failed build published output")
		}
	}
}

func TestBuildCancellationDoesNotPublish(t *testing.T) {
	o := buildOptions(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Build(ctx, o, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("cancellation lost: %v", err)
	}
	if _, err := os.Lstat(o.Destination); !os.IsNotExist(err) {
		t.Fatal("cancelled build published output")
	}
}

func TestBuildCancelsRunningTool(t *testing.T) {
	o := buildOptions(t)
	o.Hugo = filepath.Join(filepath.Dir(o.ProjectDir), "waiting-hugo")
	if err := os.WriteFile(o.Hugo, []byte("#!/bin/sh\nexec /bin/sleep 30\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := Build(ctx, o, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "deadline exceeded") || time.Since(started) > 3*time.Second {
		t.Fatalf("running child cancellation lost: %v after %v", err, time.Since(started))
	}
	if _, err := os.Lstat(o.Destination); !os.IsNotExist(err) {
		t.Fatal("cancelled tool published output")
	}
}

func TestOutputInventoryRejectsUnsafeFilesAndOversize(t *testing.T) {
	for _, kind := range []string{"backslash", "symlink", "internal", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			switch kind {
			case "backslash":
				writeNative(t, root, `bad\name.html`, []byte("unsafe"))
			case "symlink":
				if err := os.Symlink("/etc/hosts", filepath.Join(root, "escape")); err != nil {
					t.Fatal(err)
				}
			case "internal":
				writeNative(t, root, "renderer-discovery.jsonl", []byte("internal"))
			case "oversize":
				f, err := os.Create(filepath.Join(root, "huge.json"))
				if err != nil {
					t.Fatal(err)
				}
				if err := f.Truncate((50 << 20) + 1); err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := outputInventory(context.Background(), root); err == nil {
				t.Fatal("unsafe output accepted")
			}
		})
	}
}

func TestOutputInventoryKeepsValidNativeDotAndResourceTerms(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"products/.application-files/feed.json", "products/resources/index.html", "products/node_modules/feed.xml"} {
		writeNative(t, root, name, []byte("valid native output"))
	}
	files, err := outputInventory(context.Background(), root)
	if err != nil || len(files) != 3 {
		t.Fatalf("valid native taxonomy outputs rejected: %v", err)
	}
}

func TestPreparedOutputInventory(t *testing.T) {
	root := os.Getenv("TEST_RENDERER_OUTPUT")
	if root == "" {
		t.Skip("set TEST_RENDERER_OUTPUT for complete existing-output safety audit")
	}
	files, err := outputInventory(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	var bytes, max int64
	for _, file := range files {
		bytes += file.Size
		if file.Size > max {
			max = file.Size
		}
	}
	t.Logf("complete output files=%d bytes=%d largest=%d", len(files), bytes, max)
	if destination := os.Getenv("TEST_RENDERER_INVENTORY"); destination != "" {
		b, err := json.Marshal(files)
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := f.Write(b)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatal(writeErr, closeErr)
		}
	}
}

func TestPreparedSTIXInputs(t *testing.T) {
	project := os.Getenv("TEST_RENDERER_PROJECT")
	if project == "" {
		t.Skip("set TEST_RENDERER_PROJECT for prepared STIX validation")
	}
	var inputs []File
	err := filepath.WalkDir(filepath.Join(project, "static"), func(name string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(project, name)
		if err != nil {
			return err
		}
		entry, err := hashFile(context.Background(), name, filepath.ToSlash(rel), "")
		if err != nil {
			return err
		}
		inputs = append(inputs, entry)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	artifacts, err := validatePreparedSTIX(context.Background(), project, inputs)
	if err != nil {
		t.Fatal(err)
	}
	bytes, reports, current := int64(0), 0, 0
	for _, artifact := range artifacts {
		bytes += artifact.Size
		reports += artifact.Reports
		if artifact.Current {
			current++
		}
	}
	t.Logf("materialized STIX files=%d bytes=%d cumulative reports=%d current releases=%d", len(artifacts), bytes, reports, current)
}

func TestBuildRejectsResolvedConfigurationEscape(t *testing.T) {
	hugo := nativeHugo(t)
	for _, kind := range []string{"escaped-permalinks", "external-input"} {
		t.Run(kind, func(t *testing.T) {
			o := buildOptions(t)
			o.Hugo = hugo
			config := "baseURL = 'https://feed.craftedsignal.io/'\n"
			want := "permalink"
			if kind == "escaped-permalinks" {
				config += "[\"perma\\u006cinks\"]\nbriefs = '/custom/:slug/'\n"
			} else {
				config += "contentDir = '../external-input'\n"
				want = "input directory"
			}
			writeNative(t, o.ProjectDir, "hugo.toml", []byte(config))
			_, err := Build(context.Background(), o, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("resolved %s was admitted: %v", kind, err)
			}
			if _, err := os.Lstat(o.Destination); !os.IsNotExist(err) {
				t.Fatal("invalid configuration published output")
			}
		})
	}
}

func TestBuildRejectsBadBriefBeforeRendering(t *testing.T) {
	o := buildOptions(t)
	writeNative(t, o.ProjectDir, "content/briefs/a.md", []byte("---\ntitle: A\nslug: a\n---\n<script>alert(1)</script>\n"))
	_, err := Build(context.Background(), o, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "brief.active_html") {
		t.Fatalf("source contract not enforced: %v", err)
	}
}

// This optional integration uses real, prepared local executables and the real
// site contracts. No fake renderer can satisfy its successful-build assertions.
func TestBuildActualPreparedSite(t *testing.T) {
	project := os.Getenv("TEST_RENDERER_PROJECT")
	if project == "" {
		t.Skip("set TEST_RENDERER_PROJECT and TEST_HUGO/NODE/PAGEFIND/PYTHON for the actual offline build")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	o := Options{ProjectDir: project, Destination: filepath.Join(base, "output"), WorkDir: filepath.Join(base, "work"), Hugo: os.Getenv("TEST_HUGO"), Node: os.Getenv("TEST_NODE"), Pagefind: os.Getenv("TEST_PAGEFIND"), Python: os.Getenv("TEST_PYTHON"), Clock: "2026-12-12T18:00:00Z", Revision: strings.Repeat("a", 40)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var logs bytes.Buffer
	report, err := Build(ctx, o, &logs)
	if err != nil {
		t.Fatalf("actual build: %v\n%s", err, logs.String())
	}
	if report.Clock != o.Clock || report.Revision != o.Revision || report.Pages == 0 || len(report.Files) == 0 || len(report.Inputs) == 0 {
		t.Fatalf("incomplete report: %+v", report)
	}
	for _, binding := range []string{"GOMAXPROCS=2", "HUGO_NUMWORKERMULTIPLIER=2", "RAYON_NUM_THREADS=2"} {
		found := false
		for _, actual := range report.Environment {
			if actual == binding {
				found = true
			}
		}
		if !found {
			t.Fatalf("report omitted controlled worker binding %s", binding)
		}
	}
	if _, err := os.Lstat(filepath.Join(o.Destination, "renderer-discovery.jsonl")); !os.IsNotExist(err) {
		t.Fatal("internal discovery was published")
	}
	if _, err := os.Stat(filepath.Join(o.WorkDir, "full-build-discovery.jsonl")); err != nil {
		t.Fatalf("verified same-build evidence was lost: %v", err)
	}
	for _, name := range []string{"index.html", "feed.xml", "feed.json", "sitemap-0001.xml", "pagefind/pagefind.js", "stix/index.json"} {
		if _, err := os.Stat(filepath.Join(o.Destination, name)); err != nil {
			t.Fatalf("missing actual artifact %s: %v", name, err)
		}
	}
	b, err := os.ReadFile(filepath.Join(o.Destination, "build-info.json"))
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	if err := json.Unmarshal(b, &info); err != nil || info["version"] != "aaaaaaa" {
		t.Fatalf("revision not frozen: %s (%v)", b, err)
	}
	// Mutate only the owned copy to prove a failing real gate aborts publication.
	o.ProjectDir = filepath.Join(o.WorkDir, "project")
	writeNative(t, o.ProjectDir, "scripts/assert-public-contract.mjs", []byte("throw new Error('injected public gate failure');\n"))
	for _, name := range []string{"public", "resources", "hugo_stats.json", ".hugo_build.lock"} {
		if err := os.RemoveAll(filepath.Join(o.ProjectDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	o.WorkDir = filepath.Join(base, "gate-work")
	o.Destination = filepath.Join(base, "gate-output")
	_, err = Build(ctx, o, &logs)
	if err == nil || !strings.Contains(err.Error(), "public contract") {
		t.Fatalf("failed gate not propagated: %v\n%s", err, logs.String())
	}
	if _, err := os.Lstat(o.Destination); !os.IsNotExist(err) {
		t.Fatal("failed gate published output")
	}
}

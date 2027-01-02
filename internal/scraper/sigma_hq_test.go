package scraper

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestParseSigmaRule(t *testing.T) {
	raw := `
title: Change Default File Association Via Assoc
id: 3d3aa6cd-6272-44d6-8afc-7e88dfef7061
status: test
description: Detects file association changes using the builtin assoc command.
tags:
    - attack.privilege-escalation
    - attack.persistence
    - attack.t1546.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith: '\cmd.exe'
        - OriginalFileName: 'Cmd.Exe'
    selection_cli:
        CommandLine|contains: 'assoc'
    condition: all of selection_*
level: low
`
	var rule SigmaRule
	if err := yaml.Unmarshal([]byte(raw), &rule); err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if rule.Title != "Change Default File Association Via Assoc" {
		t.Errorf("unexpected title: %s", rule.Title)
	}
	if rule.LogSource.Category != "process_creation" {
		t.Errorf("unexpected logsource category: %s", rule.LogSource.Category)
	}

	techniques := rule.MITRETechniques()
	if len(techniques) != 1 {
		t.Fatalf("expected 1 technique, got: %v", techniques)
	}

	tactics := rule.MITRETactics()
	if len(tactics) != 2 {
		t.Fatalf("expected 2 tactics, got: %v", tactics)
	}
}

// Failure case: the link names a branch that the project does not have.
func TestSigmaHQLinksToTheRule(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/commits"):
			fmt.Fprint(w, `[{"sha":"def12345abc67890def12345abc67890def12345","commit":{"author":{"date":"2026-12-01T00:00:00Z"}}}]`)
		case strings.Contains(r.URL.Path, "/commits/"):
			fmt.Fprint(w, `{"files":[{"filename":"rules/windows/a.yml","status":"added"}]}`)
		default:
			fmt.Fprint(w, "title: Loader\nlogsource: {product: windows}\ndetection: {condition: selection}\n")
		}
	}))
	defer srv.Close()
	s := &SigmaHQ{client: srv.Client(), tokenFn: func() string { return "" }}
	items, err := s.pollFrom(context.Background(), time.Time{}, srv.URL, srv.URL)
	if err != nil || len(items) != 1 {
		t.Fatalf("items = %+v, err = %v", items, err)
	}
	if want := "https://github.com/SigmaHQ/sigma/blob/master/rules/windows/a.yml"; items[0].URL != want {
		t.Errorf("URL = %q, want %q", items[0].URL, want)
	}
}

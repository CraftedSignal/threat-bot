package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

type polledSource struct {
	name  string
	items []scraper.RawItem
	since time.Time
	err   error
}

func (s *polledSource) Name() string { return s.name }

func (s *polledSource) Poll(_ context.Context, since time.Time) ([]scraper.RawItem, error) {
	s.since = since
	return s.items, s.err
}

// fetchedSource fetches items by ID, so a replay must not poll it.
type fetchedSource struct {
	name    string
	items   map[string]scraper.RawItem
	fetched []string
	err     error
}

func (s *fetchedSource) Name() string { return s.name }

func (s *fetchedSource) Poll(context.Context, time.Time) ([]scraper.RawItem, error) {
	return nil, errors.New("polled a source that fetches items by ID")
}

func (s *fetchedSource) FetchItems(_ context.Context, sourceIDs []string) ([]scraper.RawItem, error) {
	s.fetched = append(s.fetched, sourceIDs...)
	var items []scraper.RawItem
	for _, id := range sourceIDs {
		if item, ok := s.items[id]; ok {
			items = append(items, item)
		}
	}
	return items, s.err
}

// What can go wrong in reading the IDs, and is tested here:
//
//   - duplicates, blank lines or surrounding space survive;
//   - a flag written after an ID is taken as an ID, so the flags the operator
//     meant are ignored: `replay ID --dry-run` then queues for real.
func TestReadReplayIDs(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		stdin string
		want  []string
	}{
		{name: "arguments", args: []string{"ghsa:GHSA-1", " bsi:2 ", "ghsa:GHSA-1"}, want: []string{"ghsa:GHSA-1", "bsi:2"}},
		{name: "stdin", args: []string{"-"}, stdin: "nvd:CVE-2026-1\n\n  nvd:CVE-2026-2\r\nnvd:CVE-2026-1\n", want: []string{"nvd:CVE-2026-1", "nvd:CVE-2026-2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readReplayIDs(tt.args, strings.NewReader(tt.stdin))
			if err != nil || !slices.Equal(got, tt.want) {
				t.Fatalf("readReplayIDs = %q err=%v, want %q", got, err, tt.want)
			}
		})
	}
	for _, args := range [][]string{{"feed:a", "--dry-run"}, {"feed:a", " --kept-copy"}, {"feed:a", "-dry-run"}} {
		got, err := readReplayIDs(args, strings.NewReader(""))
		if err == nil || got != nil || !strings.Contains(err.Error(), "flags go before the source IDs") {
			t.Errorf("readReplayIDs(%q) = %q err=%v, want the misplaced flag refused", args, got, err)
		}
	}
}

func TestPlanReplay(t *testing.T) {
	now := time.Now().UTC()
	cutoff := now.Add(-14 * 24 * time.Hour)
	bsi := &polledSource{name: "bsi", items: []scraper.RawItem{
		{SourceID: "bsi:wanted", Source: "bsi", PublishedAt: now.Add(-6 * 24 * time.Hour)},
		{SourceID: "bsi:unrequested", Source: "bsi", PublishedAt: now.Add(-6 * 24 * time.Hour)},
		{SourceID: "bsi:stale", Source: "bsi", PublishedAt: now.Add(-20 * 24 * time.Hour)},
	}}
	nvd := &fetchedSource{name: "nvd", items: map[string]scraper.RawItem{
		"nvd:CVE-2026-118252": {SourceID: "nvd:CVE-2026-118252", Source: "nvd", PublishedAt: now.Add(-7 * 24 * time.Hour)},
	}}
	runner := scraper.NewRunner(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), 14*24*time.Hour)
	runner.RegisterWithInterval(bsi, time.Hour)
	runner.RegisterWithInterval(nvd, time.Hour)

	ids := []string{"bsi:wanted", "bsi:stale", "bsi:gone", "nvd:CVE-2026-118252", "nvd:CVE-2026-999999", "elastic:rule"}
	noCopy := func(string) (string, bool, error) { return "", false, nil }
	plan, err := planReplay(context.Background(), runner, ids, cutoff, cutoff, noCopy)
	if err == nil || !strings.Contains(err.Error(), "elastic") {
		t.Fatalf("err = %v, want the unregistered source reported", err)
	}
	var queued []string
	for _, item := range plan.queue {
		queued = append(queued, item.SourceID)
	}
	if !slices.Equal(queued, []string{"bsi:wanted", "nvd:CVE-2026-118252"}) {
		t.Errorf("queued %q, want the requested items each source still serves", queued)
	}
	if !slices.Equal(plan.tooOld, []string{"bsi:stale"}) {
		t.Errorf("tooOld %q, want the item published before the cutoff", plan.tooOld)
	}
	if !slices.Equal(plan.missing, []string{"bsi:gone", "nvd:CVE-2026-999999"}) {
		t.Errorf("missing %q, want the items their source did not return", plan.missing)
	}
	if !slices.Equal(plan.unasked, []string{"elastic:rule"}) {
		t.Errorf("unasked %q, want the item of the source that is not enabled", plan.unasked)
	}
	if !bsi.since.Equal(cutoff) {
		t.Errorf("bsi polled since %s, want the cutoff %s", bsi.since, cutoff)
	}
	if !slices.Equal(nvd.fetched, []string{"nvd:CVE-2026-118252", "nvd:CVE-2026-999999"}) {
		t.Errorf("nvd fetched %q, want each requested NVD item by ID", nvd.fetched)
	}
}

// A source lists an item for a limited time, so `sources replay` reported an
// item the pipeline had stopped on a day earlier as "not returned by their
// source" and queued nothing: a fix could not be applied to the item it was
// made for. The item is now kept with its quarantine.
//
// What can go wrong in the replay, and is tested here:
//
//   - an item its source no longer returns is not replayed although its copy
//     is kept (the defect);
//   - the kept copy replaces the item as its source returns it now, or is
//     read although the source returned the item;
//   - a source that fetches by ID answered without the item, which is final,
//     and its copy is read or queued all the same;
//   - a source that returned some items with an error is taken to have
//     answered for the others;
//   - a copy is queued without being asked for, or is not queued when it is;
//   - a copy without a publication date is taken to be too old;
//   - the report counts, names or offers the copies wrongly, or omits a list
//     or the fetch errors;
//   - a source whose fetch failed is taken to no longer list the item, and a
//     stale copy is queued;
//   - the same for a source that is not enabled;
//   - a fetch error is not returned;
//   - a source that fetches by ID failed, and its item is reported as not
//     returned, as if the source had answered;
//   - a kept item published before the cutoff is queued, and the runner then
//     skips it without a word;
//   - a copy that cannot be decoded, or that is another item's, is queued or
//     is dropped without an error;
//   - an item with no copy is reported as anything but missing;
//   - a failing store is not reported.
func TestReplayUsesTheKeptCopyOfAnItemItsSourceNoLongerReturns(t *testing.T) {
	now := time.Now().UTC()
	cutoff := now.Add(-14 * 24 * time.Hour)
	feed := &polledSource{name: "feed", items: []scraper.RawItem{
		{SourceID: "feed:listed", Source: "feed", Content: "as the source returns it now", PublishedAt: now.Add(-time.Hour)},
	}}
	down := &polledSource{name: "down", err: errors.New("fetch refused")}
	runner := scraper.NewRunner(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), 14*24*time.Hour)
	runner.RegisterWithInterval(feed, time.Hour)
	runner.RegisterWithInterval(down, time.Hour)
	partial := &polledSource{name: "partial", err: errors.New("one feed failed"), items: []scraper.RawItem{
		{SourceID: "partial:listed", Source: "partial", Content: "returned with an error", PublishedAt: now.Add(-time.Hour)},
	}}
	byID := &fetchedSource{name: "byid"}
	runner.RegisterWithInterval(partial, time.Hour)
	runner.RegisterWithInterval(byID, time.Hour)
	runner.RegisterWithInterval(&fetchedSource{name: "byiddown", err: errors.New("lookup refused")}, time.Hour)
	stored := map[string]string{
		"feed:listed":   `{"SourceID":"feed:listed","Source":"feed","Content":"the kept copy"}`,
		"feed:gone":     `{"SourceID":"feed:gone","Source":"feed","Content":"the kept copy","PublishedAt":"` + now.Add(-48*time.Hour).Format(time.RFC3339) + `"}`,
		"feed:old":      `{"SourceID":"feed:old","Source":"feed","PublishedAt":"` + now.Add(-20*24*time.Hour).Format(time.RFC3339) + `"}`,
		"feed:garbled":  `{"SourceID":`,
		"feed:mistaken": `{"SourceID":"feed:other","Source":"feed"}`,
		"down:held":     `{"SourceID":"down:held","Source":"down"}`,
		"off:held":      `{"SourceID":"off:held","Source":"off"}`,
		"feed:undated":  `{"SourceID":"feed:undated","Source":"feed","Content":"undated copy"}`,
		"partial:held":  `{"SourceID":"partial:held","Source":"partial"}`,
		"byid:rejected": `{"SourceID":"byid:rejected","Source":"byid"}`,
	}
	var lookups []string
	kept := func(id string) (string, bool, error) {
		lookups = append(lookups, id)
		if id == "feed:failing" {
			return "", false, errors.New("store unavailable")
		}
		item, ok := stored[id]
		return item, ok, nil
	}
	ids := []string{"feed:listed", "feed:gone", "feed:old", "feed:garbled", "feed:mistaken", "feed:never", "feed:failing", "down:held", "off:held", "feed:undated", "partial:listed", "partial:held", "byid:rejected", "byiddown:held"}
	plan, err := planReplay(context.Background(), runner, ids, cutoff, cutoff, kept)
	for _, want := range []string{
		"feed:garbled: decoding the kept copy",
		`feed:mistaken: the kept copy is of another item, "feed:other"`,
		"feed:failing: reading the kept copy: store unavailable",
		"fetch refused",
		"one feed failed",
		"lookup refused",
		"off: no enabled source",
	} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want %q reported", err, want)
		}
	}
	contents := func(items []scraper.RawItem) []string {
		var out []string
		for _, item := range items {
			out = append(out, item.SourceID+"="+item.Content)
		}
		return out
	}
	returned := []string{"feed:listed=as the source returns it now", "partial:listed=returned with an error"}
	copies := []string{"feed:gone=the kept copy", "feed:undated=undated copy"}
	if got := contents(plan.items(false)); !slices.Equal(got, returned) {
		t.Errorf("items(false) = %q, want only what the sources returned %q", got, returned)
	}
	if got, want := contents(plan.items(true)), slices.Concat(returned, copies); !slices.Equal(got, want) {
		t.Errorf("items(true) = %q, want the returned items and then the copies %q", got, want)
	}
	if got := contents(plan.kept); !slices.Equal(got, copies) {
		t.Errorf("kept %q, want %q", got, copies)
	}
	if !slices.Equal(plan.tooOld, []string{"feed:old"}) {
		t.Errorf("tooOld %q, want the kept item published before the cutoff", plan.tooOld)
	}
	if !slices.Equal(plan.missing, []string{"feed:garbled", "feed:mistaken", "feed:never", "feed:failing", "byid:rejected"}) {
		t.Errorf("missing %q, want every item with no usable copy or a final answer by ID", plan.missing)
	}
	if !slices.Equal(plan.unasked, []string{"down:held", "off:held", "partial:held", "byiddown:held"}) {
		t.Errorf("unasked %q, want the items whose source could not be asked", plan.unasked)
	}
	if !slices.Equal(lookups, []string{"feed:gone", "feed:old", "feed:garbled", "feed:mistaken", "feed:never", "feed:failing", "feed:undated"}) {
		t.Errorf("looked up %q, want only the items a polled source answered without", lookups)
	}
}

// What can go wrong in the report, and is tested here:
//
//   - the count includes copies that were not queued, or leaves out queued ones;
//   - a queued copy is not marked as one;
//   - a copy that was not queued is not offered, or is offered after it was;
//   - a list or the fetch errors are left out.
func TestReplayReport(t *testing.T) {
	plan := replayPlan{
		queue:   []scraper.RawItem{{SourceID: "feed:listed"}},
		kept:    []scraper.RawItem{{SourceID: "feed:gone"}},
		tooOld:  []string{"feed:old"},
		missing: []string{"feed:never"},
		unasked: []string{"down:held"},
	}
	cutoff := time.Date(2099, 1, 2, 3, 4, 5, 0, time.UTC)
	const rest = `too old to replay (published before 2099-01-02T03:04:05Z): 1
  feed:old
not returned by their source: 1
  feed:never
their source could not be asked, so they were not replayed (see the fetch errors): 1
  down:held
fetch errors:
down: fetch refused
`
	for _, tt := range []struct {
		useKept bool
		want    string
	}{
		{useKept: false, want: `queued 1 of 5 items for replay
not listed by their source any more, but kept with their quarantine (add --kept-copy before the IDs to replay the copy): 1
  feed:gone
` + rest},
		{useKept: true, want: `queued 2 of 5 items for replay
of those, from the copy kept with their quarantine (their source no longer lists them): 1
  feed:gone
` + rest},
	} {
		var out strings.Builder
		plan.report(&out, "queued", 5, tt.useKept, cutoff, errors.New("down: fetch refused"))
		if out.String() != tt.want {
			t.Errorf("useKept=%v report:\n%s\nwant:\n%s", tt.useKept, out.String(), tt.want)
		}
	}
}

// What can go wrong in the command after its setup, and is tested here:
//
//   - a kept copy is queued without the flag, or is not offered;
//   - the flag does not queue the copy, or the report does not say that the
//     item came from it;
//   - the copy is never looked up in the store;
//   - the reason of a cleared quarantine is not printed;
//   - a dry run queues something.
func TestReplaySources(t *testing.T) {
	const id = "feed:gone"
	payload := `{"SourceID":"feed:gone","Source":"feed","Content":"the kept copy"}`
	offered := "not listed by their source any more, but kept with their quarantine (add --kept-copy before the IDs to replay the copy): 1\n  feed:gone\n"
	fromCopy := "of those, from the copy kept with their quarantine (their source no longer lists them): 1\n  feed:gone\n"
	cleared := `cleared the quarantine of feed:gone: "held by grounding"` + "\n"
	for _, tt := range []struct {
		name            string
		dryRun, useKept bool
		want            string
		queued          bool
	}{
		{name: "without the flag", want: "queued 0 of 1 items for replay\n" + offered},
		{name: "with the flag", useKept: true, want: cleared + "queued 1 of 1 items for replay\n" + fromCopy, queued: true},
		{name: "dry run", dryRun: true, useKept: true, want: "would queue 1 of 1 items for replay\n" + fromCopy},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db, err := storage.Open(filepath.Join(t.TempDir(), "replay.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			if err := db.CommitIngestion("", time.Time{}, []storage.IngestionCandidate{{SourceID: id, Source: "feed", Revision: "r1", Payload: payload}}); err != nil {
				t.Fatal(err)
			}
			if err := db.QuarantinePipelineItem(id, "feed", "title", "brief", "held by grounding"); err != nil {
				t.Fatal(err)
			}
			runner := scraper.NewRunner(db, slog.New(slog.NewTextHandler(io.Discard, nil)), 14*24*time.Hour)
			runner.RegisterWithInterval(&polledSource{name: "feed"}, time.Hour)

			var out strings.Builder
			if err := replaySources(context.Background(), db, runner, []string{id}, replayOptions{dryRun: tt.dryRun, useKept: tt.useKept}, &out); err != nil {
				t.Fatal(err)
			}
			if out.String() != tt.want {
				t.Errorf("output:\n%s\nwant:\n%s", out.String(), tt.want)
			}
			pending, err := db.PendingReplays(time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if queued := len(pending) == 1 && strings.Contains(pending[0], "the kept copy"); queued != tt.queued || len(pending) > 1 {
				t.Errorf("pending replays %q, want the copy queued: %v", pending, tt.queued)
			}
		})
	}
}

// The service picks a queued replay up later; an item that has left the
// lookback by then is dropped, so the command counts it as too old.
func TestReplaySourcesLeavesPickupMargin(t *testing.T) {
	db, err := storage.Open(filepath.Join(t.TempDir(), "bot.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const lookback = 14 * 24 * time.Hour
	published := func(inside time.Duration) time.Time { return time.Now().Add(inside - lookback) }
	runner := scraper.NewRunner(db, slog.New(slog.NewTextHandler(io.Discard, nil)), lookback)
	source := &polledSource{name: "feed", items: []scraper.RawItem{
		{SourceID: "feed:leaving", Source: "feed", PublishedAt: published(replayPollInterval)},
		{SourceID: "feed:staying", Source: "feed", PublishedAt: published(3 * replayPollInterval)},
	}}
	runner.RegisterWithInterval(source, time.Hour)

	var out strings.Builder
	start := time.Now()
	if err := replaySources(context.Background(), db, runner, []string{"feed:leaving", "feed:staying"}, replayOptions{}, &out); err != nil {
		t.Fatal(err)
	}
	// The source is asked back to the lookback, not only to the margin, so that
	// an item inside the margin is returned and reported as too old.
	if source.since.Before(start.Add(-lookback)) || source.since.After(time.Now().Add(-lookback)) {
		t.Fatalf("polled since %v, want the lookback", source.since)
	}
	if !strings.Contains(out.String(), "too old to replay") || !strings.Contains(out.String(), "  feed:leaving\n") {
		t.Fatalf("output:\n%s", out.String())
	}
	pending, err := db.PendingReplays(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || !strings.Contains(pending[0], "feed:staying") {
		t.Fatalf("pending replays %q", pending)
	}
}

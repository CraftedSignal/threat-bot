package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/craftedsignal/threat-bot/internal/scraper"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

// replayPollInterval is how often the service picks up items queued by
// `threat-bot sources replay`. An item the pipeline leaves unseen, after an error
// or a grounding retry, is re-emitted at this cadence until it expires, as a
// regular source re-fetches it at its own interval.
const replayPollInterval = time.Hour

// replayPlan sorts requested items by what a replay can do with them.
type replayPlan struct {
	queue    []scraper.RawItem // found and recent enough for the runner to accept
	tooOld   []string          // published before the runner's lookback, so it would skip them
	missing  []string          // their source answered without them and no usable copy is kept
	unasked  []string          // their source is not enabled or could not be asked
	fromKept []string          // queued from the copy kept with their quarantine
}

// planReplay fetches the requested items as their sources serve them now. A
// source that can fetch items by ID does so; any other source is polled back
// to the cutoff and its items are matched by ID. An item its source answered
// without is queued from its kept copy, which kept looks up. An item whose
// source is not enabled or failed is not: a failed fetch does not show that
// the source dropped the item. Fetch errors and unusable copies are joined
// and returned with the plan.
func planReplay(ctx context.Context, runner *scraper.Runner, ids []string, cutoff time.Time, kept func(sourceID string) (string, bool, error)) (replayPlan, error) {
	var sources []string
	bySource := make(map[string][]string)
	for _, id := range ids {
		source, _, _ := strings.Cut(id, ":")
		if _, ok := bySource[source]; !ok {
			sources = append(sources, source)
		}
		bySource[source] = append(bySource[source], id)
	}

	var plan replayPlan
	var errs []error
	found := make(map[string]bool, len(ids))
	answered := make(map[string]bool, len(sources))
	for _, source := range sources {
		s, ok := runner.Scraper(source)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: no enabled source by that name", source))
			continue
		}
		var items []scraper.RawItem
		var err error
		if fetcher, ok := s.(scraper.ItemFetcher); ok {
			items, err = fetcher.FetchItems(ctx, bySource[source])
		} else {
			items, err = s.Poll(ctx, cutoff)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", source, err))
		}
		answered[source] = err == nil
		wanted := make(map[string]bool, len(bySource[source]))
		for _, id := range bySource[source] {
			wanted[id] = true
		}
		for _, item := range items {
			if !wanted[item.SourceID] || found[item.SourceID] {
				continue
			}
			found[item.SourceID] = true
			if !item.PublishedAt.IsZero() && item.PublishedAt.Before(cutoff) {
				plan.tooOld = append(plan.tooOld, item.SourceID)
				continue
			}
			plan.queue = append(plan.queue, item)
		}
	}
	var gone []string
	for _, id := range ids {
		source, _, _ := strings.Cut(id, ":")
		switch {
		case found[id]:
		case !answered[source]:
			plan.unasked = append(plan.unasked, id)
		default:
			gone = append(gone, id)
		}
	}
	errs = append(errs, plan.useKeptItems(gone, kept, cutoff))
	return plan, errors.Join(errs...)
}

// useKeptItems queues, for each item its source no longer lists, the copy kept
// with its quarantine. A source lists an item for a limited time, and a replay
// is asked for after the fix, which can be days later. An item without a
// usable copy is missing; a copy that cannot be used is also reported.
func (plan *replayPlan) useKeptItems(gone []string, kept func(sourceID string) (string, bool, error), cutoff time.Time) error {
	var errs []error
	for _, id := range gone {
		itemJSON, ok, err := kept(id)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: reading the kept copy: %w", id, err))
		}
		if err != nil || !ok {
			plan.missing = append(plan.missing, id)
			continue
		}
		var item scraper.RawItem
		if err := json.Unmarshal([]byte(itemJSON), &item); err != nil {
			errs = append(errs, fmt.Errorf("%s: decoding the kept copy: %w", id, err))
			plan.missing = append(plan.missing, id)
			continue
		}
		if item.SourceID != id {
			errs = append(errs, fmt.Errorf("%s: the kept copy is of another item, %q", id, item.SourceID))
			plan.missing = append(plan.missing, id)
			continue
		}
		if !item.PublishedAt.IsZero() && item.PublishedAt.Before(cutoff) {
			plan.tooOld = append(plan.tooOld, id)
			continue
		}
		plan.queue = append(plan.queue, item)
		plan.fromKept = append(plan.fromKept, id)
	}
	return errors.Join(errs...)
}

// readReplayIDs returns the source IDs given as arguments, or read one per
// line from stdin when the only argument is "-". Duplicates are dropped.
func readReplayIDs(args []string, stdin io.Reader) ([]string, error) {
	if len(args) == 1 && args[0] == "-" {
		var lines []string
		scanner := bufio.NewScanner(stdin)
		for scanner.Scan() {
			lines = append(lines, scanner.Text())
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
		args = lines
	}
	seen := make(map[string]bool, len(args))
	var ids []string
	for _, id := range args {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids, nil
}

func runSourcesReplay(args []string) {
	fs := flag.NewFlagSet("sources replay", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", false, "Fetch and report the items without queueing them")
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}
	ids, err := readReplayIDs(fs.Args(), os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading source IDs: %v\n", err)
		os.Exit(1)
	}
	if len(ids) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: threat-bot sources replay [--dry-run] <source-id>... (or - to read IDs from stdin)")
		os.Exit(1)
	}

	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading config: %v\n", err)
		os.Exit(1)
	}
	db, err := storage.Open(cfg.DB.Path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = db.Close() }()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: parseLogLevel()}))
	ghTokenFn, err := newGitHubTokenFn(cfg.GitHub, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error setting up GitHub auth: %v\n", err)
		os.Exit(1)
	}
	runner := scraper.NewRunner(db, logger, cfg.Pipeline.InitialLookback)
	registerScrapers(runner, cfg, ghTokenFn, nil, logger)

	cutoff := time.Now().Add(-runner.Lookback())
	plan, fetchErr := planReplay(context.Background(), runner, ids, cutoff, db.KeptQuarantinedItem)
	if !*dryRun {
		for _, item := range plan.queue {
			itemJSON, err := json.Marshal(item)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error encoding %s: %v\n", item.SourceID, err)
				os.Exit(1)
			}
			// The replay removes the item's quarantine record. Its reason is
			// read first and printed once the replay is queued, so the
			// operator's transcript keeps it. The reason can carry model-written
			// text, so it is printed quoted.
			reason, held, err := db.PipelineQuarantineReason(item.SourceID)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error reading the quarantine of %s: %v\n", item.SourceID, err)
				os.Exit(1)
			}
			if err := db.QueueReplay(item.Source, item.SourceID, string(itemJSON)); err != nil {
				fmt.Fprintf(os.Stderr, "error queueing %s: %v\n", item.SourceID, err)
				os.Exit(1)
			}
			if held {
				fmt.Printf("cleared the quarantine of %s: %q\n", item.SourceID, reason)
			}
		}
	}

	verb := "queued"
	if *dryRun {
		verb = "would queue"
	}
	fmt.Printf("%s %d of %d items for replay\n", verb, len(plan.queue), len(ids))
	printReplayIDs("of those, from the copy kept with their quarantine (their source no longer returns them)", plan.fromKept)
	printReplayIDs("too old to replay (published before "+cutoff.Format(time.RFC3339)+")", plan.tooOld)
	printReplayIDs("not returned by their source", plan.missing)
	printReplayIDs("their source could not be asked, so they were not replayed (see the fetch errors)", plan.unasked)
	if fetchErr != nil {
		fmt.Printf("fetch errors:\n%v\n", fetchErr)
	}
}

func printReplayIDs(label string, ids []string) {
	if len(ids) == 0 {
		return
	}
	fmt.Printf("%s: %d\n", label, len(ids))
	for _, id := range ids {
		fmt.Printf("  %s\n", id)
	}
}

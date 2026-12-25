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
	"slices"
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

// replayPickupMargin is how long a replayed item must stay inside the lookback
// after it is queued: it must still be inside when the service picks the replay
// up, or the runner drops it and marks it seen, with its quarantine record and
// copy already gone.
const replayPickupMargin = 2 * replayPollInterval

// keptCopyFlag asks `sources replay` to queue kept copies too. This command
// never replays a copy unasked: a source that no longer lists an item may have
// withdrawn or changed it, or may not have looked for it in this poll.
const keptCopyFlag = "kept-copy"

// The headings `sources replay` prints above its lists of source IDs.
const (
	replayKeptLabel    = "of those, from the copy kept with their quarantine (their source no longer lists them)"
	replayOfferLabel   = "not listed by their source any more, but kept with their quarantine (add --" + keptCopyFlag + " before the IDs to replay the copy)"
	replayTooOldLabel  = "too old to replay (published before %s)"
	replayMissingLabel = "not returned by their source"
	replayUnaskedLabel = "their source could not be asked, so they were not replayed (see the fetch errors)"
)

// replayPlan sorts requested items by what a replay can do with them.
type replayPlan struct {
	queue   []scraper.RawItem // returned by their source and recent enough for the runner to accept
	kept    []scraper.RawItem // not listed by their polled source any more: the copy kept with their quarantine
	tooOld  []string          // published before the runner's lookback, so it would skip them
	missing []string          // their source answered without them, and no usable copy is kept or their source fetches by ID
	unasked []string          // their source is not enabled or could not be asked
}

// items returns what a replay queues: the items their sources returned and,
// when asked for, the kept copies.
func (plan replayPlan) items(useKept bool) []scraper.RawItem {
	if !useKept {
		return plan.queue
	}
	return slices.Concat(plan.queue, plan.kept)
}

// report prints what a replay of the requested number of items did.
func (plan replayPlan) report(w io.Writer, verb string, requested int, useKept bool, cutoff time.Time, fetchErr error) {
	_, _ = fmt.Fprintf(w, "%s %d of %d items for replay\n", verb, len(plan.items(useKept)), requested)
	keptIDs := make([]string, 0, len(plan.kept))
	for _, item := range plan.kept {
		keptIDs = append(keptIDs, item.SourceID)
	}
	if useKept {
		printReplayIDs(w, replayKeptLabel, keptIDs)
	} else {
		printReplayIDs(w, replayOfferLabel, keptIDs)
	}
	printReplayIDs(w, fmt.Sprintf(replayTooOldLabel, cutoff.Format(time.RFC3339)), plan.tooOld)
	printReplayIDs(w, replayMissingLabel, plan.missing)
	printReplayIDs(w, replayUnaskedLabel, plan.unasked)
	if fetchErr != nil {
		_, _ = fmt.Fprintf(w, "fetch errors:\n%v\n", fetchErr)
	}
}

// planReplay fetches the requested items as their sources serve them now. A
// source that can fetch items by ID does so; any other source is polled back
// to since and its items are matched by ID. An item, fetched or kept, that
// would be lost at cutoff is too old. For an item a polled source
// answered without, the copy kept with its quarantine is planned, if there is
// one. A source that fetches by ID gives a final answer, so no copy is looked
// up for it.
// Fetch errors and unusable copies are joined and returned with the plan.
func planReplay(ctx context.Context, runner *scraper.Runner, ids []string, since, cutoff time.Time, kept func(sourceID string) (string, bool, error)) (replayPlan, error) {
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
	byID := make(map[string]bool, len(sources))
	for _, source := range sources {
		s, ok := runner.Scraper(source)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: no enabled source by that name", source))
			continue
		}
		var items []scraper.RawItem
		var err error
		fetcher, fetchesByID := s.(scraper.ItemFetcher)
		byID[source] = fetchesByID
		if fetchesByID {
			items, err = fetcher.FetchItems(ctx, bySource[source])
		} else {
			items, err = s.Poll(ctx, since)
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
			if scraper.TooOldToReplay(item, cutoff) {
				plan.tooOld = append(plan.tooOld, item.SourceID)
				continue
			}
			plan.queue = append(plan.queue, item)
		}
	}
	for _, id := range ids {
		source, _, _ := strings.Cut(id, ":")
		switch {
		case found[id]:
		case !answered[source]:
			plan.unasked = append(plan.unasked, id)
		case byID[source]:
			plan.missing = append(plan.missing, id)
		default:
			errs = append(errs, plan.useKeptItem(id, kept, cutoff))
		}
	}
	return plan, errors.Join(errs...)
}

// useKeptItem plans, for an item its polled source no longer lists, the copy
// kept with its quarantine. A source lists an item for a limited time, and a
// replay is asked for after the fix, which can be days later. An item without a
// usable copy is missing; a copy that cannot be used is also reported.
func (plan *replayPlan) useKeptItem(id string, kept func(sourceID string) (string, bool, error), cutoff time.Time) error {
	itemJSON, ok, err := kept(id)
	var item scraper.RawItem
	var tooOld bool
	switch {
	case err != nil:
		err = fmt.Errorf("%s: reading the kept copy: %w", id, err)
	case ok:
		if item, tooOld, err = scraper.ReadKeptItem(itemJSON, id, cutoff); err != nil {
			err = fmt.Errorf("%s: %w", id, err)
		}
	}
	switch {
	case err != nil || !ok:
		plan.missing = append(plan.missing, id)
	case tooOld:
		plan.tooOld = append(plan.tooOld, id)
	default:
		plan.kept = append(plan.kept, item)
	}
	return err
}

// readReplayIDs returns the source IDs given as arguments, or read one per
// line from stdin when the only argument is "-". Duplicates are dropped. An ID
// that starts with "-" is refused: flag parsing stops at the first ID, so a
// flag written after it would be ignored.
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
		if strings.HasPrefix(id, "-") {
			return nil, fmt.Errorf("%q is not a source ID: flags go before the source IDs", id)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids, nil
}

func runSourcesReplay(args []string) {
	fs := flag.NewFlagSet("sources replay", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", false, "Fetch and report the items without queueing them")
	useKept := fs.Bool(keptCopyFlag, false, "Also replay, from the copy kept with its quarantine, an item its source no longer lists")
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}
	ids, err := readReplayIDs(fs.Args(), os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading source IDs: %v\n", err)
		os.Exit(1)
	}
	if len(ids) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: threat-bot sources replay [--dry-run] [--"+keptCopyFlag+"] <source-id>... (or - to read IDs from stdin)")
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

	if err := replaySources(context.Background(), db, runner, ids, replayOptions{dryRun: *dryRun, useKept: *useKept}, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "error %v\n", err)
		os.Exit(1)
	}
}

// replayOptions are the flags of `sources replay`. They are named where they
// are passed: two booleans in a row are swapped without a compiler noticing,
// and a dry run would then queue the kept copies.
type replayOptions struct {
	dryRun  bool // report only, queue nothing
	useKept bool // also queue the kept copies
}

// replaySources plans the replay of the requested items, queues it unless
// opts.dryRun is set, and reports to w. Kept copies are queued only with
// opts.useKept.
func replaySources(ctx context.Context, db *storage.DB, runner *scraper.Runner, ids []string, opts replayOptions, w io.Writer) error {
	dryRun, useKept := opts.dryRun, opts.useKept
	since := time.Now().Add(-runner.Lookback())
	cutoff := since.Add(replayPickupMargin)
	plan, fetchErr := planReplay(ctx, runner, ids, since, cutoff, db.KeptQuarantinedItem)
	if !dryRun {
		for _, item := range plan.items(useKept) {
			itemJSON, err := json.Marshal(item)
			if err != nil {
				return fmt.Errorf("encoding %s: %w", item.SourceID, err)
			}
			// The replay removes the item's quarantine record. Its reason is
			// read first and printed once the replay is queued, so the
			// operator's transcript keeps it. The reason can carry model-written
			// text, so it is printed quoted.
			reason, held, err := db.PipelineQuarantineReason(item.SourceID)
			if err != nil {
				return fmt.Errorf("reading the quarantine of %s: %w", item.SourceID, err)
			}
			if err := db.QueueReplay(item.Source, item.SourceID, string(itemJSON)); err != nil {
				return fmt.Errorf("queueing %s: %w", item.SourceID, err)
			}
			if held {
				_, _ = fmt.Fprintf(w, "cleared the quarantine of %s: %q\n", item.SourceID, reason)
			}
		}
	}

	verb := "queued"
	if dryRun {
		verb = "would queue"
	}
	plan.report(w, verb, len(ids), useKept, cutoff, fetchErr)
	return nil
}

func printReplayIDs(w io.Writer, label string, ids []string) {
	if len(ids) == 0 {
		return
	}
	_, _ = fmt.Fprintf(w, "%s: %d\n", label, len(ids))
	for _, id := range ids {
		_, _ = fmt.Fprintf(w, "  %s\n", id)
	}
}

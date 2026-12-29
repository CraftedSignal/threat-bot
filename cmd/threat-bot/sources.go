package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/craftedsignal/threat-bot/internal/pipeline"
	"github.com/craftedsignal/threat-bot/internal/storage"
)

func runSources(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: threat-bot sources reseed [--days N] [--source-id ID] <source>")
		fmt.Fprintln(os.Stderr, "       threat-bot sources unbriefed-cves")
		fmt.Fprintln(os.Stderr, "       threat-bot sources review list|show|resolve [flags] [REVIEW_ID]")
		fmt.Fprintln(os.Stderr, "       threat-bot sources replay [--dry-run] [--kept-copy] <source-id>... (or - to read IDs from stdin)")
		os.Exit(1)
	}
	sub := args[0]
	switch sub {
	case "review":
		runSourcesReview(args[1:])
	case "reseed":
		runSourcesReseed(args[1:])
	case "replay":
		runSourcesReplay(args[1:])
	case "unbriefed-cves":
		runSourcesUnbriefedCVEs(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown sources subcommand: %s\n", sub)
		os.Exit(1)
	}
}

func runSourcesReseed(args []string) {
	fs := flag.NewFlagSet("sources reseed", flag.ExitOnError)
	days := fs.Int("days", 14, "Clear seen items newer than this many days ago")
	sourceID := fs.String("source-id", "", "Requeue only this exact source item ID")
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "Usage: threat-bot sources reseed [--days N] [--source-id ID] <source>")
		os.Exit(1)
	}
	source := fs.Arg(0)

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

	since := time.Now().Add(-time.Duration(*days) * 24 * time.Hour)
	n, err := db.ReseedSource(source, since, *sourceID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if *sourceID != "" && n == 0 {
		fmt.Fprintf(os.Stderr, "source item %q was not found under source %q\n", *sourceID, source)
		os.Exit(1)
	}
	fmt.Printf("requeued %d seen items for source %q (poll rewound to %s)\n", n, source, since.Format(time.RFC3339))
}

// runSourcesUnbriefedCVEs lists the CVEs the unbriefed-CVE alert would report
// now, ignoring its activation baseline and re-alert interval. It writes
// nothing and works when monitoring.unbriefed_cve.enabled is false.
func runSourcesUnbriefedCVEs(args []string) {
	fs := flag.NewFlagSet("sources unbriefed-cves", flag.ExitOnError)
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Usage: threat-bot sources unbriefed-cves")
		os.Exit(1)
	}
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading config: %v\n", err)
		os.Exit(1)
	}
	db, err := storage.OpenReadOnly(cfg.DB.Path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error opening database: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = db.Close() }()
	if err := listUnbriefedCVEs(context.Background(), os.Stdout, pipeline.NewUnbriefedCVEMonitor(db, cfg.Monitoring.UnbriefedCVE, nil), time.Now()); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func listUnbriefedCVEs(ctx context.Context, out io.Writer, m *pipeline.UnbriefedCVEMonitor, now time.Time) error {
	obligations, err := m.PublicationObligations(ctx)
	if err != nil {
		return err
	}
	for _, o := range obligations {
		raw, err := json.Marshal(o)
		if err != nil {
			return err
		}
		if _, err = fmt.Fprintf(out, "Manual publication outstanding (site delivery unknown): %s\n", raw); err != nil {
			return err
		}
	}
	cases, err := m.Qualifying(ctx, now)
	if err != nil {
		return err
	}
	if len(cases) == 0 {
		_, err = fmt.Fprintln(out, "No CVE currently meets the unbriefed-CVE conditions.")
		return err
	}
	for _, c := range cases {
		if _, err := fmt.Fprintln(out, c); err != nil {
			return err
		}
	}
	return nil
}

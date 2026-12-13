// feed-renderer builds a reviewed, dependency-prepared site entirely locally.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/craftedsignal/threat-bot/internal/feedrenderer"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	var o feedrenderer.Options
	var previous string
	flags := flag.NewFlagSet("feed-renderer", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	flags.StringVar(&o.ProjectDir, "project-dir", "", "absolute reviewed project directory with complete content/static and local node_modules")
	flags.StringVar(&o.Destination, "destination", "", "absolute output directory that must not exist")
	flags.StringVar(&o.WorkDir, "work-dir", "", "absolute private working directory that must not exist")
	flags.StringVar(&o.Clock, "clock", "", "required explicit RFC3339 render clock")
	flags.StringVar(&o.Revision, "revision", "", "required full lowercase 40-hex renderer revision")
	flags.StringVar(&o.Hugo, "hugo", "", "absolute verified local Hugo executable")
	flags.StringVar(&o.Pagefind, "pagefind", "", "absolute prepared local Pagefind executable")
	flags.StringVar(&o.Node, "node", "", "absolute prepared local Node executable")
	flags.StringVar(&o.Python, "python", "", "absolute local Python 3 executable")
	flags.StringVar(&previous, "previous-route-state", "", "absolute verified previous route-state JSON; omit only for bootstrap")
	flags.StringVar(&o.BaselineManifest, "baseline-manifest", "", "absolute accepted historical brief manifest JSON")
	flags.StringVar(&o.BaselineSHA256, "baseline-sha256", "", "trusted expected raw manifest SHA-256 from reviewed bootstrap or verified previous root")
	flags.StringVar(&o.BaselineProjectDir, "baseline-project-dir", "", "absolute read-only previous source root for verifying changed brief history")
	flags.StringVar(&o.LegacyRoutesManifest, "legacy-routes-manifest", "", "absolute accepted legacy native route manifest for explicit bootstrap")
	flags.StringVar(&o.LegacyRoutesSHA256, "legacy-routes-sha256", "", "trusted expected raw legacy-route manifest SHA-256")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		_, _ = fmt.Fprintln(diagnostics, "unexpected positional arguments")
		return 2
	}
	if previous != "" {
		if !filepath.IsAbs(previous) {
			_, _ = fmt.Fprintln(diagnostics, "previous route state must be an absolute path")
			return 2
		}
		f, err := os.Open(previous)
		if err != nil {
			_, _ = fmt.Fprintln(diagnostics, "previous route state:", err)
			return 2
		}
		o.PreviousRouteState, err = feedrenderer.ReadRouteState(f)
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			_, _ = fmt.Fprintln(diagnostics, "previous route state:", err)
			return 2
		}
	}
	report, err := feedrenderer.Build(ctx, o, diagnostics)
	if err != nil {
		_, _ = fmt.Fprintln(diagnostics, "feed-renderer:", err)
		return 1
	}
	if err := json.NewEncoder(out).Encode(report); err != nil {
		_, _ = fmt.Fprintln(diagnostics, "write offline report:", err)
		return 1
	}
	return 0
}
